"""The Orion DL101HA padlock (0.3.0) against a simulated padlock.

The simulation follows what two real padlocks did when logged in to from a computer on 2026-11-14: protocol 3
over service 1910 only, an empty device-info request, pair answered 02 (bound), a time request after the
pair, then status as 0x8001 and the padlock's own event log as 0x8003, one event a frame. DP 6 written
true opens it. Two things are the simulation's choice, not the padlock's: it answers only an empty
device-info request (whether a real one answers 00 14 was never tried), and it drops a logged event once
that event is answered 00, as Tuya's lock code does (an empty answer leaves it, and a padlock that ignores
answers is covered by honours_acks=False; a DL101HA on firmware 2.8 replayed one event at every login on
2026-11-20).
"""

from __future__ import annotations

import hashlib
import logging
import struct
import time
from datetime import timedelta
from types import SimpleNamespace

import pytest
from homeassistant.core import Context, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.tuya_ble_lock import ble_protocol, ble_session
from custom_components.tuya_ble_lock.ble_protocol import parse_v3_report
from custom_components.tuya_ble_lock.const import CRED_FINGERPRINT, DOMAIN

from .conftest import LOCK_B, background_done
from .test_simulated_lock import SRAND, SimulatedLock, _setup, clock  # noqa: F401 - clock is a fixture

W2B = "00002b11-0000-1000-8000-00805f9b34fb"
N2B = "00002b10-0000-1000-8000-00805f9b34fb"
T_WRONG_FINGER = 1794615492  # the times a DL101HA's own log carried on 2026-11-14
T_FINGERPRINT = 1794616003


def _klv(dp_id: int, dp_type: int, value: bytes) -> bytes:
    return struct.pack(">BBB", dp_id, dp_type, len(value)) + value


class SimulatedPadlock(SimulatedLock):
    def __init__(
        self, lock: dict, log=(), honours_acks: bool = True,
        clock=None, replay_after: float = 0.0, ignores_unlocks: int = 0,
        ignores_device_info: int = 0, garbles_device_info: int = 0,
        rests_after_login: float = 0.0, answer_pause: float = 0.0, cuts_answers: int = 0,
    ) -> None:
        super().__init__(lock)
        # A DL101HA on firmware 2.1, 2026-11-20: linked and asked, it said nothing (twice), or its answer
        # would not decrypt (once), inside three minutes. The first so many device-info requests go
        # unanswered, or garbled.
        self.ignores_device_info = ignores_device_info
        self.garbles_device_info = garbles_device_info
        # A DL101HA on firmware 2.8, 2026-12-25: three fragments of its device-info answer, then the other four
        # 0.31 s later. Here, the rest comes answer_pause seconds after the first three (needs a clock and _ticking),
        # and of the first cuts_answers answers it never comes.
        self.answer_pause = answer_pause
        self.cuts_answers = cuts_answers
        # A DL101HA on firmware 2.1, over an hour on 2026-11-20: inside about five minutes of its last login
        # it ignored 18 of 20 new ones. Here, every device-info request this soon after the last answered
        # one goes unanswered (by the fake clock).
        self.rests_after_login = rests_after_login
        self.last_login: float | None = None
        self.ignored_in_rest = 0
        self.log = list(log)  # (unix time, dp id, dp type, value)
        self.honours_acks = honours_acks
        self.device_info_bodies: list[bytes] = []
        self.acks: list[tuple[int, int, bytes]] = []
        self.time_answers = 0
        self.sent_reports: list[int] = []
        self._events_by_sn: dict[int, tuple] = {}
        self.motor = False
        # A DL101HA on firmware 2.8, 2026-11-20: its stored events came 2.6 s after its status reports, an unlock
        # written before them was lost, and one may simply go unanswered. With a clock (and
        # _ticking), the padlock replays its log replay_after seconds after the time answer and drops an
        # unlock that arrives before that; it also drops its first ignores_unlocks unlocks.
        self.clock = clock
        self.replay_after = replay_after
        self.ignores_unlocks = ignores_unlocks
        self.replay_due = False
        self.later: list[tuple[float, object]] = []
        self.times: dict[str, float] = {}  # by the fake clock, at the last login
        self.unlock_times: list[float] = []

    def _now(self) -> float:
        return self.clock.now if self.clock is not None else 0.0

    def tick(self, now: float) -> None:
        due = [act for when, act in self.later if when <= now]
        self.later = [(when, act) for when, act in self.later if when > now]
        for act in due:
            act()

    async def start_notify(self, uuid, callback):
        self.times["notify"] = self._now()
        await super().start_notify(uuid, callback)

    def _replay(self) -> None:
        self.replay_due = False
        for entry in list(self.log):
            self._event(entry)

    # Service 1910 only: no FD50 characteristics, and no services for a blind scan to find.
    def get_characteristic(self, uuid):
        return object() if uuid in (W2B, N2B) else None

    def _send(self, code: int, data: bytes, sec_flag: int, ack_sn: int = 0) -> int:
        sn = self.seq.next()
        raw = ble_protocol.TuyaBleFrame(sn=sn, ack_sn=ack_sn, code=code, data=data).to_bytes()
        encrypted = ble_protocol.encrypt_frame(self.keys[sec_flag], sec_flag, raw)
        parts = ble_protocol.fragment(encrypted, mtu=20, protocol_version=3)
        rest = parts[3:] if code == 0x0000 and (self.answer_pause or self.cuts_answers) else []
        for part in parts[:len(parts) - len(rest)]:
            self.notify(None, part)
        if rest and self.cuts_answers:
            self.cuts_answers -= 1
        elif rest:
            self.later.append((self._now() + self.answer_pause, lambda: [self.notify(None, part) for part in rest]))
        return sn

    def _report(self, dp_id: int, dp_type: int, value: bytes) -> None:
        self.sent_reports.append(self._send(0x8001, _klv(dp_id, dp_type, value), self.f_session))

    def _event(self, entry: tuple) -> None:
        stamp, dp_id, dp_type, value = entry
        sn = self._send(0x8003, b"\x01" + struct.pack(">I", stamp) + _klv(dp_id, dp_type, value), self.f_session)
        self._events_by_sn[sn] = entry
        self.sent_reports.append(sn)

    def _handle(self, frame: dict) -> None:
        cmd, data, flag = frame["cmd"], frame["data"], frame["sec_flag"]
        if cmd == 0x0000 and flag == self.f_login:
            self.times["device_info"] = self._now()
            self.device_info_bodies.append(data)
            if data:
                return
            if self.ignores_device_info:
                self.ignores_device_info -= 1
                return
            if (self.rests_after_login and self.last_login is not None
                    and self._now() - self.last_login < self.rests_after_login):
                self.ignored_in_rest += 1
                return
            self.last_login = self._now()
            self.keys[self.f_session] = hashlib.md5(self.material + SRAND).digest()
            if self.garbles_device_info:
                self.garbles_device_info -= 1
                raw = ble_protocol.TuyaBleFrame(
                    sn=self.seq.next(), ack_sn=frame["sn"], code=0x0000, data=bytes(6) + SRAND + bytes(20)
                ).to_bytes()
                garbled = bytearray(ble_protocol.encrypt_frame(self.keys[self.f_login], self.f_login, raw))
                garbled[12] ^= 0xFF  # in the IV: the header's length decrypts wrong, as "CRC mismatch: got ,"
                for part in ble_protocol.fragment(bytes(garbled), mtu=20, protocol_version=3):
                    self.notify(None, part)
                return
            self._send(0x0000, bytes(6) + SRAND + bytes(20), self.f_login, ack_sn=frame["sn"])
        elif flag != self.f_session:
            return
        elif cmd == 0x0001:
            self.times["pair"] = self._now()
            self.pair_data = data
            self._send(0x0001, b"\x02", self.f_session, ack_sn=frame["sn"])
            self._send(0x8011, b"", self.f_session)
        elif cmd == 0x8011:
            self.time_answers += 1
            self._report(69, 0, b"\x00\x01\x01")
            self._report(8, 2, struct.pack(">I", 100))
            self._report(47, 1, bytes([self.motor]))
            self._report(40, 4, b"\x00")
            self._report(33, 1, b"\x01")
            if self.replay_after and self.log:
                self.replay_due = True
                self.later.append((self._now() + self.replay_after, self._replay))
            else:
                self._replay()
        elif cmd in (0x8001, 0x8003, 0x8004, 0x8005):
            self.acks.append((cmd, frame["ack_sn"], data))
            entry = self._events_by_sn.pop(frame["ack_sn"], None)
            if cmd == 0x8003 and self.honours_acks and data == b"\x00" and entry in self.log:
                self.log.remove(entry)
        elif cmd == 0x0002:
            dp_id, dp_type, length = data[0], data[1], data[2]
            value = data[3 : 3 + length]
            self.dp_writes.append((dp_id, dp_type, value))
            if (dp_id, dp_type, value) == (6, 1, b"\x01"):
                self.unlock_times.append(self._now())
                if self.replay_due:
                    return  # written into the replay that is about to start: lost, no answer
                if self.ignores_unlocks:
                    self.ignores_unlocks -= 1
                    return
            self._send(0x0002, b"\x00", self.f_session, ack_sn=frame["sn"])
            if (dp_id, dp_type, value) == (6, 1, b"\x01"):
                self.motor = self.unlocked = True
                self._report(47, 1, b"\x01")
                self._report(6, 1, b"\x01")
                entry = (int(time.time()), 19, 2, struct.pack(">I", 1))
                self.log.append(entry)
                self._event(entry)
        elif cmd == 0x0003:
            self.status_queries += 1
            self._send(0x0003, b"\x00", self.f_session, ack_sn=frame["sn"])


LOG = (
    (T_WRONG_FINGER, 21, 4, b"\x00"),
    (T_FINGERPRINT, 12, 2, struct.pack(">I", 60)),
)


@pytest.fixture
def padlock_b(monkeypatch):
    """LOCK_B is added from the add screen as a DL101HA padlock: its own model, and no check code."""
    from . import conftest

    monkeypatch.setitem(conftest.KEY_OVERRIDES, LOCK_B["address"], {"product_id": "etn50s9o", "check_code": ""})


def _ids(hass):
    registry = er.async_get(hass)
    return (
        registry.async_get_entity_id("sensor", DOMAIN, f"{LOCK_B['address']}_battery"),
        registry.async_get_entity_id("sensor", DOMAIN, f"{LOCK_B['address']}_last_activity"),
    )


def _controls(hass):
    """A padlock's Unlock button and its locked/unlocked sensor (0.4.4: no lock entity)."""
    registry = er.async_get(hass)
    return (
        registry.async_get_entity_id("button", DOMAIN, f"{LOCK_B['address']}_unlock"),
        registry.async_get_entity_id("binary_sensor", DOMAIN, f"{LOCK_B['address']}_lock_state"),
    )


async def _unlock(hass, context=None):
    button, _ = _controls(hass)
    await hass.services.async_call("button", "press", {"entity_id": button}, blocking=True, context=context)


def _shown(hass) -> str:
    return hass.states.get(_controls(hass)[1]).state


def _events(hass) -> list[dict]:
    seen: list[dict] = []

    @callback
    def take(event):
        seen.append(event.data)

    hass.bus.async_listen(f"{DOMAIN}_activity", take)
    return seen


async def test_padlock_unlock_is_dp6_true_over_1910(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await _unlock(hass)
        state = _shown(hass)
        write_uuid = coordinator._session._write_uuid
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.device_info_bodies == [b""]
    assert write_uuid == W2B
    assert simulated.dp_writes == [(6, 1, b"\x01")]
    assert simulated.unlocked and state == "on"  # the lock device class: on is unlocked
    # The padlock asked whether anyone wants its records (69 ...01); this profile never answers 69.
    assert not [d for d, _, _ in simulated.dp_writes if d in (69, 71)]


async def test_a_padlock_is_read_again_after_an_unlock_until_it_reads_locked(hass, padlock_b, clock):
    # A DL101HA on firmware 2.8, 2026-11-14: a shackle pushed shut isn't reported, and the poll is 12-hourly,
    # so after an unlock the padlock is read again (profile recheck_after_unlock: 60, 120, ...).
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await _unlock(hass)
        assert _shown(hass) == "on"
        assert coordinator._recheck_cancel is not None
        logins = simulated.time_answers

        # Still open a minute later: read again, still unlocked, and the next read is booked.
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=61))
        await hass.async_block_till_done()
        assert simulated.time_answers == logins + 1
        assert _shown(hass) == "on"
        assert coordinator._recheck_cancel is not None

        # The shackle is pushed shut; the next read sees it, and no more are booked.
        simulated.motor = False
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=61 + 121))
        await hass.async_block_till_done()
        assert simulated.time_answers == logins + 2
        assert _shown(hass) == "off"
        assert coordinator._recheck_cancel is None
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.dp_writes == [(6, 1, b"\x01")]  # reads only after the one unlock


async def test_unloading_cancels_the_reads_after_an_unlock(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await _unlock(hass)
        assert coordinator._recheck_cancel is not None
        await hass.config_entries.async_unload(entry.entry_id)
        assert coordinator._recheck_cancel is None
        logins = simulated.time_answers
        async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=3600))
        await hass.async_block_till_done()
    assert simulated.time_answers == logins


def _ticking(clock, padlock: SimulatedPadlock) -> None:
    """Let the simulated padlock act on its own clock while ble_session waits (the clock fixture's sleep)."""
    fake_asyncio = ble_session.asyncio
    plain = fake_asyncio.sleep

    async def sleep(delay):
        await plain(delay)
        padlock.tick(clock.now)

    fake_asyncio.sleep = sleep


async def test_a_padlock_logs_in_without_upstreams_idle_waits(hass, padlock_b, clock):
    # A DL101HA on firmware 2.8 sent nothing in upstream's 5 s and 3.5 s waits at either login on 2026-11-20
    # (8.6 s of a 34 s unlock). The profile waits 1.5 s, as a test tool on a computer did, then asks for
    # device info, then pairs at once.
    simulated = SimulatedPadlock(LOCK_B, clock=clock)
    entry, _, _, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await _unlock(hass)
        await hass.config_entries.async_unload(entry.entry_id)
    times = simulated.times
    assert times["device_info"] - times["notify"] == pytest.approx(1.5, abs=0.25)
    assert times["pair"] - times["device_info"] < 1.0
    assert simulated.unlocked


async def test_an_unlock_waits_for_the_padlock_to_finish_its_replay(hass, padlock_b, clock):
    # A DL101HA on firmware 2.8, 2026-11-20: logged in, unlocked at once, into the replay of a stored event, and
    # the unlock was lost. Now the unlock goes once the padlock has gone quiet, and opens it first time.
    simulated = SimulatedPadlock(LOCK_B, log=LOG, clock=clock, replay_after=2.6)
    entry, _, _, patches = await _setup(hass, LOCK_B, simulated)
    _ticking(clock, simulated)
    with patches[0], patches[1]:
        await _unlock(hass)
        state = _shown(hass)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.dp_writes == [(6, 1, b"\x01")]
    assert simulated.unlocked and state == "on"
    # The replayed events were answered before the unlock went.
    assert {cmd for cmd, _, _ in simulated.acks} >= {0x8003}


async def test_an_unlock_the_padlock_ignores_is_sent_once_more(hass, padlock_b, clock, caplog):
    simulated = SimulatedPadlock(LOCK_B, clock=clock, ignores_unlocks=1)
    entry, _, _, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await _unlock(hass)
        state = _shown(hass)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.dp_writes == [(6, 1, b"\x01"), (6, 1, b"\x01")]
    assert simulated.unlock_times[1] - simulated.unlock_times[0] >= 15
    assert simulated.unlocked and state == "on"
    assert "reported no unlock 15 s after the command; sending it again" in caplog.text


async def test_a_padlock_that_never_opens_fails_the_press_after_two_tries(hass, padlock_b, clock, caplog):
    simulated = SimulatedPadlock(LOCK_B, clock=clock, ignores_unlocks=5)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        with pytest.raises(HomeAssistantError, match="didn't report opening after two unlock commands"):
            await _unlock(hass)
        state = _shown(hass)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.dp_writes == [(6, 1, b"\x01"), (6, 1, b"\x01")]
    assert not simulated.unlocked and state == "off"
    assert "reported no unlock after a second command" in caplog.text


@pytest.mark.parametrize("fault", ["ignores_device_info", "garbles_device_info", "cuts_answers"])
async def test_a_padlock_that_misses_the_login_is_asked_again_on_the_same_link(
    hass, padlock_b, clock, caplog, fault
):
    # 0.4.8. A DL101HA on firmware 2.1, 2026-11-20: a new link after each miss cost 2 to 35 s, or failed to form at all.
    caplog.set_level(logging.DEBUG, logger=ble_session.__name__)
    simulated = SimulatedPadlock(LOCK_B, **{fault: 1})
    entry, _, _, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1] as connect:
        await _unlock(hass)
        state = _shown(hass)
        links = connect.call_count
        await hass.config_entries.async_unload(entry.entry_id)
    assert links == 1
    assert simulated.device_info_bodies == [b"", b""]
    assert simulated.unlocked and state == "on"
    assert "device info answer on attempt 1; asking again on the same link" in caplog.text


@pytest.mark.parametrize("pause", [0.31, 0.6, 3.0])
async def test_a_login_answer_that_comes_in_bursts_is_read_whole(hass, padlock_b, clock, pause):
    # Up to 0.4.22 a login listened for 0.3 to 0.5 s after the first fragment. An answer slower than that couldn't be
    # decrypted, on any of six requests over three links, and an unlock failed with it.
    simulated = SimulatedPadlock(LOCK_B, clock=clock, answer_pause=pause)
    entry, _, _, patches = await _setup(hass, LOCK_B, simulated)
    _ticking(clock, simulated)
    with patches[0], patches[1]:
        await _unlock(hass)
        state = _shown(hass)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.device_info_bodies == [b""]  # asked once
    assert simulated.unlocked and state == "on"


def test_an_answer_has_arrived_when_every_fragment_of_it_has():
    parts = ble_protocol.fragment(bytes(113), mtu=20, protocol_version=3)
    assert len(parts) == 7  # as a DL101HA's device-info answer
    assert not any(ble_protocol.all_arrived(parts[:n]) for n in range(7))
    assert ble_protocol.all_arrived(parts)
    assert not ble_protocol.all_arrived(parts + parts[:2])  # another one has begun
    # What is left of an earlier answer, after its beginning was thrown away, is no answer to the next request.
    assert not ble_protocol.all_arrived(parts[3:])
    assert ble_protocol.all_arrived(parts[3:] + parts)


async def test_refresh_tries_inside_the_pause_and_fails_on_screen_when_unanswered(hass, padlock_b, clock):
    # 0.4.8. A DL101HA on firmware 2.1, 2026-11-20: after a failed login, Refresh presses did nothing for
    # ten minutes and said nothing. The pause is for the 12-hour poll; a press always tries.
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._read_when_heard = False
    button = er.async_get(hass).async_get_entity_id("button", DOMAIN, f"{LOCK_B['address']}_refresh")
    with patches[0], patches[1]:
        coordinator._last_connect_failure = time.monotonic()  # a login just failed
        logins = simulated.time_answers
        await coordinator.async_refresh()  # the poll: paused
        assert simulated.time_answers == logins
        await hass.services.async_call("button", "press", {"entity_id": button}, blocking=True)
        assert simulated.time_answers == logins + 1

        simulated.ignores_device_info = 99  # it stops answering
        with pytest.raises(HomeAssistantError, match="didn't answer over Bluetooth"):
            await hass.services.async_call("button", "press", {"entity_id": button}, blocking=True)
        await hass.config_entries.async_unload(entry.entry_id)


async def _logged_in_and_dropped(hass, coordinator, simulated: SimulatedPadlock) -> float:
    """Unlock (one login), drop the link as the idle timer would, book no reads; the login's fake time."""
    await _unlock(hass)
    coordinator.cancel_recheck()
    await coordinator._session.async_disconnect()
    return simulated.last_login


async def test_an_unlock_pressed_inside_the_padlocks_login_rest_waits_it_out_and_opens(hass, padlock_b, clock):
    # 0.4.9. A DL101HA on firmware 2.1, over an hour on 2026-11-20: inside about five minutes of its last
    # login it ignored 18 of 20 new ones, on every link; after that it answered 9 of 10. A press a minute
    # after a login used to fail after three links. It now waits out the profile's login_rest and opens.
    simulated = SimulatedPadlock(LOCK_B, clock=clock, rests_after_login=300)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._read_when_heard = False
    with patches[0], patches[1]:
        first = await _logged_in_and_dropped(hass, coordinator, simulated)
        clock.now += 60
        await _unlock(hass)
        state = _shown(hass)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.ignored_in_rest >= 3  # the first three links went unanswered
    assert simulated.last_login - first >= 330  # the profile's rest, from the first login
    assert simulated.dp_writes == [(6, 1, b"\x01"), (6, 1, b"\x01")]
    assert state == "on"


async def test_a_refresh_pressed_inside_the_padlocks_login_rest_waits_it_out(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B, clock=clock, rests_after_login=300)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._read_when_heard = False
    button = er.async_get(hass).async_get_entity_id("button", DOMAIN, f"{LOCK_B['address']}_refresh")
    with patches[0], patches[1]:
        first = await _logged_in_and_dropped(hass, coordinator, simulated)
        logins = simulated.time_answers
        clock.now += 30
        await hass.services.async_call("button", "press", {"entity_id": button}, blocking=True)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.time_answers == logins + 1 and simulated.last_login - first >= 330
    # Battery comes in the login report; a padlock answers the status query with nothing (0.4.9).
    assert simulated.status_queries == 0


async def test_a_read_inside_the_padlocks_login_rest_tries_once_and_starts_no_pause(hass, padlock_b, clock):
    # The reads booked after an unlock (1, 3, 6, 11 ... minutes) mustn't be stopped by a miss inside the
    # rest: the 10-minute pause after a failed login would skip the ones after it, which the padlock answers.
    simulated = SimulatedPadlock(LOCK_B, clock=clock, rests_after_login=300)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._read_when_heard = False
    with patches[0], patches[1] as connect:
        await _logged_in_and_dropped(hass, coordinator, simulated)
        logins, links = simulated.time_answers, connect.call_count
        clock.now += 60
        await coordinator.async_refresh()  # inside the rest: one link, unanswered
        assert connect.call_count == links + 1 and simulated.time_answers == logins
        clock.now += 300
        await coordinator.async_refresh()  # after it: not paused, and answered
        assert simulated.time_answers == logins + 1
        await hass.config_entries.async_unload(entry.entry_id)


async def test_a_padlock_offers_unlock_and_never_lock(hass, padlock_b, clock):
    # A DL101HA locks only when its shackle is pushed shut by hand, so its controls offer no Lock.
    # The lock entity an earlier version made is taken out of the registry.
    registry = er.async_get(hass)
    old = registry.async_get_or_create("lock", DOMAIN, f"{LOCK_B['address']}_lock").entity_id
    simulated = SimulatedPadlock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        assert entity_id is None and registry.async_get(old) is None
        assert hass.states.async_entity_ids("lock") == []
        button, sensor = _controls(hass)
        assert hass.states.get(button).attributes["friendly_name"] == f"{LOCK_B['name']} Unlock"
        assert hass.states.get(sensor).attributes["device_class"] == "lock"
        assert hass.states.get(sensor).attributes["friendly_name"] == LOCK_B["name"]
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.dp_writes == [] and simulated.pair_data is None


async def test_padlock_entities(hass, padlock_b):
    from .test_flow_and_entities import _add_first_lock

    entry = await _add_first_lock(hass, LOCK_B)
    registry = er.async_get(hass)
    ids = sorted(e.unique_id for e in er.async_entries_for_config_entry(registry, entry.entry_id))
    mac = LOCK_B["address"]
    assert ids == sorted(f"{mac}_{s}" for s in (
        "battery", "last_activity", "lock_state", "unlock", "persistent_connection", "refresh",
        "fingerprint_name", "add_fingerprint", "fingerprint", "delete_fingerprint", "fingerprints",
    )), ids
    device = dr.async_get(hass).async_get_device_by_identifier((DOMAIN, mac), entry.entry_id)
    # "DL101HA by Tuya" read as a gateway. It is Orion's padlock, model DL101HA.
    assert (device.manufacturer, device.model, device.model_id) == ("Orion", "Grid Connect fingerprint padlock", "DL101HA")
    assert device.via_device_id is None
    await hass.config_entries.async_unload(entry.entry_id)


async def test_padlock_battery_comes_from_the_padlock_and_every_report_is_answered(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B, log=LOG)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        battery, _ = _ids(hass)
        state = hass.states.get(battery)
        await hass.config_entries.async_unload(entry.entry_id)
    assert state.state == "100" and state.attributes["source"] == "bluetooth"
    # Battery comes in the login report; no status query (0.4.9).
    assert simulated.time_answers == 1 and simulated.status_queries == 0
    # Each report answered once, with its own sequence number: empty for status (0x8001), 00 for a
    # stored event (0x8003), which tells the padlock to drop it (0.4.7; a DL101HA on firmware 2.8
    # replayed an event from 11-17 at every login until then, 2026-11-20).
    assert sorted(sn for _, sn, _ in simulated.acks) == sorted(simulated.sent_reports)
    assert {(cmd, data) for cmd, _, data in simulated.acks} == {(0x8001, b""), (0x8003, b"\x00")}
    assert simulated.log == []
    assert _shown(hass) in ("off", "unavailable")


async def test_padlock_log_becomes_last_activity_once(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B, log=LOG, honours_acks=False)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    events = _events(hass)
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        _, activity = _ids(hass)
        first = hass.states.get(activity)
        # This padlock ignores the answers and hands over the same log at the next login.
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        second = hass.states.get(activity)
        await hass.config_entries.async_unload(entry.entry_id)
    assert [(e["method"], e["value"], e.get("name")) for e in events] == [
        ("alarm", 0, "wrong_finger"), ("fingerprint", 60, None)]
    assert events[1]["lock"] == LOCK_B["name"] and events[1]["address"] == LOCK_B["address"]
    assert first.state == "Fingerprint 60"
    assert first.attributes["from_log"] is True and first.attributes["method"] == "fingerprint"
    assert first.attributes["at"].startswith("2026-11-14T00:26:43")
    assert second.state == first.state and second.attributes == first.attributes
    assert simulated.time_answers == 2 and len(events) == 2


async def test_a_restored_activity_keeps_an_old_log_from_being_news(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B, log=LOG)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator.restore_activity({"dp": 12, "method": "fingerprint", "value": 60, "label": "Fingerprint 60",
                                  "at": float(T_FINGERPRINT), "from_log": True})
    events = _events(hass)
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        await hass.config_entries.async_unload(entry.entry_id)
    assert events == []
    assert coordinator.last_activity["label"] == "Fingerprint 60"


async def test_an_unlock_from_home_assistant_is_logged_once_with_who_pressed_it(hass, padlock_b, clock, hass_admin_user):
    # Last activity says who and what opened or unlocked the padlock. The padlock's
    # own log says only "Bluetooth, member N"; the press it follows is matched to the person.
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    events = _events(hass)
    with patches[0], patches[1]:
        await _unlock(hass, Context(user_id=hass_admin_user.id))
        await hass.async_block_till_done()
        _, activity = _ids(hass)
        state = hass.states.get(activity)
        await hass.config_entries.async_unload(entry.entry_id)
    assert [(e["method"], e["value"], e["who"]) for e in events] == [("bluetooth", 1, hass_admin_user.name)]
    assert state.state == f"{hass_admin_user.name}, from Home Assistant"
    assert state.attributes["who"] == hass_admin_user.name and state.attributes["by"] == "home_assistant"


async def test_an_unlock_by_an_automation_says_home_assistant(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await _unlock(hass)
        await hass.async_block_till_done()
        state = hass.states.get(_ids(hass)[1]).state
        await hass.config_entries.async_unload(entry.entry_id)
    assert state == "From Home Assistant"


async def test_a_bluetooth_unlock_nobody_pressed_here_keeps_its_member(hass, padlock_b, clock):
    # A tool on a computer, or a phone: nothing pressed in Home Assistant around then.
    simulated = SimulatedPadlock(LOCK_B, log=((int(time.time()), 19, 2, struct.pack(">I", 6)),))
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        state = hass.states.get(_ids(hass)[1])
        await hass.config_entries.async_unload(entry.entry_id)
    assert state.state == "Bluetooth, member 6" and "who" not in state.attributes


async def test_a_named_fingerprint_says_whose_it_is(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B, log=LOG)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    store = hass.data[DOMAIN]["credential_store"]
    await store.async_add_credential(member_id=1, lock_entry_id=LOCK_B["address"], cred_type=CRED_FINGERPRINT,
                                     hw_id=60, name="Alex Right thumb")
    events = _events(hass)
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        state = hass.states.get(_ids(hass)[1])
        # Renamed afterwards: the sensor follows.
        [cred] = store.get_credentials_for_lock(LOCK_B["address"])
        await store.async_delete_credential(cred.credential_id)
        await store.async_add_credential(member_id=1, lock_entry_id=LOCK_B["address"], cred_type=CRED_FINGERPRINT,
                                         hw_id=60, name="Alex left thumb")
        await hass.async_block_till_done()
        renamed = hass.states.get(_ids(hass)[1]).state
        await hass.config_entries.async_unload(entry.entry_id)
    assert state.state == "Alex Right thumb (fingerprint 60)" and state.attributes["who"] == "Alex Right thumb"
    assert events[-1]["label"] == "Alex Right thumb (fingerprint 60)"
    assert renamed == "Alex left thumb (fingerprint 60)"
    assert events[0]["label"] == "Alarm: wrong finger"



def _advert(flag: int | None) -> SimpleNamespace:
    """An advert as a proxy that asks for scan responses passes it on: the 0x07D0 data starts with the flags."""
    data = {} if flag is None else {0x07D0: bytes([flag, 0x03, 0, 0, 1, 0]) + bytes(16)}
    return SimpleNamespace(address=LOCK_B["address"], manufacturer_data=data, device=None)


async def test_a_padlock_that_asks_for_a_connection_is_read_so_last_activity_follows_at_once(hass, padlock_b, clock):
    # 0.4.5: the padlock's log reaches Home Assistant only at a login. The padlock raises the request bit
    # (0x81, seen live 2026-11-15) and Home Assistant reads it then, not at the 12-hour poll.
    simulated = SimulatedPadlock(LOCK_B, log=LOG)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._read_when_heard = False  # the startup read has its own test
    store = hass.data[DOMAIN]["credential_store"]
    await store.async_add_credential(member_id=1, lock_entry_id=LOCK_B["address"], cred_type=CRED_FINGERPRINT,
                                     hw_id=60, name="Alex Right thumb")

    async def advert(flag):
        coordinator.async_on_advert(_advert(flag))
        await background_done(hass)

    with patches[0], patches[1]:
        logins = simulated.time_answers
        # Bound, not asking, or a passive scanner's copy with no scan response: nothing is read.
        for flag in (0x80, None, 0x80):
            await advert(flag)
        assert simulated.time_answers == logins and coordinator.request_reads == 0

        # It asks: read once, at once.
        await advert(0x81)
        assert coordinator.request_reads == 1 and simulated.time_answers == logins + 1
        state = hass.states.get(_ids(hass)[1]).state
        await advert(0x81)  # still up: not a new request
        assert coordinator.request_reads == 1

        # Cleared by the login, then up again at once (a proxy with an older copy): not read twice.
        await coordinator._session.async_disconnect()
        await advert(0x80)
        await advert(0x81)
        assert coordinator.request_reads == 1

        # Later it asks again: read.
        coordinator._request_read_at -= 200
        await advert(0x80)
        await advert(0x81)
        assert coordinator.request_reads == 2
        await coordinator._session.async_disconnect()

        # A request while a fingerprint add or delete holds the padlock is left to it.
        coordinator._request_read_at -= 200
        await advert(0x80)
        async with coordinator._op_lock:
            coordinator.async_on_advert(_advert(0x81))
        await background_done(hass)
        assert coordinator.request_reads == 2
        await hass.config_entries.async_unload(entry.entry_id)
    assert state == "Alex Right thumb (fingerprint 60)"


async def test_a_request_seen_first_is_read_and_ignores_an_earlier_failed_connect(hass, padlock_b, clock):
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._read_when_heard = False
    with patches[0], patches[1]:
        coordinator._last_connect_failure = time.monotonic()  # a poll just failed
        logins = simulated.time_answers
        coordinator.async_on_advert(_advert(0x81))  # up already the first time it is seen
        await background_done(hass)
        assert simulated.time_answers == logins + 1
        await hass.config_entries.async_unload(entry.entry_id)


async def test_a_stale_flag_on_a_far_proxy_is_not_a_request(hass, padlock_b, clock):
    # 2026-11-15: the weakest proxy still carried 0x81 on fresh adverts after a login had cleared it.
    from unittest.mock import patch

    from custom_components.tuya_ble_lock import coordinator as coordinator_module

    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._read_when_heard = False
    now = 1000.0

    def seen_by(*copies):
        return [SimpleNamespace(scanner=SimpleNamespace(discovered_device_timestamps={LOCK_B["address"]: now - age}),
                                advertisement=SimpleNamespace(rssi=rssi, manufacturer_data=_advert(flag).manufacturer_data))
                for rssi, flag, age in copies]

    bt = coordinator_module.bluetooth
    with patches[0], patches[1], patch.object(bt, "MONOTONIC_TIME", return_value=now):
        coordinator.async_on_advert(_advert(0x80))
        # The far proxy's stale 0x81 reaches Home Assistant; the near one says 0x80.
        with patch.object(bt, "async_scanner_devices_by_address",
                          return_value=seen_by((-92, 0x81, 1), (-81, 0x80, 1), (-60, 0x81, 300))):
            coordinator.async_on_advert(_advert(0x81))
            await background_done(hass)
        assert coordinator.request_reads == 0  # (the -60 copy is five minutes old)
        # The near proxy says it too: a request.
        with patch.object(bt, "async_scanner_devices_by_address",
                          return_value=seen_by((-92, 0x81, 1), (-81, 0x81, 0))):
            coordinator.async_on_advert(_advert(0x81))
            await background_done(hass)
        assert coordinator.request_reads == 1
        await hass.config_entries.async_unload(entry.entry_id)


def _door_advert(control: int, padlock_flag: int | None = 0x00) -> SimpleNamespace:
    """A DL026HA advert: FD50 service data led by its frame control (0x49 bound, 0x4B asking), and 0x07D0
    data whose first byte is the security type, not a flag."""
    data = {} if padlock_flag is None else {0x07D0: bytes([padlock_flag, 0, 1, 0]) + bytes(16)}
    service = {"0000fd50-0000-1000-8000-00805f9b34fb": bytes([control, 0x00, 0x00, 0x08]) + bytes(8)}
    return SimpleNamespace(address=LOCK_B["address"], manufacturer_data=data, service_data=service, device=None)


async def test_a_door_lock_that_asks_for_a_connection_is_read(hass, clock):
    # 0.4.6: Tuya's lock firmware sends battery (data point 8) only to a logged-in client and drops it
    # when nobody is connected; a hub logs in when the FD50 flag rises (0x02, by Tuya's BLE SDK).
    simulated = SimulatedLock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._read_when_heard = False

    async def advert(info):
        coordinator.async_on_advert(info)
        await background_done(hass)

    with patches[0], patches[1]:
        await advert(_door_advert(0x49))
        await advert(_door_advert(0x49, padlock_flag=0x01))  # 0x07D0's first byte is not the flag here
        await advert(_door_advert(0x49, padlock_flag=None))  # a passive scanner's copy still carries FD50
        assert coordinator.request_reads == 0 and simulated.pair_data is None  # never logged in
        await advert(_door_advert(0x4B))
        assert coordinator.request_reads == 1 and simulated.pair_data is not None
        await hass.config_entries.async_unload(entry.entry_id)


async def test_the_startup_read_waits_for_a_proxy_to_hear_the_lock(hass, padlock_b, clock):
    # 2026-11-15: after a restart no proxy had connected when the integration loaded, so the startup
    # read was skipped and the padlock's state stayed unknown. Now it is read when a proxy first hears it.
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    await background_done(hass)
    assert coordinator._read_when_heard is True  # no proxy in the test: none has heard it
    with patches[0], patches[1]:
        logins = simulated.time_answers
        coordinator.async_on_advert(_advert(0x80))
        await background_done(hass)
        assert simulated.time_answers == logins + 1 and coordinator._read_when_heard is False
        assert hass.states.get(_controls(hass)[1]).state in ("on", "off")  # locked or unlocked, no longer unknown
        await coordinator._session.async_disconnect()
        coordinator.async_on_advert(_advert(0x80))
        await background_done(hass)
        assert simulated.time_answers == logins + 1  # once
        await hass.config_entries.async_unload(entry.entry_id)


def test_v3_report_layouts():
    # Two frames exactly as a DL101HA sent them on 2026-11-14 (no secret in either).
    stamp, dps, answer = parse_v3_report(0x8003, bytes.fromhex("016af7a8c415040100"))
    assert (stamp, answer) == (T_WRONG_FINGER, b"")
    assert [(d["id"], d["type"], d["raw"]) for d in dps] == [(21, 4, b"\x00")]
    stamp, dps, _ = parse_v3_report(0x8003, bytes.fromhex("016af7aac313020400000001"))
    assert stamp == T_FINGERPRINT and [(d["id"], d["raw"]) for d in dps] == [(19, b"\x00\x00\x00\x01")]

    # Time as 13 digits of milliseconds.
    stamp, dps, _ = parse_v3_report(0x8003, b"\x00" + str(T_FINGERPRINT * 1000).encode() + _klv(12, 2, b"\x00\x00\x00\x3c"))
    assert stamp == T_FINGERPRINT and dps[0]["id"] == 12

    # Signed reports are answered with their own sequence number and flags.
    stamp, dps, answer = parse_v3_report(0x8004, b"\x00\x07\x00" + _klv(8, 2, b"\x00\x00\x00\x50"))
    assert stamp is None and answer == b"\x00\x07\x00\x00" and dps[0]["raw"] == b"\x00\x00\x00\x50"
    stamp, dps, answer = parse_v3_report(0x8005, b"\x00\x08\x01" + b"\x01" + struct.pack(">I", T_WRONG_FINGER) + _klv(21, 4, b"\x0a"))
    assert stamp == T_WRONG_FINGER and answer == b"\x00\x08\x01\x00" and dps[0]["raw"] == b"\x0a"

    # A time that can't be read gives no data points, and the report is still answered.
    assert parse_v3_report(0x8003, b"\x07\x00") == (None, [], b"")
    assert parse_v3_report(0x8001, _klv(47, 1, b"\x01"))[1][0]["raw"] == b"\x01"
