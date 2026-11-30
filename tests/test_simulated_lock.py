"""The whole chain against a simulated lock: stored record -> handshake -> encrypted unlock command.

The simulated lock is the other end of the protocol, built from the same framing code: it only answers
a session that proves it holds the lock's login key, and only reports its bolt moving when the unlock
command carries its own prefix and check code. It can't show what a real DL026HA does.
"""

from __future__ import annotations

import asyncio
import hashlib
import struct
import time
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from homeassistant.helpers import entity_registry as er
from homeassistant.util import dt as dt_util

from custom_components.tuya_ble_lock import ble_protocol, ble_session
from custom_components.tuya_ble_lock import coordinator as coordinator_module
from custom_components.tuya_ble_lock.const import DOMAIN

from .conftest import LOCK_A, LOCK_B
from .test_flow_and_entities import _add_first_lock

SRAND = bytes.fromhex("a1b2c3d4e5f6")


class Clock:
    """Stands in for time and asyncio.sleep inside ble_session so waits cost nothing."""

    def __init__(self) -> None:
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    async def sleep(self, delay: float) -> None:
        self.now += delay
        await asyncio.sleep(0)

    def __getattr__(self, name):  # everything else is the real module's
        return getattr(self._real, name)


def fake_modules(clock: Clock):
    fake_time = Clock.__new__(Clock)
    fake_time.__dict__.update(_real=time, now=None)
    fake_time.monotonic = clock.monotonic
    fake_asyncio = Clock.__new__(Clock)
    fake_asyncio.__dict__.update(_real=asyncio, now=None)
    fake_asyncio.sleep = clock.sleep
    return fake_time, fake_asyncio


class SimulatedLock:
    """A bound FD50 lock as seen through a Bleak client."""

    def __init__(self, lock: dict, asks_time: bool = False) -> None:
        self.lock = lock
        # A real DL026HA asks the time (0x8011) with its pair answer (HCI snoop, 2026-11-30).
        self.asks_time = asks_time
        self.received: list[int] = []
        self.dp_sns: list[int] = []
        self.time_answer: bytes | None = None
        self.login_key = lock["local_key"][:6].encode()
        # A lock with a sec_key answers only the newer login: flags 14 and 15.
        self.material = (lock["local_key"] + lock["sec_key"]).encode() if lock.get("sec_key") else self.login_key
        self.f_login, self.f_session = (14, 15) if lock.get("sec_key") else (4, 5)
        self.keys = {self.f_login: hashlib.md5(self.material).digest()}
        self.seq = ble_protocol.SequenceCounter()
        self.pending: list[bytes] = []
        self.notify = None
        self.is_connected = True
        self.pair_data: bytes | None = None
        self.dp_writes: list[tuple[int, int, bytes]] = []
        self.unlocked = False
        self.status_queries = 0
        # What a status query (0x0003) gets: a battery report, or None for the real DL026HA's bare 00
        # (2026-11-30). The login asks once from 0.4.16, so a lock raising its own report says None.
        self.query_battery: int | None = 77
        self.services = self

    # -- what ble_session asks of a client --
    def __iter__(self):
        return iter(())

    def get_characteristic(self, uuid):
        return object()

    async def start_notify(self, uuid, callback):
        self.notify = callback

    async def stop_notify(self, uuid):
        pass

    async def disconnect(self):
        self.is_connected = False

    async def write_gatt_char(self, uuid, data, response=False):
        self.pending.append(bytes(data))
        frames = ble_protocol.parse_frames(self.keys, self.pending)
        if not frames:
            return
        self.pending.clear()
        for frame in frames:
            self._handle(frame)

    # -- the lock's side of the protocol --
    def _send(self, code: int, data: bytes, sec_flag: int, ack_sn: int = 0) -> None:
        raw = ble_protocol.TuyaBleFrame(sn=self.seq.next(), ack_sn=ack_sn, code=code, data=data).to_bytes()
        encrypted = ble_protocol.encrypt_frame(self.keys[sec_flag], sec_flag, raw)
        for part in ble_protocol.fragment(encrypted, mtu=20, protocol_version=4):
            self.notify(None, part)

    def _report(self, dp_id: int, dp_type: int, value: bytes) -> None:
        klv = struct.pack(">HBH", dp_id, dp_type, len(value)) + value
        self._send(0x8006, bytes(4) + b"\x00\x80" + klv, self.f_session)

    def _handle(self, frame: dict) -> None:
        cmd, data = frame["cmd"], frame["data"]
        self.received.append(cmd)
        if cmd == 0x0000 and frame["sec_flag"] == self.f_login:
            self.device_info_body = data
            self.keys[self.f_session] = hashlib.md5(self.material + SRAND).digest()
            self._send(0x0000, bytes(6) + SRAND + bytes(20), self.f_login, ack_sn=frame["sn"])
        elif cmd == 0x0001 and frame["sec_flag"] == self.f_session:
            self.pair_data = data
            self._send(0x0001, b"\x00", self.f_session, ack_sn=frame["sn"])
            if self.asks_time:
                self._send(0x8011, b"", self.f_session)
        elif cmd == 0x8011 and frame["sec_flag"] == self.f_session:
            self.time_answer = data
        elif cmd == 0x0027 and frame["sec_flag"] == self.f_session:
            dp_id, dp_type, length = struct.unpack(">BBH", data[5:9])
            value = data[9 : 9 + length]
            self.dp_writes.append((dp_id, dp_type, value))
            self.dp_sns.append(int.from_bytes(data[1:5], "big"))
            expected = self.lock["central"].to_bytes(2, "big") + b"\xff\xff" + self.lock["code"]
            if dp_id == 71 and value[:12] == expected:
                self.unlocked = value[12] == 1
                self._report(47, 1, bytes([value[12]]))
            elif dp_id == 33:
                # Auto-lock on (1) locks the bolt at once; off (0) holds it open.
                self.unlocked = value[0] == 0
                self._report(33, 1, value)
                self._report(47, 1, bytes([self.unlocked]))
        elif cmd == 0x0003 and frame["sec_flag"] == self.f_session:
            self.status_queries += 1
            if self.query_battery is None:
                self._send(0x0003, b"\x00", self.f_session, ack_sn=frame["sn"])
            else:
                self._report(8, 2, struct.pack(">I", self.query_battery))


@pytest.fixture
def clock():
    clock = Clock()
    fake_time, fake_asyncio = fake_modules(clock)
    with patch.object(ble_session, "time", fake_time), patch.object(ble_session, "asyncio", fake_asyncio):
        yield clock


async def _setup(hass, lock, simulated):
    entry = await _add_first_lock(hass, lock)
    entity_id = er.async_get(hass).async_get_entity_id("lock", DOMAIN, f"{lock['address']}_lock")
    coordinator = entry.runtime_data.coordinators[lock["address"]]

    async def connect(**kwargs):
        simulated.is_connected = True
        return simulated

    patches = (
        patch.object(ble_session.bluetooth, "async_ble_device_from_address",
                     return_value=SimpleNamespace(address=lock["address"], details={})),
        patch.object(ble_session, "establish_connection", side_effect=connect),
    )
    return entry, entity_id, coordinator, patches


async def test_unlock_reaches_the_lock_with_its_own_key_and_code(hass, clock):
    simulated = SimulatedLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        assert hass.states.get(entity_id).state == "unlocked"
        # This model opens on any DP 71 message, so Lock turns passage mode off instead.
        await hass.services.async_call("lock", "lock", {"entity_id": entity_id}, blocking=True)
        assert hass.states.get(entity_id).state == "locked"
        await hass.config_entries.async_unload(entry.entry_id)

    # The pairing message is uuid + login key + virtual id, padded to 44 bytes, then the member
    # slot, and the device-info request says 00 f3: both as Smart Life logs in to a DL026HA (0.4.15).
    expected_pair = LOCK_B["uuid"].encode() + LOCK_B["local_key"][:6].encode() + LOCK_B["id"].encode()
    assert simulated.pair_data == (expected_pair + bytes(44))[:44] + b"\x00\x02"
    assert simulated.device_info_body[:2] == b"\x00\xf3"

    (dp1, type1, unlock), lock = simulated.dp_writes
    assert (dp1, type1) == (71, 0)
    assert lock == (33, 1, b"\x01")
    assert unlock[:13] == bytes.fromhex("0002ffff") + LOCK_B["code"] + b"\x01"
    assert len(unlock) == 19 and unlock[-2:] == b"\x00\x00"
    assert abs(struct.unpack(">I", unlock[13:17])[0] - time.time()) < 60
    assert simulated.unlocked is False


async def test_a_refresh_asks_the_lock_for_its_battery(hass, clock):
    # Off for the DL026HA (it answers with nothing), so the profile is switched on here.
    simulated = SimulatedLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator._profile["entities"]["battery_sensor"]["query_status"] = True
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        battery = er.async_get(hass).async_get_entity_id("sensor", DOMAIN, f"{LOCK_B['address']}_battery")
        # One from the login (0.4.16, as Smart Life asks a DL026HA) and the refresh's own.
        assert simulated.status_queries == 2
        assert hass.states.get(battery).state == "77"
        await hass.config_entries.async_unload(entry.entry_id)


async def test_a_host_booted_a_minute_ago_still_reads_its_locks(hass, clock):
    # 0.4.18. time.monotonic() counts from the host's boot. Up to 0.4.17 "never failed" was stored as 0.0,
    # so on a host up for less than the 10-minute pause after a failed login every read looked like it
    # came straight after a failure and was skipped: the first reads after a Home Assistant machine
    # boots, and every read on a fresh CI runner.
    clock.now = 60.0
    fake_time, _ = fake_modules(clock)
    simulated = SimulatedLock(LOCK_B)
    with patch.object(coordinator_module, "time", fake_time):
        entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
        with patches[0], patches[1]:
            await coordinator.async_refresh()
            await hass.async_block_till_done()
            assert simulated.pair_data is not None
            await hass.config_entries.async_unload(entry.entry_id)


async def test_a_lock_with_a_different_key_is_never_commanded(hass, clock):
    # Home Assistant holds lock A's record; the device answering is keyed as lock B.
    simulated = SimulatedLock(dict(LOCK_B, address=LOCK_A["address"]))
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_A, simulated)
    with patches[0], patches[1]:
        with pytest.raises(Exception):
            await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.pair_data is None
    assert simulated.dp_writes == []
    assert hass.states.get(entity_id).state in ("unknown", "unavailable")


async def test_upstreams_fixed_code_would_not_have_moved_this_lock(hass, clock):
    simulated = SimulatedLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    # Drop the per-lock code so the coordinator falls back to upstream's 0001 ffff 12345678.
    coordinator._device_data.pop("unlock_prefix")
    coordinator._device_data.pop("check_code")
    with patches[0], patches[1]:
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        state = hass.states.get(entity_id).state
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.dp_writes[0][2][:12] == bytes.fromhex("0001ffff") + b"12345678"
    assert simulated.unlocked is False
    assert state == "unknown"


async def test_login_probe_reports_which_request_shape_is_answered(hass, clock):
    simulated = SimulatedLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        answer = await hass.services.async_call(
            DOMAIN, "probe_login", {"device_id": LOCK_B["address"]}, blocking=True, return_response=True
        )
        await hass.config_entries.async_unload(entry.entry_id)
    by_name = {r["variant"]: r for r in answer["results"]}
    assert set(by_name) == {v[0] for v in ble_session.TuyaBLELockSession.PROBE_VARIANTS}
    first = by_name["fd50, ha old key, v4, mtu"]
    assert first["connected"] and first["notifications"] > 0
    assert first["decoded"][0]["cmd"] == 0 and first["decoded"][0]["sec_flag"] == 4
    assert by_name["fd50, sec key, v4, mtu"]["error"] == "no key for this variant"
    assert by_name["fd50, app old key, v4, mtu"]["error"] == "no key for this variant"
    assert "gatt" in first
    assert "tuya_device" not in answer  # 0.4.12: nothing read from the Tuya integration
    # The probe never gets as far as pairing or a command.
    assert simulated.pair_data is None and simulated.dp_writes == []
    assert "srand" not in str(answer) and LOCK_B["local_key"][:6] not in str(answer)


async def test_a_lock_with_a_sec_key_is_logged_in_to_with_both_keys(hass, clock):
    lock = dict(LOCK_B, sec_key="s3cBBBBBBBBBBBBB")
    simulated = SimulatedLock(lock)
    entry, entity_id, coordinator, patches = await _setup(hass, lock, simulated)
    assert coordinator._device_data["sec_key"] == lock["sec_key"]
    with patches[0], patches[1]:
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        assert hass.states.get(entity_id).state == "unlocked"
        await hass.config_entries.async_unload(entry.entry_id)
    # The pairing message still carries the six-character login key.
    assert simulated.pair_data[16:22] == lock["local_key"][:6].encode()
    assert simulated.dp_writes[0][0] == 71


async def test_the_old_login_gets_no_answer_from_a_sec_key_lock(hass, clock):
    # Home Assistant's record has no sec_key; the lock wants one. This is the silence seen on 2026-11-10.
    simulated = SimulatedLock(dict(LOCK_B, sec_key="s3cBBBBBBBBBBBBB"))
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        with pytest.raises(Exception):
            await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.pair_data is None and simulated.dp_writes == []


async def test_keys_imported_from_the_phone_app_api_are_kept_and_used(hass, clock):
    # Seen on a DL026HA, 2026-11-10: the lock answers the old login cut from the
    # phone-app API's local key, and stays silent for the Tuya integration's.
    from custom_components.tuya_ble_lock.device_store import DeviceStore

    app_key = "appKEYappKEY1234"
    simulated = SimulatedLock(dict(LOCK_B, local_key=app_key))
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    store = DeviceStore(hass)
    await store.async_load()
    await store.async_update_device(
        LOCK_B["address"], login_key=app_key[:6].encode().hex(), local_key=app_key,
        sec_key="s3cBBBBBBBBBBBBB", key_source="app", login_scheme="old",
    )
    with patches[0], patches[1]:
        await hass.config_entries.async_reload(entry.entry_id)
        await hass.async_block_till_done()
        data = entry.runtime_data.coordinators[LOCK_B["address"]]._device_data
        assert data["login_key"] == app_key[:6].encode().hex() and data["local_key"] == app_key
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        assert hass.states.get(entity_id).state == "unlocked"
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.pair_data[16:22] == app_key[:6].encode()


async def test_login_runs_in_smart_lifes_order(hass, clock):
    # 0.4.16, from the HCI snoop of 2026-11-30: the status query goes between the pair answer and the
    # time answer, the time answer carries the offset in force, and writes are numbered from 1.
    simulated = SimulatedLock(LOCK_B, asks_time=True)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.received[:4] == [0x0000, 0x0001, 0x0003, 0x8011]
    stamp, tz = simulated.time_answer[:-2], struct.unpack(">h", simulated.time_answer[-2:])[0]
    assert abs(int(stamp) / 1000 - time.time()) < 60
    assert tz == ble_session._tz_hundredths(dt_util.now())
    assert simulated.dp_sns[0] == 1 and simulated.dp_sns == sorted(simulated.dp_sns)


def test_time_answer_zone_follows_daylight_saving():
    from datetime import datetime, timedelta, timezone
    from zoneinfo import ZoneInfo

    # A zone at UTC+10:30 in summer and UTC+09:30 in winter. Smart Life sent 04 1a (+10:30) there in summer
    # (2026-11-30); upstream sent 03 b6 (+9:30), the standard offset, all year.
    plus_10_30 = timezone(timedelta(hours=10, minutes=30))
    plus_9_30 = timezone(timedelta(hours=9, minutes=30))
    assert ble_session._tz_hundredths(datetime(2026, 11, 30, 16, 20, tzinfo=plus_10_30)) == 0x041A
    assert ble_session._tz_hundredths(datetime(2026, 6, 30, 16, 20, tzinfo=plus_9_30)) == 950
    # A real zone's daylight saving: Denver is at -6:00 in June, not its standard -7:00.
    assert ble_session._tz_hundredths(datetime(2026, 6, 30, 16, 20, tzinfo=ZoneInfo("America/Denver"))) == -600


def test_v4_writes_carry_their_number():
    # The lock echoes it: Smart Life's first write of a session was answered 00 00000001 00.
    assert ble_protocol.build_v4_dp(69, 0, b"\x01", 1)[:6] == bytes.fromhex("000000000145")
    assert ble_protocol.build_v4_dp(33, 1, b"\x01")[:5] == bytes(5)


class HeldOpenLock(SimulatedLock):
    """Reports passage mode on (33 = 0) and the bolt open with its login, as a DL026HA held in passage mode does."""

    def __init__(self, lock: dict, report_passage: bool = True) -> None:
        super().__init__(lock)
        self.report_passage = report_passage

    def _handle(self, frame: dict) -> None:
        super()._handle(frame)
        if frame["cmd"] == 0x0001 and self.report_passage:
            self._report(33, 1, b"\x00")
            self._report(47, 1, b"\x01")


async def test_unlock_on_a_door_held_open_sends_nothing(hass, clock):
    # 0.4.17: any data point 71 ends a DL026HA's passage mode and it locks (seen 2026-11-30).
    simulated = HeldOpenLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        state = hass.states.get(entity_id).state
        await hass.config_entries.async_unload(entry.entry_id)
    assert [w for w in simulated.dp_writes if w[0] == 71] == []
    assert state == "unlocked"


async def test_a_stale_passage_reading_still_unlocks(hass, clock):
    # Passage mode ended at the door (a fingerprint) isn't heard until the next read: a held-open value
    # from an earlier login must not stop the unlock.
    simulated = HeldOpenLock(LOCK_B, report_passage=False)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    coordinator.state["auto_lock"] = False
    with patches[0], patches[1]:
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        await hass.config_entries.async_unload(entry.entry_id)
    assert [w[0] for w in simulated.dp_writes][:1] == [71]
