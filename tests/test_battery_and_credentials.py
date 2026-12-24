"""Battery from the lock itself, and fingerprints added and removed from Home Assistant (0.2.0).

Against a simulated lock built on test_simulated_lock's. Where Tuya's reference leaves a layout open (a
0x8007 report, a member-list packet) the simulation picks one; what a real DL026HA sends is checked live.
"""

from __future__ import annotations

import struct
import time

import pytest
from homeassistant.core import callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er

from custom_components.tuya_ble_lock import ble_session
from custom_components.tuya_ble_lock.ble_protocol import parse_dp_report_with_time
from custom_components.tuya_ble_lock.const import DOMAIN

from .conftest import LOCK_B
from .test_simulated_lock import SimulatedLock, _setup, clock  # noqa: F401 - clock is a fixture

NEW_HW_ID = 7


class RecordingLock(SimulatedLock):
    """Answers data point 69 with its battery, and handles 1, 2 and 54 the way Tuya's reference reads."""

    def __init__(self, lock: dict, battery: int = 64, timed: bool = True, enrols: bool = True,
                 asks_for_record: bool = False) -> None:
        super().__init__(lock)
        self.battery = battery
        self.timed = timed
        self.enrols = enrols
        self.asks_for_record = asks_for_record
        self.fingerprints: dict[int, int] = {}

    def _report_timed(self, dp_id: int, dp_type: int, value: bytes) -> None:
        klv = struct.pack(">HBH", dp_id, dp_type, len(value)) + value
        stamp = struct.pack(">I", int(time.time()) - 3600)
        self._send(0x8007, bytes(4) + b"\x00\x80" + b"\x01" + stamp + klv, self.f_session)

    def _handle(self, frame: dict) -> None:
        cmd, data = frame["cmd"], frame["data"]
        if cmd == 0x0001 and frame["sec_flag"] == self.f_session and self.asks_for_record:
            super()._handle(frame)
            self._report(69, 0, b"\x00\x01\x01")  # peripheral 0001 has records to report
            return
        if not (cmd == 0x0027 and frame["sec_flag"] == self.f_session):
            super()._handle(frame)
            return
        dp_id, dp_type, length = struct.unpack(">BBH", data[5:9])
        value = data[9 : 9 + length]
        if dp_id not in (1, 2, 54, 69):
            super()._handle(frame)
            return
        self.dp_writes.append((dp_id, dp_type, value))
        central = self.lock["central"].to_bytes(2, "big")
        if dp_id == 69:
            # The order Smart Life used on a real DL026HA (2026-11-30): ff ff, the member, the check
            # code, 00. The unlock order (member, ff ff) gets no answer, as the real lock gave none.
            if (value[:2] == b"\xff\xff" and value[2:4] in (central, b"\x00\x01")
                    and value[4:12] == self.lock["code"] and value[12:] == b"\x00"):
                battery = struct.pack(">I", self.battery)
                if self.timed:
                    self._report_timed(8, 2, battery)
                else:
                    self._report(8, 2, battery)
        elif dp_id == 54:
            # The whole list whatever types were asked for, 4 bytes a method, as three DL026HAs did.
            listing = b"".join(bytes([hw, 0x03, member, 0x01]) for hw, member in sorted(self.fingerprints.items()))
            self._report(54, 0, b"\x00\x00" + listing)
            self._report(54, 0, b"\x01\x01")
        elif dp_id == 1:
            ctype, stage, admin, member = value[:4]
            if stage != 0x00 or not self.enrols:
                return
            self._report(1, 0, bytes([ctype, 0x00, admin, member, 0xFF, 6, 0x00]))
            for touch in range(1, 7):
                self._report(1, 0, bytes([ctype, 0xFC, admin, member, 0xFF, touch, 0x00]))
            self._report(1, 0, bytes([ctype, 0xFF, admin, member, NEW_HW_ID, 6, 0x00]))
            self.fingerprints[NEW_HW_ID] = member
        elif dp_id == 2:
            member, hw = value[3], value[4]
            result = 0xFF if self.fingerprints.get(hw) == member else 0x01
            self.fingerprints.pop(hw, None) if result == 0xFF else None
            self._report(2, 0, value[:6] + bytes([result]))


def _writes(simulated, dp_id):
    return [v for d, _, v in simulated.dp_writes if d == dp_id]


def _expected_ack(lock, peripheral=None):
    return b"\xff\xff" + (peripheral or lock["central"].to_bytes(2, "big")) + lock["code"] + b"\x00"


def test_record_answer_matches_the_smart_life_capture():
    """Smart Life's data point 69 on 2026-11-30 (ff ff, member 0001, code, 00), with a stand-in code: not the default, which is never sent."""
    from custom_components.tuya_ble_lock.coordinator import TuyaBLELockCoordinator

    coordinator = object.__new__(TuyaBLELockCoordinator)
    coordinator._device_data = {"unlock_prefix": "0001ffff", "check_code": b"86420975".hex()}
    coordinator._warned_default_code = False
    assert coordinator._record_ack_payload() == bytes.fromhex("ffff0001") + b"86420975" + b"\x00"
    assert coordinator._record_ack_payload(b"\x00\x05") == bytes.fromhex("ffff0005") + b"86420975" + b"\x00"


@pytest.mark.parametrize("timed", [True, False])
async def test_a_refresh_answers_record_and_takes_battery_from_the_lock(hass, clock, timed):
    simulated = RecordingLock(LOCK_B, timed=timed)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        battery = er.async_get(hass).async_get_entity_id("sensor", DOMAIN, f"{LOCK_B['address']}_battery")
        state = hass.states.get(battery)
        await hass.config_entries.async_unload(entry.entry_id)
    assert _writes(simulated, 69) == [_expected_ack(LOCK_B)]
    assert state.state == "64"
    assert state.attributes["source"] == "bluetooth"
    assert "reported_at" in state.attributes
    assert not _writes(simulated, 71) and not _writes(simulated, 33)


async def test_the_lock_asking_for_an_answer_gets_one(hass, clock):
    simulated = RecordingLock(LOCK_B, asks_for_record=True)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        async with coordinator._op_lock:
            await coordinator._async_ensure_connected()
        await hass.async_block_till_done()
        await coordinator._session.async_watch(2.0)
        await hass.config_entries.async_unload(entry.entry_id)
    assert _writes(simulated, 69) == [_expected_ack(LOCK_B, peripheral=b"\x00\x01")]
    assert coordinator.state["battery_percent"] == 64


async def test_a_lock_command_never_sends_the_record_answer(hass, clock):
    simulated = RecordingLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        await hass.config_entries.async_unload(entry.entry_id)
    assert [d for d, _, _ in simulated.dp_writes] == [71]


async def test_a_report_between_commands_is_not_lost(hass, clock):
    simulated = RecordingLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        async with coordinator._op_lock:
            await coordinator._async_ensure_connected()
        coordinator.state["motor_state"] = False
        # Someone opens the door by fingerprint while the link is up and nobody is collecting.
        simulated._report(47, 1, b"\x01")
        await coordinator.async_set_volume(1)
        await hass.config_entries.async_unload(entry.entry_id)
    assert coordinator.state["motor_state"] is True


async def test_fingerprint_enrolment_in_a_chosen_member_slot(hass, clock):
    simulated = RecordingLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    events = []
    # A callback, so it runs in the loop: Home Assistant gives a plain function to its thread pool, out of order.
    hass.bus.async_listen(f"{DOMAIN}_enrollment", callback(lambda e: events.append(e.data)))
    with patches[0], patches[1]:
        answer = await hass.services.async_call(
            DOMAIN, "add_fingerprint", {"device_id": LOCK_B["address"], "member_id": 3},
            blocking=True, return_response=True,
        )
        await hass.async_block_till_done()
        listed = await hass.services.async_call(
            DOMAIN, "list_credentials", {"device_id": LOCK_B["address"]}, blocking=True, return_response=True,
        )
        await hass.config_entries.async_unload(entry.entry_id)
    assert answer["member_id"] == 3 and answer["hw_id"] == NEW_HW_ID
    # The member list is asked for first, as upstream does, then the enrolment.
    assert _writes(simulated, 54) == [b"\x03\x01\x02"]
    (payload,) = _writes(simulated, 1)
    assert payload[:5] == bytes([0x03, 0x00, 0x00, 3, 0xFF]) and len(payload) == 24
    assert [e["stage"] for e in events] == ["STARTED"] + ["IN_PROGRESS"] * 6 + ["COMPLETE"]
    assert [e["count"] for e in events][1:7] == [1, 2, 3, 4, 5, 6]
    (cred,) = listed["credentials"]
    assert (cred["member_id"], cred["hw_id"], cred["type"]) == (3, NEW_HW_ID, "fingerprint")
    assert not _writes(simulated, 71) and not _writes(simulated, 33)


async def test_the_cloud_id_is_appended_only_when_given(hass, clock):
    simulated = RecordingLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        await hass.services.async_call(
            DOMAIN, "add_fingerprint", {"device_id": LOCK_B["address"], "member_id": 4, "unique_id": 0x1234},
            blocking=True, return_response=True,
        )
        await hass.config_entries.async_unload(entry.entry_id)
    (payload,) = _writes(simulated, 1)
    assert len(payload) == 26 and payload[-2:] == b"\x12\x34"


async def test_an_unanswered_enrolment_is_cancelled_and_raises(hass, clock):
    simulated = RecordingLock(LOCK_B, enrols=False)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        with pytest.raises(HomeAssistantError, match="never answered"):
            await hass.services.async_call(
                DOMAIN, "add_fingerprint", {"device_id": LOCK_B["address"], "member_id": 3, "timeout": 20},
                blocking=True, return_response=True,
            )
        await hass.config_entries.async_unload(entry.entry_id)
    start, cancel = _writes(simulated, 1)
    assert start[1] == 0x00 and cancel == bytes([0x03, 0xFE, 0x00, 3, 0xFF])


async def test_delete_one_fingerprint_by_its_numbers(hass, clock):
    simulated = RecordingLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    target = {"device_id": LOCK_B["address"], "member_id": 3, "hw_id": NEW_HW_ID, "cred_type": "fingerprint"}
    with patches[0], patches[1]:
        await hass.services.async_call(
            DOMAIN, "add_fingerprint", {"device_id": LOCK_B["address"], "member_id": 3},
            blocking=True, return_response=True,
        )
        gone = await hass.services.async_call(DOMAIN, "delete_credential", target, blocking=True, return_response=True)
        again = await hass.services.async_call(DOMAIN, "delete_credential", target, blocking=True, return_response=True)
        listed = await hass.services.async_call(
            DOMAIN, "list_credentials", {"device_id": LOCK_B["address"]}, blocking=True, return_response=True,
        )
        await hass.config_entries.async_unload(entry.entry_id)
    # Always method 01, one named method: never 00, which deletes all a member holds.
    assert _writes(simulated, 2) == [bytes([0x03, 0x00, 0x00, 3, NEW_HW_ID, 0x01])] * 2
    assert gone["results"][0]["result"] == "ok"
    assert again["results"][0]["result"] == "not_found"
    assert listed["credentials"] == [] and simulated.fingerprints == {}


async def test_list_credentials_can_ask_the_lock(hass, clock):
    simulated = RecordingLock(LOCK_B)
    simulated.fingerprints = {0: 1, 1: 1, 2: 2, 3: 2}  # what two DL026HAs held on 2026-11-13
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        answer = await hass.services.async_call(
            DOMAIN, "list_credentials", {"device_id": LOCK_B["address"], "from_lock": True},
            blocking=True, return_response=True,
        )
        await hass.config_entries.async_unload(entry.entry_id)
    lock = answer["lock"]
    assert lock["packets"] == [{"seq": 0, "data": "00030101010301010203020103030201"}]
    assert lock["finished"] is True and lock["total"] == 1
    assert [(m["hw_id"], m["type"], m["member_id"]) for m in lock["methods"]] == [
        (0, "fingerprint", 1), (1, "fingerprint", 1), (2, "fingerprint", 2), (3, "fingerprint", 2)]
    assert [d for d, _, _ in simulated.dp_writes] == [54]


def test_sync_records_that_do_not_fit_stay_hex_only():
    from custom_components.tuya_ble_lock.ble_commands import parse_sync_packets
    odd = parse_sync_packets([b"\x00\x00\x03\x01\x05", b"\x01\x01"])
    assert odd["packets"] == [{"seq": 0, "data": "030105"}] and "methods" not in odd
    split = parse_sync_packets([b"\x00\x01\x02\x03\x02\x01", b"\x00\x00\x00\x03\x01\x01", b"\x01\x02"])
    assert [m["hw_id"] for m in split["methods"]] == [0, 2]


async def test_probe_session_returns_every_frame_and_no_secret(hass, clock):
    simulated = RecordingLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        answer = await hass.services.async_call(
            DOMAIN, "probe_session",
            {"device_id": LOCK_B["address"], "steps": ["record", "query:08", "sync"], "hold": 5},
            blocking=True, return_response=True,
        )
        await hass.config_entries.async_unload(entry.entry_id)
    assert answer["connected"] and [s["step"] for s in answer["steps"]] == ["record", "query:08", "sync"]
    timed = [f for f in answer["frames"] if f.get("cmd") == "0x8007"]
    assert timed and timed[0]["dps"][0]["id"] == 8 and timed[0]["time"]
    sent = [f["sent"] for f in answer["frames"] if f["dir"] == "out"]
    # The login's own status query comes first (0.4.16, Smart Life's order for the DL026HA).
    assert sent[0] == "0x0003 (login)" and sent[1].startswith("dp 69 ") and "0x0003 08" in sent
    # 64 came with the record answer; the base simulation then answers the status query with 77.
    assert answer["battery_percent"] == 77
    assert answer["steps"][2]["lock"]["finished"] is True
    text = str(answer)
    assert LOCK_B["code"].decode() not in text and LOCK_B["code"].hex() not in text
    assert {d for d, _, _ in simulated.dp_writes} == {54, 69}


def test_report_with_time_layouts():
    klv = struct.pack(">HBH", 8, 2, 4) + struct.pack(">I", 55)
    head = bytes(4) + b"\x00\x80"
    stamp, dps = parse_dp_report_with_time(head + b"\x00" + b"1731456000123" + klv)
    assert stamp == 1731456000 and dps[0]["id"] == 8 and dps[0]["raw"] == struct.pack(">I", 55)
    stamp, dps = parse_dp_report_with_time(head + b"\x01" + struct.pack(">I", 1731456000) + klv)
    assert stamp == 1731456000 and dps[0]["id"] == 8
    assert parse_dp_report_with_time(head + b"\x01\x00\x00\x00\x05" + klv) == (None, [])
    assert parse_dp_report_with_time(b"\x00\x01") == (None, [])


def test_masking_keeps_check_codes_out():
    assert ble_session.mask_bytes(b"\x00\x02\xff\xff24681357\x00") == "0002ffff" + "**" * 8 + "00"
    stamp = b"1731456000123"
    assert ble_session.mask_bytes(stamp) == stamp.hex()
    assert ble_session.mask_dp(71, bytes(4) + b"abcdefgh" + b"\x01") == "00000000" + "**" * 8 + "01"


async def test_probe_login_overrides_last_one_login(hass, clock):
    simulated = RecordingLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        answer = await hass.services.async_call(
            DOMAIN, "probe_session",
            {"device_id": LOCK_B["address"], "hold": 0,
             "login": {"status_query": False, "auto_push_wait": 5, "post_info_wait": 3.5}},
            blocking=True, return_response=True,
        )
        session = coordinator._session
        after = (session._login_status_query, session._auto_push_wait, session._post_info_wait)
        await hass.config_entries.async_unload(entry.entry_id)
    assert answer["connected"] and simulated.status_queries == 0
    assert not [f for f in answer["frames"] if f["dir"] == "out"]
    assert after == (True, 0.5, 0.0)  # back to the DL026HA profile once the probe's login is done
