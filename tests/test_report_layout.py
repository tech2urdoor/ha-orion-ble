"""Reports read as Tuya's BLE SDK lays them out (0.4.6, 2026-11-15).

tuya_ble_dp_data_send (SDK v4) builds a 0x8006 report as [version][sn 4][flags][mode] then data points
[id 1][type 1][len 2][value]. The integration used to read a 2-byte id from byte 6, folding the mode byte into
the id, so a battery report sent for the cloud only (mode 1) arrived as data point 264 and was dropped.
"""
from __future__ import annotations

import struct
import time

from homeassistant.helpers import entity_registry as er

from custom_components.tuya_ble_lock.ble_protocol import (
    parse_dp_report,
    parse_dp_report_with_time,
    report_answer,
)
from custom_components.tuya_ble_lock.const import DOMAIN

from .conftest import LOCK_B
from .test_simulated_lock import SimulatedLock, _setup, clock  # noqa: F401 - clock is a fixture

SN = struct.pack(">I", 0x0102)


def _sdk_report(mode: int, *dps: tuple[int, int, bytes], answer: bool = False) -> bytes:
    body = b"".join(struct.pack(">BBH", dp, kind, len(value)) + value for dp, kind, value in dps)
    return b"\x00" + SN + (b"\x00" if answer else b"\x80") + bytes([mode]) + body


def test_battery_sent_for_the_cloud_only_reads_as_data_point_8():
    dps = parse_dp_report(_sdk_report(1, (8, 2, struct.pack(">I", 71))))
    assert [(d["id"], d["mode"], d["raw"]) for d in dps] == [(8, 1, struct.pack(">I", 71))]
    assert parse_dp_report(_sdk_report(2, (8, 2, struct.pack(">I", 5))))[0]["id"] == 8  # upstream's "520"


def test_several_data_points_in_one_report():
    dps = parse_dp_report(_sdk_report(0, (47, 1, b"\x01"), (8, 2, struct.pack(">I", 50)), (33, 1, b"\x00")))
    assert [d["id"] for d in dps] == [47, 8, 33]


def test_the_reports_seen_from_the_door_locks_read_as_before():
    # One data point a frame, mode 0, flags 0x80: how every DL026HA report looked up to 2026-11-15.
    seen = bytes(4) + b"\x00\x80" + struct.pack(">HBH", 47, 1, 1) + b"\x01"
    assert [(d["id"], d["raw"]) for d in parse_dp_report(seen)] == [(47, b"\x01")]


def test_only_a_report_that_asks_is_answered():
    assert report_answer(_sdk_report(1, (8, 2, b"\x00\x00\x00\x07"), answer=True)) == b"\x00" + SN + b"\x00\x01\x00"
    assert report_answer(_sdk_report(1, (8, 2, b"\x00\x00\x00\x07"))) is None
    assert report_answer(b"\x00\x01") is None


def test_timed_report_in_the_sdk_layout():
    stamp = 1763190000
    data = b"\x00" + SN + b"\x00\x01" + b"\x01" + struct.pack(">I", stamp) + struct.pack(">BBH", 8, 2, 4) + b"\x00\x00\x00\x2a"
    when, dps = parse_dp_report_with_time(data)
    assert when == stamp and [(d["id"], d["mode"]) for d in dps] == [(8, 1)]


class CloudBatteryLock(SimulatedLock):
    """Sends its battery after login the way a Tuya lock sends it for the cloud: mode 1, answer wanted."""

    def __init__(self, lock: dict, battery: int = 83) -> None:
        super().__init__(lock)
        self.battery = battery
        self.query_battery = None  # answers the login's status query as the real DL026HA does
        self.answers: list[bytes] = []

    def _handle(self, frame: dict) -> None:
        if frame["cmd"] == 0x8006 and frame["sec_flag"] == self.f_session:
            self.answers.append(frame["data"])
            return
        super()._handle(frame)
        if frame["cmd"] == 0x0001 and frame["sec_flag"] == self.f_session:
            report = _sdk_report(1, (8, 2, struct.pack(">I", self.battery)), answer=True)
            self._send(0x8006, report, self.f_session)


async def test_a_lock_sending_battery_for_the_cloud_reaches_the_battery_sensor(hass, clock):
    simulated = CloudBatteryLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        async with coordinator._op_lock:
            await coordinator._async_ensure_connected()
        await coordinator._session.async_watch(2.0)
        await hass.async_block_till_done()
        battery = er.async_get(hass).async_get_entity_id("sensor", DOMAIN, f"{LOCK_B['address']}_battery")
        state = hass.states.get(battery)
        await hass.config_entries.async_unload(entry.entry_id)
    assert coordinator.state["battery_percent"] == 83
    assert state.state == "83" and state.attributes["source"] == "bluetooth"
    assert simulated.answers == [b"\x00" + SN + b"\x00\x01\x00"]
    assert time.time() - coordinator.battery_reported_at < 60
