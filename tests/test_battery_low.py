"""Battery low from a door lock's own alarm (0.4.13).

The DL026HA sends no battery percentage on its own (2026-11-28), so its low_battery alarm
(data point 21) is what Home Assistant can show. These run against the simulated lock in
test_simulated_lock.py; they can't show what a real DL026HA sends or when.
"""

from __future__ import annotations

import json
import pathlib
import struct

from homeassistant.core import State
from homeassistant.helpers import entity_registry as er
from pytest_homeassistant_custom_component.common import mock_restore_cache

from custom_components.tuya_ble_lock.battery_low import LAPSE_SECONDS, still_low
from custom_components.tuya_ble_lock.const import DOMAIN

from .conftest import LOCK_B
from .test_flow_and_entities import _add_first_lock
from .test_simulated_lock import SimulatedLock, _setup, clock  # noqa: F401 - clock is a fixture

PROFILE = pathlib.Path(__file__).parents[1] / "custom_components" / "tuya_ble_lock" / "device_profiles" / "yjzyyfqc.json"
LOW_BATTERY = 10  # alarm_lock's index for low_battery in Tuya's standard order
WRONG_FINGER = 0


class AlarmingLock(SimulatedLock):
    """Raises one alarm (data point 21) straight after a login, as a stored report would arrive."""

    def __init__(self, lock: dict, alarm: int) -> None:
        super().__init__(lock)
        self.alarm = alarm
        self.query_battery = None  # a reading newer than the alarm would rightly clear Battery low

    def _handle(self, frame: dict) -> None:
        super()._handle(frame)
        if frame["cmd"] == 0x0001:
            klv = struct.pack(">HBH", 21, 4, 1) + bytes([self.alarm])
            self._send(0x8006, bytes(4) + b"\x00\x80" + klv, self.f_session)


def _ids(hass) -> tuple[str, str]:
    registry = er.async_get(hass)
    low = registry.async_get_entity_id("binary_sensor", DOMAIN, f"{LOCK_B['address']}_battery_low")
    activity = registry.async_get_entity_id("sensor", DOMAIN, f"{LOCK_B['address']}_last_activity")
    return low, activity


def test_the_door_lock_profile_names_low_battery_where_tuya_puts_it():
    profile = json.loads(PROFILE.read_text())
    assert profile["activity"]["21"]["names"][LOW_BATTERY] == "low_battery"
    assert profile["entities"]["battery_low"]["alarm"] == "low_battery"


async def test_a_low_battery_alarm_turns_battery_low_on(hass, clock):
    simulated = AlarmingLock(LOCK_B, LOW_BATTERY)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    low, activity = _ids(hass)
    assert hass.states.get(low).state == "off"  # no alarm seen yet
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        state, last = hass.states.get(low), hass.states.get(activity)
        await hass.config_entries.async_unload(entry.entry_id)
    assert state.state == "on"
    assert state.attributes["device_class"] == "battery" and "alarm_at" in state.attributes
    assert last.state == "Alarm: low battery" and last.attributes["name"] == "low_battery"


async def test_another_alarm_leaves_battery_low_off(hass, clock):
    simulated = AlarmingLock(LOCK_B, WRONG_FINGER)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    low, activity = _ids(hass)
    with patches[0], patches[1]:
        await coordinator.async_refresh()
        await hass.async_block_till_done()
        state, last = hass.states.get(low), hass.states.get(activity)
        await hass.config_entries.async_unload(entry.entry_id)
    assert state.state == "off" and coordinator.battery_low_at is None
    assert last.state == "Alarm: wrong finger"


async def test_the_alarm_time_survives_a_restart(hass):
    entity_id = f"binary_sensor.{LOCK_B['name'].lower().replace(' ', '_')}_battery_low"
    alarm_at = "2026-11-28T11:00:00+00:00"
    mock_restore_cache(hass, [State(entity_id, "on", {"alarm_at": alarm_at})])
    entry = await _add_first_lock(hass, LOCK_B)
    coordinator = entry.runtime_data.coordinators[LOCK_B["address"]]
    low, _ = _ids(hass)
    assert low == entity_id
    assert coordinator.battery_low_at is not None
    assert hass.states.get(low).attributes["alarm_at"] == alarm_at
    await hass.config_entries.async_unload(entry.entry_id)


ALARM = 1_795_860_000.0  # 2026-11-28 (UTC)
DAY = 24 * 3600


def test_the_alarm_holds_for_14_days_with_nothing_newer():
    assert LAPSE_SECONDS == 14 * DAY
    assert still_low(ALARM, ALARM, None, None)
    assert still_low(ALARM, ALARM + 14 * DAY - 1, None, None)
    assert not still_low(ALARM, ALARM + 14 * DAY, None, None)


def test_a_battery_reading_newer_than_the_alarm_clears_it():
    assert not still_low(ALARM, ALARM + DAY, 80, ALARM + 60)
    # A newer reading clears it even when low: the Battery sensor carries that figure.
    assert not still_low(ALARM, ALARM + DAY, 12, ALARM + 60)


def test_a_reading_from_before_the_alarm_does_not_clear_it():
    assert still_low(ALARM, ALARM + DAY, 62, ALARM - 8 * DAY)  # a DL026HA's figure from the day it was paired
    assert still_low(ALARM, ALARM + DAY, None, ALARM + 60)  # a time with no figure isn't a reading
