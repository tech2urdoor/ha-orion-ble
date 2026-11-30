"""Binary sensor platform: whether a padlock is locked (0.4.4), and a lock's Battery low (0.4.13).

A padlock has an Unlock button instead of a lock entity, since it can't be locked from here.
This sensor carries the state the lock entity showed: on is unlocked, as
Home Assistant's lock device class has it. It comes from the padlock's own report, so a shackle
pushed shut shows at the next read (the reads booked after an unlock, a refresh, or the poll).

Battery low is for a lock that sends no battery percentage of its own (the DL026HA door locks): on once the lock raises the alarm its profile names (entities.battery_low.alarm),
off again when battery_low.still_low() says so. Off before any alarm means none was seen.
"""

from __future__ import annotations

import time
from datetime import timedelta

from homeassistant.components.binary_sensor import BinarySensorDeviceClass, BinarySensorEntity
from homeassistant.core import callback
from homeassistant.helpers.event import async_track_time_interval
from homeassistant.helpers.restore_state import RestoreEntity
from homeassistant.util import dt as dt_util

from . import battery_low
from .entity import TuyaBLELockEntity, unlock_button_only
from .models import TuyaBLELockData


async def async_setup_entry(hass, entry, async_add_entities):
    data: TuyaBLELockData = entry.runtime_data
    entities = []
    for coordinator in data.coordinators.values():
        if unlock_button_only(coordinator.profile):
            entities.append(TuyaBLELockState(coordinator, entry))
        if (coordinator.profile or {}).get("entities", {}).get("battery_low", {}).get("alarm"):
            entities.append(TuyaBLEBatteryLow(coordinator, entry))
    if entities:
        async_add_entities(entities)


class TuyaBLEBatteryLow(TuyaBLELockEntity, BinarySensorEntity, RestoreEntity):
    _attr_name = "Battery low"
    _attr_device_class = BinarySensorDeviceClass.BATTERY

    @property
    def unique_id(self) -> str:
        return f"{self._mac}_battery_low"

    @property
    def available(self) -> bool:
        return True  # an alarm the lock raised stands whether or not it answers right now

    @property
    def is_on(self) -> bool:
        at = self.coordinator.battery_low_at
        if at is None:
            return False
        return battery_low.still_low(
            at, time.time(), self.coordinator.state.get("battery_percent"), self.coordinator.battery_reported_at
        )

    @property
    def extra_state_attributes(self) -> dict:
        at = self.coordinator.battery_low_at
        return {"alarm_at": dt_util.utc_from_timestamp(at).isoformat()} if at is not None else {}

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self.coordinator.battery_low_at is None:
            last = await self.async_get_last_state()
            when = dt_util.parse_datetime(str(last.attributes.get("alarm_at") or "")) if last else None
            if when is not None:
                self.coordinator.battery_low_at = when.timestamp()
        # A rule that lets the alarm lapse with time needs asking now and then, not only at a report.
        self.async_on_remove(async_track_time_interval(self.hass, self._tick, timedelta(hours=1)))

    @callback
    def _tick(self, _now) -> None:
        self.async_write_ha_state()


class TuyaBLELockState(TuyaBLELockEntity, BinarySensorEntity, RestoreEntity):
    _attr_name = None  # the lock's own name: "Padlock: Locked"
    _attr_device_class = BinarySensorDeviceClass.LOCK

    def __init__(self, coordinator, entry) -> None:
        super().__init__(coordinator, entry)
        self._state_cfg: dict = (coordinator.profile or {}).get("entities", {}).get("lock", {}).get("state") or {}
        self._restored: bool | None = None

    @property
    def unique_id(self) -> str:
        return f"{self._mac}_lock_state"

    @property
    def is_on(self) -> bool | None:
        value = self.coordinator.state.get(self._state_cfg.get("key", ""))
        if value is None:
            return self._restored
        return value == self._state_cfg.get("unlocked_value", True)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        last = await self.async_get_last_state()
        if last and last.state in ("on", "off"):
            self._restored = last.state == "on"
