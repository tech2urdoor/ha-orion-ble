"""Sensor platform for Tuya BLE lock.

Upstream also published each lock's uuid, login key, virtual id and auth key
as diagnostic sensors. They are removed here: a sensor state goes to the
recorder and to anything else that reads states.
"""

from __future__ import annotations

from homeassistant.components.sensor import SensorEntity, SensorDeviceClass, SensorStateClass
from homeassistant.const import PERCENTAGE
from homeassistant.core import callback
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.restore_state import RestoreEntity
from homeassistant.util import dt as dt_util

from . import fingerprints
from .entity import TuyaBLELockEntity
from .models import TuyaBLELockData


async def async_setup_entry(hass, entry, async_add_entities):
    data: TuyaBLELockData = entry.runtime_data
    entities = []
    for mac, coordinator in data.coordinators.items():
        profile = coordinator.profile or {}
        entities_cfg = profile.get("entities", {})
        if "battery_sensor" in entities_cfg:
            entities.append(TuyaBLEBatterySensor(coordinator, entry))
        if profile.get("activity"):
            entities.append(TuyaBLEActivitySensor(coordinator, entry))
        if fingerprints.supported(profile):
            entities.append(TuyaBLEFingerprintsSensor(coordinator, entry))
    if entities:
        async_add_entities(entities)


BATTERY_STATE_TO_PERCENT = {
    "high": 100,
    "medium": 50,
    "low": 25,
    "exhausted": 5,
}


class TuyaBLEBatterySensor(TuyaBLELockEntity, SensorEntity, RestoreEntity):
    _attr_name = "Battery"
    _attr_device_class = SensorDeviceClass.BATTERY
    _attr_native_unit_of_measurement = PERCENTAGE
    _attr_state_class = SensorStateClass.MEASUREMENT

    @property
    def unique_id(self):
        return f"{self._mac}_battery"

    @property
    def native_value(self) -> int | None:
        pct = self.coordinator.state.get("battery_percent")
        if pct is not None:
            return pct
        state = self.coordinator.state.get("battery_state")
        if state:
            return BATTERY_STATE_TO_PERCENT.get(state)
        # Until 0.4.11 the Tuya cloud's figure, carried by a hub, stood in here. Now only the lock's own.
        return None

    @property
    def extra_state_attributes(self) -> dict:
        """Say where the number came from, and when the lock sent it."""
        if self.coordinator.state.get("battery_percent") is not None or self.coordinator.state.get("battery_state"):
            attrs = {"source": "bluetooth"}
            at = getattr(self.coordinator, "battery_reported_at", None)
            if at:
                attrs["reported_at"] = dt_util.utc_from_timestamp(at).isoformat()
            return attrs
        return {}

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self.coordinator.state.get("battery_percent") is None:
            last = await self.async_get_last_state()
            # A value an older version took from Tuya's cloud is not restored as if the lock had said it.
            if (last and last.state not in (None, "unknown", "unavailable")
                    and last.attributes.get("source") != "tuya_cloud"):
                try:
                    self.coordinator.state["battery_percent"] = int(float(last.state))
                except (ValueError, TypeError):
                    return
                when = dt_util.parse_datetime(str(last.attributes.get("reported_at") or ""))
                if when is not None and getattr(self.coordinator, "battery_reported_at", None) is None:
                    self.coordinator.battery_reported_at = when.timestamp()


class TuyaBLEActivitySensor(TuyaBLELockEntity, SensorEntity, RestoreEntity):
    """The latest unlock or alarm the lock reported: who opened it, by what, and when.

    A padlock keeps its own log and hands it over at each login, so "at" is the lock's own
    time for those (from_log true), and the moment of the report for anything live. Each new
    one also fires a tuya_ble_lock_activity event for automations and the logbook.
    """

    _attr_name = "Last activity"
    _attr_icon = "mdi:history"

    @property
    def unique_id(self):
        return f"{self._mac}_last_activity"

    @property
    def native_value(self) -> str | None:
        activity = self.coordinator.last_activity
        return self.coordinator.describe_activity(activity)[:255] if activity else None

    @property
    def extra_state_attributes(self) -> dict:
        activity = self.coordinator.last_activity
        if not activity:
            return {}
        attrs = {k: activity[k] for k in ("method", "value", "name", "dp", "from_log", "who", "by") if k in activity}
        if activity.get("method") == "fingerprint":
            named = fingerprints.name_for(self.hass, self._mac, activity.get("value"))
            if named:
                attrs["who"] = named
        attrs["at"] = dt_util.utc_from_timestamp(activity["at"]).isoformat()
        return attrs

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        # A fingerprint named or renamed after it was used shows by its new name.
        self.async_on_remove(async_dispatcher_connect(self.hass, fingerprints.SIGNAL, self.async_write_ha_state))
        if self.coordinator.last_activity is not None:
            return
        last = await self.async_get_last_state()
        if not last or last.state in (None, "unknown", "unavailable"):
            return
        when = dt_util.parse_datetime(str(last.attributes.get("at") or ""))
        if when is None or "dp" not in last.attributes:
            return
        activity = {
            "dp": last.attributes["dp"],
            "method": last.attributes.get("method"),
            "value": last.attributes.get("value"),
            "label": last.state,
            "at": when.timestamp(),
            "from_log": bool(last.attributes.get("from_log")),
        }
        for key in ("name", "who", "by"):
            if key in last.attributes:
                activity[key] = last.attributes[key]
        self.coordinator.restore_activity(activity)


class TuyaBLEFingerprintsSensor(TuyaBLELockEntity, SensorEntity):
    """How many fingerprints are named here ("2 named here"), or, while one is added or deleted from the device page,
    what to do next. The names are in the attributes; "last_result" says how the last add or delete went."""

    _attr_name = "Fingerprints"
    _attr_icon = "mdi:fingerprint"

    def __init__(self, coordinator, entry) -> None:
        super().__init__(coordinator, entry)
        self._desk = fingerprints.desk_for(coordinator.hass, entry, coordinator)

    @property
    def unique_id(self):
        return f"{self._mac}_fingerprints"

    @property
    def available(self) -> bool:
        return True  # what Home Assistant knows, whether or not the lock answered lately

    @property
    def native_value(self) -> str:
        if self._desk.status:
            return self._desk.status[:255]
        # "named here": a door lock also holds the fingerprints Smart Life added, which have no name here.
        return f"{len(fingerprints.known(self.hass, self._mac))} named here"

    @property
    def extra_state_attributes(self) -> dict:
        attrs = {
            "fingerprints": [
                {"number": c.hw_id, "member": c.member_id, "name": c.name}
                for c in fingerprints.known(self.hass, self._mac)
            ],
            "busy": self._desk.busy,
        }
        if self._desk.last_result:
            attrs["last_result"] = self._desk.last_result
        return attrs

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(async_dispatcher_connect(self.hass, fingerprints.SIGNAL, self._changed))

    @callback
    def _changed(self) -> None:
        self.async_write_ha_state()
