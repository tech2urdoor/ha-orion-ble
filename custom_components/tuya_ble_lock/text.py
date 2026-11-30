"""Text platform: the name a fingerprint added from the device page will get (0.4.4)."""

from __future__ import annotations

from homeassistant.components.text import TextEntity, TextMode
from homeassistant.const import EntityCategory
from homeassistant.core import callback
from homeassistant.helpers.dispatcher import async_dispatcher_connect

from . import fingerprints
from .entity import TuyaBLELockEntity
from .models import TuyaBLELockData


async def async_setup_entry(hass, entry, async_add_entities):
    data: TuyaBLELockData = entry.runtime_data
    entities = [
        TuyaBLEFingerprintName(coordinator, entry)
        for coordinator in data.coordinators.values()
        if fingerprints.supported(coordinator.profile)
    ]
    if entities:
        async_add_entities(entities)


class TuyaBLEFingerprintName(TuyaBLELockEntity, TextEntity):
    """Type a name, then press Add fingerprint. Left empty, it becomes "Member 1 Fingerprint"."""

    _attr_name = "New fingerprint name"
    _attr_icon = "mdi:form-textbox"
    _attr_entity_category = EntityCategory.CONFIG
    _attr_mode = TextMode.TEXT
    _attr_native_min = 0
    _attr_native_max = 40

    def __init__(self, coordinator, entry) -> None:
        super().__init__(coordinator, entry)
        self._desk = fingerprints.desk_for(coordinator.hass, entry, coordinator)

    @property
    def unique_id(self):
        return f"{self._mac}_fingerprint_name"

    @property
    def available(self) -> bool:
        return True

    @property
    def native_value(self) -> str:
        return self._desk.new_name

    async def async_set_value(self, value: str) -> None:
        self._desk.new_name = value.strip()
        self.async_write_ha_state()

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        # Cleared once an add has saved the name.
        self.async_on_remove(async_dispatcher_connect(self.hass, fingerprints.SIGNAL, self._changed))

    @callback
    def _changed(self) -> None:
        self.async_write_ha_state()
