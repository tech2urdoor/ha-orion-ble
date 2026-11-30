"""Select platform for Tuya BLE lock."""

from __future__ import annotations

from homeassistant.components.select import SelectEntity
from homeassistant.const import EntityCategory
from homeassistant.core import callback
from homeassistant.helpers.dispatcher import async_dispatcher_connect
from homeassistant.helpers.restore_state import RestoreEntity

from . import fingerprints
from .entity import TuyaBLELockEntity
from .models import TuyaBLELockData


async def async_setup_entry(hass, entry, async_add_entities):
    data: TuyaBLELockData = entry.runtime_data
    entities = []
    for mac, coordinator in data.coordinators.items():
        profile = coordinator.profile or {}
        vol_cfg = profile.get("entities", {}).get("volume_select")
        if vol_cfg:
            options = [o.capitalize() for o in vol_cfg.get("options", ["mute", "normal"])]
            entities.append(TuyaBLEVolumeSelect(coordinator, entry, options))
        if fingerprints.supported(profile):
            entities.append(TuyaBLEFingerprintSelect(coordinator, entry))
    if entities:
        async_add_entities(entities)


class TuyaBLEVolumeSelect(TuyaBLELockEntity, SelectEntity, RestoreEntity):
    _attr_name = "Keypad sound"
    _attr_icon = "mdi:volume-high"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator, entry, options: list[str]):
        super().__init__(coordinator, entry)
        self._attr_options = options
        self._label_to_val = {label: idx for idx, label in enumerate(options)}
        self._val_to_label = {idx: label for idx, label in enumerate(options)}

    @property
    def unique_id(self):
        return f"{self._mac}_volume"

    @property
    def current_option(self) -> str | None:
        vol = self.coordinator.state.get("volume")
        if vol is None:
            return None
        return self._val_to_label.get(vol, f"unknown_{vol}")

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        if self.coordinator.state.get("volume") is None:
            last = await self.async_get_last_state()
            if last and last.state in self._label_to_val:
                self.coordinator.state["volume"] = self._label_to_val[last.state]

    async def async_select_option(self, option: str) -> None:
        value = self._label_to_val.get(option)
        if value is not None:
            await self.coordinator.async_set_volume(value)


class TuyaBLEFingerprintSelect(TuyaBLELockEntity, SelectEntity):
    """Which fingerprint Delete fingerprint deletes: the ones named here, as "Alex Right thumb (60)"."""

    _attr_name = "Fingerprint"
    _attr_icon = "mdi:fingerprint"
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator, entry) -> None:
        super().__init__(coordinator, entry)
        self._desk = fingerprints.desk_for(coordinator.hass, entry, coordinator)

    @property
    def unique_id(self):
        return f"{self._mac}_fingerprint"

    @property
    def available(self) -> bool:
        return True

    def _by_label(self) -> dict[str, int]:
        return {fingerprints.label(c): c.hw_id for c in fingerprints.known(self.hass, self._mac)}

    @property
    def options(self) -> list[str]:
        return [fingerprints.NONE_CHOSEN, *self._by_label()]

    @property
    def current_option(self) -> str:
        for label, hw_id in self._by_label().items():
            if hw_id == self._desk.chosen:
                return label
        return fingerprints.NONE_CHOSEN

    async def async_select_option(self, option: str) -> None:
        self._desk.chosen = self._by_label().get(option)
        self.async_write_ha_state()

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        self.async_on_remove(async_dispatcher_connect(self.hass, fingerprints.SIGNAL, self._changed))

    @callback
    def _changed(self) -> None:
        self.async_write_ha_state()
