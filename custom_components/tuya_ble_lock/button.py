"""Button platform for Tuya BLE lock."""

from __future__ import annotations

from homeassistant.components.button import ButtonEntity
from homeassistant.const import EntityCategory

from . import fingerprints
from .entity import TuyaBLELockEntity, unlock_button_only
from .models import TuyaBLELockData


async def async_setup_entry(hass, entry, async_add_entities):
    data: TuyaBLELockData = entry.runtime_data
    entities = []
    for mac, coordinator in data.coordinators.items():
        entities.append(TuyaBLERefreshButton(coordinator, entry))
        if unlock_button_only(coordinator.profile):
            entities.append(TuyaBLEUnlockButton(coordinator, entry))
        if fingerprints.supported(coordinator.profile):
            entities.append(TuyaBLEAddFingerprintButton(coordinator, entry))
            entities.append(TuyaBLEDeleteFingerprintButton(coordinator, entry))
    if entities:
        async_add_entities(entities)


class TuyaBLERefreshButton(TuyaBLELockEntity, ButtonEntity):
    _attr_name = "Refresh status"
    _attr_icon = "mdi:refresh"
    _attr_entity_category = EntityCategory.CONFIG

    @property
    def unique_id(self):
        return f"{self._mac}_refresh"

    async def async_press(self) -> None:
        await self.coordinator.async_manual_refresh()


class TuyaBLEUnlockButton(TuyaBLELockEntity, ButtonEntity):
    """Opens a padlock (0.4.4). It has no lock command: it locks when its shackle is pushed shut."""

    _attr_name = "Unlock"
    _attr_icon = "mdi:lock-open-variant"

    @property
    def unique_id(self):
        return f"{self._mac}_unlock"

    async def async_press(self) -> None:
        # The padlock logs this as "Bluetooth, member N"; who pressed is known only here.
        self.coordinator.note_unlock_by(await self._who())
        await self.coordinator.async_unlock()


class _FingerprintButton(TuyaBLELockEntity, ButtonEntity):
    _attr_entity_category = EntityCategory.CONFIG

    def __init__(self, coordinator, entry) -> None:
        super().__init__(coordinator, entry)
        self._desk = fingerprints.desk_for(coordinator.hass, entry, coordinator)

    @property
    def available(self) -> bool:
        return True  # the add or delete wakes the lock itself


class TuyaBLEAddFingerprintButton(_FingerprintButton):
    """Starts an add; the Fingerprints sensor then says when to touch and when to press."""

    _attr_name = "Add fingerprint"
    _attr_icon = "mdi:fingerprint"

    @property
    def unique_id(self):
        return f"{self._mac}_add_fingerprint"

    async def async_press(self) -> None:
        self._desk.start_add()


class TuyaBLEDeleteFingerprintButton(_FingerprintButton):
    """Deletes the fingerprint chosen under Fingerprint, from the lock and from here."""

    _attr_name = "Delete fingerprint"
    _attr_icon = "mdi:fingerprint-off"

    @property
    def unique_id(self):
        return f"{self._mac}_delete_fingerprint"

    async def async_press(self) -> None:
        self._desk.start_delete()
