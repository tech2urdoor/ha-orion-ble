"""Persistent per-device BLE credential storage.

Each lock has one record keyed by its Bluetooth address, holding what a
session needs: uuid, login key, virtual id, and the prefix and check code its
unlock command carries. The config entry itself holds nothing.
"""

from __future__ import annotations

from homeassistant.core import HomeAssistant
from homeassistant.helpers.storage import Store

from .const import STORAGE_KEY_DEVICES, STORAGE_VERSION


class DeviceStore:
    def __init__(self, hass: HomeAssistant):
        self._store = Store(hass, STORAGE_VERSION, STORAGE_KEY_DEVICES)
        self._data: dict = {}

    async def async_load(self) -> None:
        self._data = await self._store.async_load() or {"devices": {}}

    async def async_save(self) -> None:
        await self._store.async_save(self._data)

    @property
    def devices(self) -> dict[str, dict]:
        return self._data.get("devices", {})

    def get_device(self, mac: str) -> dict | None:
        return self.devices.get(mac.upper())

    async def async_add_device(self, mac: str, device_data: dict) -> None:
        self._data.setdefault("devices", {})[mac.upper()] = device_data
        await self.async_save()

    async def async_update_device(self, mac: str, **kwargs) -> None:
        dev = self.devices.get(mac.upper())
        if dev:
            dev.update(kwargs)
            await self.async_save()

    async def async_remove_device(self, mac: str) -> None:
        self._data.get("devices", {}).pop(mac.upper(), None)
        await self.async_save()

    # A pairing in progress: the keys Home Assistant made for a padlock, saved before
    # anything is sent to it. If the pair takes but its answer is lost, the padlock is
    # bound to these keys and nothing else, so they are kept until a login proves them
    # or the padlock is seen unbound again. Not a lock yet: no session is made from it.
    @property
    def pending(self) -> dict[str, dict]:
        return self._data.get("pending", {})

    async def async_set_pending(self, mac: str, record: dict) -> None:
        self._data.setdefault("pending", {})[mac.upper()] = record
        await self.async_save()

    async def async_drop_pending(self, mac: str) -> None:
        if self._data.get("pending", {}).pop(mac.upper(), None) is not None:
            await self.async_save()

    async def async_remove(self) -> None:
        """Delete the storage file. Used when the integration is removed."""
        self._data = {"devices": {}}
        await self._store.async_remove()
