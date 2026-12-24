"""Base entity class for Tuya BLE lock devices."""

from __future__ import annotations

from homeassistant.helpers.device_registry import CONNECTION_BLUETOOTH
from homeassistant.helpers.entity import DeviceInfo
from homeassistant.helpers.update_coordinator import CoordinatorEntity

from .const import DOMAIN


def unlock_button_only(profile: dict | None) -> bool:
    """A lock that can be opened from here but not locked: it gets an Unlock button, not a lock.

    The DL101HA padlock locks when its shackle is pushed shut, so a lock entity's Lock control
    could only ever fail, and a padlock's controls shouldn't offer Lock.
    """
    return ((profile or {}).get("entities", {}).get("lock", {}).get("control")) == "unlock_button"


class TuyaBLELockEntity(CoordinatorEntity):
    _attr_has_entity_name = True

    def __init__(self, coordinator, entry):
        super().__init__(coordinator)
        self._entry = entry
        self._mac = coordinator.mac

    @property
    def device_info(self) -> DeviceInfo:
        # The maker and the model come from the profile: "DL101HA by Tuya" read as the name of a
        # gateway. The lock is Orion's, and DL101HA is its own model number.
        # No via_device: the locks reach Home Assistant through the Bluetooth proxies, not a hub.
        profile = self.coordinator.profile or {}
        number = profile.get("model") or "BLE Smart Lock"
        name = profile.get("model_name")
        info = DeviceInfo(
            identifiers={(DOMAIN, self._mac)},
            name=self.coordinator.device_name,
            manufacturer=profile.get("manufacturer") or "Tuya",
            model=name or number,
            connections={(CONNECTION_BLUETOOTH, self._mac)},
        )
        if name:
            info["model_id"] = number
        return info

    @property
    def available(self) -> bool:
        """Always, also when the last read failed (0.4.22).

        Home Assistant skips a press on an unavailable entity, and Refresh and Unlock are how a lock that missed a
        read is tried again. The values are the lock's last known ones, and one that stays silent gets a card under
        Repairs (unanswered.py).
        """
        return True

    async def _who(self) -> str:
        """The name of the person whose action this is, or "" when it isn't a person's (an automation)."""
        context = self._context
        if context is not None and context.user_id:
            user = await self.hass.auth.async_get_user(context.user_id)
            if user is not None and user.name:
                return user.name
        return ""
