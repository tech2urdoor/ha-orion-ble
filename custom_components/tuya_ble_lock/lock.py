"""Lock platform for Tuya BLE lock.

Two ways of knowing whether the lock is locked, chosen by the device profile.

Reported (profile has `entities.lock.state`): the lock's own bolt report is
the only source. Nothing is assumed after a command; the state changes when
the lock says so, and is unknown until it has. The last state is restored
across restarts, so it is the last thing Home Assistant heard.

Assumed (no `state` in the profile, upstream's behaviour):
  - Unlock command sets unlocked at once
  - After RELOCK_DELAY_S it is set back to locked, unless passage mode is on
  - DP 33 auto_lock=False (passage mode on) reads as unlocked
"""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.components.lock import LockEntity
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.restore_state import RestoreEntity

from .const import DOMAIN
from .entity import TuyaBLELockEntity, unlock_button_only
from .models import TuyaBLELockData

_LOGGER = logging.getLogger(__name__)

# After an unlock command, schedule a re-lock after this many seconds.
# The motor cycle takes ~5-7s. For momentary deadbolts the bolt springs back.
# For latching locks, passage mode (auto_lock=False) will override.
RELOCK_DELAY_S = 10.0


async def async_setup_entry(hass, entry, async_add_entities):
    data: TuyaBLELockData = entry.runtime_data
    entities = []
    registry = er.async_get(hass)
    for mac, coordinator in data.coordinators.items():
        if unlock_button_only(coordinator.profile):
            # A padlock gets an Unlock button and a locked/unlocked sensor instead (0.4.4); the lock
            # entity an earlier version made is taken out, not left behind as "no longer provided".
            old = registry.async_get_entity_id("lock", DOMAIN, f"{mac}_lock")
            if old is not None:
                registry.async_remove(old)
            continue
        entities.append(TuyaBLELock(coordinator, entry))
    if entities:
        async_add_entities(entities)


class TuyaBLELock(TuyaBLELockEntity, LockEntity, RestoreEntity):
    _attr_name = None
    _attr_unique_id_suffix = "lock"

    def __init__(self, coordinator, entry) -> None:
        super().__init__(coordinator, entry)
        self._unlocking = False
        self._state_cfg: dict | None = (
            (coordinator.profile or {}).get("entities", {}).get("lock", {}).get("state")
        )
        # A lock that reports its bolt starts unknown, not locked.
        self._is_locked: bool | None = None if self._state_cfg else True
        self._relock_unsub: Any = None  # cancel handle for scheduled re-lock

    @property
    def unique_id(self) -> str:
        return f"{self._mac}_lock"

    @property
    def icon(self) -> str:
        return "mdi:lock-open" if self.is_locked is False else "mdi:lock"

    @property
    def is_locked(self) -> bool | None:
        return self._is_locked

    @property
    def extra_state_attributes(self) -> dict[str, Any]:
        return {"ble_connected": self.coordinator._session.is_connected}

    @property
    def is_locking(self) -> bool:
        return False

    @property
    def is_unlocking(self) -> bool:
        return self._unlocking

    def _reported_locked(self) -> bool | None:
        """Locked state from the lock's own report, or None if not known."""
        if not self._state_cfg:
            return None
        value = self.coordinator.state.get(self._state_cfg.get("key", ""))
        if value is None:
            return None
        return value != self._state_cfg.get("unlocked_value", True)

    async def async_added_to_hass(self) -> None:
        await super().async_added_to_hass()
        reported = self._reported_locked()
        if reported is not None:
            self._is_locked = reported
            return
        last = await self.async_get_last_state()
        if last and last.state in ("locked", "unlocked"):
            self._is_locked = last.state == "locked"

    async def async_lock(self, **kwargs) -> None:
        lock_cfg = (self.coordinator.profile or {}).get("entities", {}).get("lock", {})
        if lock_cfg.get("remote_lock") is False:
            # This model opens on any DP 71 message, whatever the action byte says
            # (DL026HA, seen twice at the door 2026-11-11), so DP 71 is never sent here.
            # Turning passage mode off locks the bolt at once (seen on a DL026HA).
            if "passage_mode_switch" not in (self.coordinator.profile or {}).get("entities", {}):
                raise HomeAssistantError(
                    lock_cfg.get("no_lock_reason")
                    or "This lock locks itself after its auto-lock delay. A lock command would open it, "
                    "so none was sent."
                )
            self._cancel_relock()
            await self.coordinator.async_set_passage_mode(False)
            if self._state_cfg:
                self._apply_report()
            else:
                self._is_locked = True
            self.async_write_ha_state()
            return
        self._cancel_relock()
        await self.coordinator.async_lock()
        if self._state_cfg:
            self._apply_report()
        else:
            self._is_locked = True
        self.async_write_ha_state()

    async def async_unlock(self, **kwargs) -> None:
        self.coordinator.note_unlock_by(await self._who())
        self._cancel_relock()
        self._unlocking = True
        self.async_write_ha_state()
        try:
            await self.coordinator.async_unlock()
        except Exception:
            # Don't leave the entity showing "unlocking" after a failed command.
            self._unlocking = False
            self.async_write_ha_state()
            raise
        self._unlocking = False
        if self._state_cfg:
            self._apply_report()
            self.async_write_ha_state()
            return
        self._is_locked = False
        self.async_write_ha_state()
        # Schedule re-lock: for momentary deadbolts the bolt springs back.
        # For latching locks, passage mode (auto_lock=False) will override
        # in _delayed_relock.
        self._relock_unsub = self.hass.loop.call_later(
            RELOCK_DELAY_S, lambda: self.hass.async_create_task(self._delayed_relock()),
        )

    def _apply_report(self) -> None:
        reported = self._reported_locked()
        if reported is not None:
            self._is_locked = reported

    def _cancel_relock(self) -> None:
        if self._relock_unsub is not None:
            self._relock_unsub.cancel()
            self._relock_unsub = None

    async def _delayed_relock(self) -> None:
        """Re-lock state after delay unless passage mode keeps it unlocked."""
        self._relock_unsub = None
        auto_lock = self.coordinator.state.get("auto_lock")
        if auto_lock is False:
            # Passage mode on — lock stays unlocked
            _LOGGER.debug("Relock timer: passage mode active, staying unlocked")
            return
        if not self._is_locked:
            _LOGGER.debug("Relock timer: setting state to locked")
            self._is_locked = True
            self.async_write_ha_state()

    def _handle_coordinator_update(self) -> None:
        if self._state_cfg:
            self._apply_report()
            super()._handle_coordinator_update()
            return

        # Passage mode (auto_lock DP) is authoritative for latching locks:
        # auto_lock=False means passage mode on → stays unlocked.
        auto_lock = self.coordinator.state.get("auto_lock")
        if auto_lock is not None:
            if auto_lock is False and self._is_locked:
                self._cancel_relock()
                self._is_locked = False
            elif auto_lock is True and not self._is_locked:
                self._is_locked = True

        super()._handle_coordinator_update()
