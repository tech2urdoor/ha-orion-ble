"""Tuya BLE Smart Lock integration — hub-based architecture.

One config entry is the hub; every lock is a device under it. Per-lock BLE
credentials are stored in a separate DeviceStore. They come only from the add
screen, made by Home Assistant when it pairs a lock or typed in; nothing is read
from Tuya's cloud or from Home Assistant's Tuya integration (0.4.12). See
NOTICE.md at the repository's root for what differs from upstream.
"""

from __future__ import annotations

import logging

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant, callback
from homeassistant.components import bluetooth
from homeassistant.components.bluetooth.match import ADDRESS, BluetoothCallbackMatcher
from homeassistant.const import Platform
from homeassistant.helpers import device_registry as dr

from .const import DOMAIN
from .credential_store import CredentialStore
from .device_store import DeviceStore
from .device_profiles import async_load_profile
from .models import TuyaBLELockData
from .unanswered import SilentLocks, async_clear_all

_LOGGER = logging.getLogger(__name__)

# hass.data[DOMAIN] key: what the locks said before a reload, by address, so they needn't be read again (0.4.25).
HANDED_OVER = "handed_over"

# All platforms — switch is always loaded (persistent connection switch)
ALL_PLATFORMS = [
    Platform.LOCK,
    Platform.SENSOR,
    Platform.BUTTON,
    Platform.SWITCH,
    Platform.SELECT,
    Platform.NUMBER,
]


def _platforms_for_devices(profiles: dict[str, dict]) -> list[Platform]:
    """Determine which platforms to load based on all device profiles."""
    from .entity import unlock_button_only
    from .fingerprints import supported as fingerprints_supported

    platforms = {Platform.LOCK, Platform.SENSOR, Platform.BUTTON, Platform.SWITCH}
    for profile in profiles.values():
        entities = profile.get("entities", {})
        if "volume_select" in entities:
            platforms.add(Platform.SELECT)
        if "auto_lock_time_number" in entities:
            platforms.add(Platform.NUMBER)
        if unlock_button_only(profile) or entities.get("battery_low", {}).get("alarm"):
            platforms.add(Platform.BINARY_SENSOR)
        if fingerprints_supported(profile):
            # The device page's fingerprint controls (0.4.4): a name, a choice, two buttons, a sensor.
            platforms.update({Platform.TEXT, Platform.SELECT})
    return list(platforms)


def session_for(hass: HomeAssistant, ble_device, mac: str, dev_data: dict, profile: dict):
    """A Bluetooth session for one device-store record, set up as its profile says."""
    from .ble_session import TuyaBLELockSession

    return TuyaBLELockSession(
        hass, ble_device,
        bytes.fromhex(dev_data.get("login_key", "")),
        bytes.fromhex(dev_data.get("virtual_id", "")),
        dev_data.get("uuid", ""),
        protocol_version=profile.get("protocol_version", 4),
        address=mac,
        v2_material=(
            (dev_data["local_key"] + dev_data["sec_key"]).encode()
            if dev_data.get("local_key") and dev_data.get("sec_key")
            and dev_data.get("login_scheme", "sec") == "sec" else None
        ),
        app_login_key=(
            dev_data["local_key"][:6].encode() if dev_data.get("local_key") else None
        ),
        device_info_body=(
            bytes.fromhex(profile["device_info_body"]) if "device_info_body" in profile else None
        ),
        ack_reports=bool(profile.get("ack_reports")),
        frame_version=profile.get("frame_version"),
        auto_push_wait=float(profile.get("auto_push_wait", 5.0)),
        post_info_wait=float(profile.get("post_info_wait", 3.5)),
        event_answer=bytes.fromhex(profile.get("event_answer", "")),
        event_dps=frozenset(int(dp) for dp in profile.get("activity", {})),
        login_rest=float(profile.get("login_rest", 0)),
        pair_suffix=_pair_member(dev_data) if profile.get("pair_member") else b"",
        login_device_info_body=(
            bytes.fromhex(profile["login_device_info_body"]) if "login_device_info_body" in profile else None
        ),
        login_status_query=bool(profile.get("login_status_query")),
    )


def _pair_member(dev_data: dict) -> bytes:
    """The member slot (first two bytes of the unlock prefix), as Smart Life ends its pair message."""
    try:
        prefix = bytes.fromhex(dev_data.get("unlock_prefix", ""))
    except ValueError:
        return b""
    return prefix[:2] if len(prefix) == 4 else b""


async def async_setup(hass: HomeAssistant, config: dict) -> bool:
    from .services import async_register_services

    await async_register_services(hass)
    return True


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    if DOMAIN not in hass.data:
        hass.data[DOMAIN] = {}

    # Load stores
    device_store = DeviceStore(hass)
    await device_store.async_load()
    silent = SilentLocks(hass)
    await silent.async_load()

    if "credential_store" not in hass.data[DOMAIN]:
        cred_store = CredentialStore(hass)
        await cred_store.async_load()
        hass.data[DOMAIN]["credential_store"] = cred_store
    credential_store = hass.data[DOMAIN]["credential_store"]

    # No hub device (0.4.4). Each lock's page said "Connected via Tuya BLE Locks", which read as a
    # gateway, while the locks reach Home Assistant through the Bluetooth proxies.
    # One left by an earlier version is unlinked from the locks and removed.
    dev_reg = dr.async_get(hass)
    hub_device = next(
        (d for d in dr.async_entries_for_config_entry(dev_reg, entry.entry_id)
         if (DOMAIN, entry.entry_id) in d.identifiers),
        None,
    )
    if hub_device is not None:
        for device in dr.async_entries_for_config_entry(dev_reg, entry.entry_id):
            if device.via_device_id == hub_device.id:
                dev_reg.async_update_device(device.id, via_device_id=None)
        dev_reg.async_remove_device(hub_device.id)

    # Create coordinators for each known device
    from .coordinator import TuyaBLELockCoordinator

    handed_over: dict[str, dict] = hass.data[DOMAIN].pop(HANDED_OVER, {})
    coordinators: dict[str, TuyaBLELockCoordinator] = {}
    profiles: dict[str, dict] = {}

    for mac, dev_data in device_store.devices.items():
        # A lock that isn't advertising yet still gets its entities. The
        # session looks the device up again each time it connects.
        ble_device = bluetooth.async_ble_device_from_address(hass, mac, connectable=True)
        if not ble_device:
            _LOGGER.debug("BLE device %s not in range at startup", mac)

        product_id = dev_data.get("product_id")
        device_name = dev_data.get("name", mac)

        profile = await async_load_profile(hass, product_id)
        profiles[mac] = profile

        session = session_for(hass, ble_device, mac, dev_data, profile)

        # Register bluetooth callback to keep BLE device reference fresh
        # This is critical for ESPHome BLE proxy support — the callback fires
        # whenever any adapter (local or proxy) sees an advertisement from this
        # device, updating the BLEDevice with the correct source/proxy routing.
        @callback
        def _async_update_ble(
            service_info: bluetooth.BluetoothServiceInfoBleak,
            change: bluetooth.BluetoothChange,
            _session=session,
            _mac=mac,
        ) -> None:
            _session.set_ble_device(service_info.device)
            # Registering replays the last advert before the coordinator exists; that one is skipped.
            if (lock := coordinators.get(_mac)) is not None:
                lock.async_on_advert(service_info)

        entry.async_on_unload(
            bluetooth.async_register_callback(
                hass,
                _async_update_ble,
                BluetoothCallbackMatcher({ADDRESS: mac}),
                # Active makes a proxy ask the lock for its scan response, 10 s in every 5 minutes. A padlock's request
                # flag is in there; a DL026HA's is in the advert itself, so it isn't made to send any (0.4.25).
                bluetooth.BluetoothScanningMode.PASSIVE
                if profile.get("passive_advert")
                else bluetooth.BluetoothScanningMode.ACTIVE,
            )
        )

        coordinator = TuyaBLELockCoordinator(
            hass, entry, mac, device_name, dev_data,
            ble_device, session, profile, silent,
        )
        coordinators[mac] = coordinator
        coordinator.silence.async_show()  # a restart took down the card of a lock that had stopped answering

        if coordinator.async_take_over(handed_over.get(mac)):
            continue
        # One-shot status fetch in background
        entry.async_create_background_task(
            hass, coordinator.async_one_shot_status(),
            f"tuya_ble_lock_status_{mac}",
        )

    platforms = _platforms_for_devices(profiles)
    runtime_data = TuyaBLELockData(
        device_store=device_store,
        credential_store=credential_store,
        coordinators=coordinators,
        platforms=platforms,
    )
    entry.runtime_data = runtime_data
    hass.data[DOMAIN]["device_store"] = device_store

    await hass.config_entries.async_forward_entry_setups(entry, platforms)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    data: TuyaBLELockData = entry.runtime_data
    handed_over = {
        mac: kept for mac, lock in data.coordinators.items() if (kept := lock.async_hand_over()) is not None
    }
    for coordinator in data.coordinators.values():
        coordinator._stopping = True
        coordinator.cancel_recheck()
        coordinator._persistent_connection = False
        if coordinator._keepalive_task and not coordinator._keepalive_task.done():
            coordinator._keepalive_task.cancel()
        if coordinator._idle_timer is not None:
            coordinator._idle_timer.cancel()
        await coordinator._session.async_disconnect()
    unloaded = await hass.config_entries.async_unload_platforms(entry, data.platforms)
    if unloaded:
        hass.data.get(DOMAIN, {}).pop("device_store", None)
        hass.data.setdefault(DOMAIN, {})[HANDED_OVER] = handed_over
    return unloaded


async def async_remove_config_entry_device(
    hass: HomeAssistant, entry: ConfigEntry, device_entry: dr.DeviceEntry
) -> bool:
    """Deleting a lock in the UI forgets its stored keys and the fingerprints recorded for it."""
    data: TuyaBLELockData = entry.runtime_data
    for domain, identifier in device_entry.identifiers:
        if domain != DOMAIN or identifier == entry.entry_id:
            continue
        await data.device_store.async_remove_device(identifier)
        if (coordinator := data.coordinators.get(identifier)) is not None:
            coordinator.silence.async_clear()
        # Without this, a lock added again under the same address showed the old names
        # (a DL101HA's fingerprints 60 and 61 outlived its reset).
        store = hass.data.get(DOMAIN, {}).get("credential_store")
        if store is not None:
            for cred in store.get_credentials_for_lock(identifier):
                await store.async_delete_credential(cred.credential_id)
        hass.config_entries.async_schedule_reload(entry.entry_id)
        return True
    return False


async def async_remove_entry(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Removing the integration deletes every stored lock credential."""
    hass.data.get(DOMAIN, {}).pop(HANDED_OVER, None)
    await DeviceStore(hass).async_remove()
    await SilentLocks(hass).async_remove()
    async_clear_all(hass)
