"""What to attach to a bug report. Read-only: it reports what Home Assistant already holds and sends nothing to a lock.

Left out: every key, id, uuid, check code and unlock prefix (only whether each is held), Bluetooth addresses, the
names of locks, members, fingerprints and temporary passwords, who opened a lock, and the proxies' names. Locks are
listed as "lock 1", "lock 2" and so on, not by address. Anything shaped like an address, and every one of those
values, is also masked inside free text such as an error message.
"""

from __future__ import annotations

import re
import time
from typing import Any

from homeassistant.components import bluetooth
from homeassistant.components.diagnostics import async_redact_data
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant
from homeassistant.helpers import device_registry as dr
from homeassistant.loader import async_get_integration

from .const import CRED_CARD, CRED_FACE, CRED_FINGERPRINT, CRED_PASSWORD, DOMAIN
from .coordinator import CONNECT_COOLDOWN_SECONDS, NEVER_FAILED

REDACTED = "**REDACTED**"
# Keys whose values never leave, wherever they turn up in the download.
TO_REDACT = {
    "address",
    "mac",
    "device_mac",
    "uuid",
    "device_uuid",
    "device_id",
    "tuya_device_id",
    "login_key",
    "virtual_id",
    "local_key",
    "sec_key",
    "auth_key",
    "check_code",
    "unlock_prefix",
    "member_slot",
    "name",
    "name_by_user",
    "title",
    "who",
    "label",
    "ha_user_id",
    "identifiers",
    "connections",
    "source",
    "scanner",
}
# Held for each lock, and reported only as present or not.
SECRET_FIELDS = ("login_key", "virtual_id", "uuid", "local_key", "sec_key", "auth_key", "check_code",
                 "unlock_prefix", "tuya_device_id")
# Plain settings from a lock's record, copied as they are.
RECORD_FIELDS = ("product_id", "login_scheme", "key_source", "verified", "check_code_written", "manual")
CRED_TYPES = {CRED_PASSWORD: "passwords", CRED_CARD: "cards", CRED_FINGERPRINT: "fingerprints", CRED_FACE: "faces"}

_ADDRESS = re.compile(r"\b[0-9A-Fa-f]{2}(?:[:-][0-9A-Fa-f]{2}){5}\b")
# Shorter values than this are too likely to match something innocent, such as a member slot.
_SHORTEST_PRIVATE = 4


def _private_values(hass: HomeAssistant, entry: ConfigEntry) -> set[str]:
    """Every address, key, id and name this entry holds, in the spellings a message might quote them in."""
    data = entry.runtime_data
    texts: set[str] = {entry.title}
    records = {**data.device_store.pending, **data.device_store.devices}
    for mac, record in records.items():
        octets = re.findall(r"[0-9a-fA-F]{2}", mac)
        texts |= {mac, "".join(octets), "".join(reversed(octets))}
        texts |= {str(value) for key, value in record.items() if key in TO_REDACT and value}
        if record.get("local_key"):
            texts.add(str(record["local_key"])[:6])
    for coordinator in data.coordinators.values():
        texts.add(coordinator.device_name)
        info = bluetooth.async_last_service_info(hass, coordinator.mac, connectable=True)
        source = getattr(info, "source", None)
        if source:
            texts.add(source)
            scanner = bluetooth.async_scanner_by_source(hass, source)
            if scanner is not None:
                # A scanner's name is "<proxy name> (<address>)".
                texts.add(scanner.name.partition(" (")[0])
    # An error can quote a proxy that isn't the one hearing the lock now, and a proxy's name is whatever its
    # owner called it, so no pattern finds it: every proxy Home Assistant knows is hidden.
    for scanner in bluetooth.async_current_scanners(hass):
        texts |= {scanner.source, scanner.name, scanner.name.partition(" (")[0]}
    store = data.credential_store
    texts |= {member.name for member in store.get_members()}
    texts |= {cred["name"] for cred in store._data.get("credentials", {}).values()}
    texts |= {temp["name"] for temp in store._data.get("temp_passwords", {}).values()}
    return {text for text in texts if text and len(text) >= _SHORTEST_PRIVATE}


def _scrub(value: Any, private: set[str]) -> Any:
    """Masks address-shaped strings and each private value inside every string."""
    if isinstance(value, str):
        value = _ADDRESS.sub(REDACTED, value)
        for secret in sorted(private, key=len, reverse=True):
            value = re.sub(re.escape(secret), REDACTED, value, flags=re.IGNORECASE)
        return value
    if isinstance(value, dict):
        return {key: _scrub(item, private) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_scrub(item, private) for item in value]
    return value


def _ago(stamp: float | None, now: float) -> float | None:
    return round(now - stamp, 1) if stamp is not None else None


def _activity(activity: dict | None) -> dict | None:
    """What opened the lock last, without who."""
    if not activity:
        return None
    kept = {key: activity.get(key) for key in ("dp", "method", "value", "from_log", "by")}
    kept["seconds_ago"] = _ago(activity.get("at"), time.time())
    if activity.get("method") == "alarm":
        kept["alarm"] = activity.get("name")
    return kept


def _lock(hass: HomeAssistant, entry: ConfigEntry, coordinator: Any) -> dict[str, Any]:
    session = coordinator._session
    record = coordinator.device_data
    profile = coordinator.profile
    now_mono, now_wall = time.monotonic(), time.time()
    failed = coordinator._last_connect_failure
    info = bluetooth.async_last_service_info(hass, coordinator.mac, connectable=True)
    last_login = getattr(session, "_last_login", None)
    creds = entry.runtime_data.credential_store.get_credentials_for_lock(coordinator.mac)
    counts: dict[str, int] = {}
    for cred in creds:
        kind = CRED_TYPES.get(cred.cred_type, f"type_{cred.cred_type}")
        counts[kind] = counts.get(kind, 0) + 1
    exception = coordinator.last_exception
    silence = coordinator.silence
    return {
        "model": {
            "product_id": record.get("product_id"),
            "profile": profile.get("name"),
            "protocol_version": profile.get("protocol_version"),
            "frame_version": profile.get("frame_version"),
        },
        "record": {
            **{key: record.get(key) for key in RECORD_FIELDS if key in record},
            **{f"has_{key}": bool(record.get(key)) for key in SECRET_FIELDS},
        },
        "connection": {
            "connected": bool(getattr(session, "is_connected", False)),
            "persistent": coordinator.persistent_connection,
            "logins_since_start": getattr(session, "login_count", None),
            "seconds_since_login": _ago(last_login, now_mono),
            "bound_flag": getattr(session, "bound_flag", None),
            "seconds_since_failed_login": None if failed == NEVER_FAILED else round(now_mono - failed, 1),
            "in_cooldown": failed != NEVER_FAILED and now_mono - failed < CONNECT_COOLDOWN_SECONDS,
            "login_failure": silence.how.key if silence.how is not None else None,
            "failed_logins_in_a_row": silence.failures,
            "seconds_since_it_last_answered": _ago(silence.since, now_wall),
            "reads_on_request": coordinator.request_reads,
            "advert_asking": coordinator._asking,
            "advert_says_paired": coordinator.says_paired,
            "waiting_to_be_heard": coordinator._read_when_heard,
        },
        "heard": {
            "heard": info is not None,
            "seconds_since_heard": (
                round(bluetooth.MONOTONIC_TIME() - info.time, 1) if info is not None and hasattr(info, "time") else None
            ),
            "rssi": getattr(info, "rssi", None),
        },
        "status": {
            "state": dict(coordinator.state),
            "last_read_worked": coordinator.last_update_success,
            "last_error": f"{type(exception).__name__}: {exception}" if exception else None,
            "read_every_seconds": (
                coordinator.update_interval.total_seconds() if coordinator.update_interval else None
            ),
            "seconds_since_battery_report": _ago(coordinator.battery_reported_at, now_wall),
            "seconds_since_battery_low_alarm": _ago(coordinator.battery_low_at, now_wall),
            "last_activity": _activity(coordinator.last_activity),
        },
        "credentials": counts,
    }


def _summary(hass: HomeAssistant, entry: ConfigEntry, version: str | None) -> dict[str, Any]:
    data = entry.runtime_data
    store = data.credential_store
    return {
        "integration_version": version,
        "entry": {
            "title": entry.title,
            "version": entry.version,
            "data": dict(entry.data),
            "options": dict(entry.options),
            "platforms": sorted(str(platform) for platform in data.platforms),
        },
        "bluetooth": {"connectable_scanners": bluetooth.async_scanner_count(hass, connectable=True)},
        "locks_held": len(data.device_store.devices),
        "pairings_pending": len(data.device_store.pending),
        "members": len(store.get_members()),
        "temporary_passwords": len(store._data.get("temp_passwords", {})),
    }


async def _version(hass: HomeAssistant) -> str | None:
    integration = await async_get_integration(hass, DOMAIN)
    return str(integration.version) if integration.version else None


def _finish(
    hass: HomeAssistant, entry: ConfigEntry, diag: dict[str, Any], *extra_private: str | None
) -> dict[str, Any]:
    private = _private_values(hass, entry) | {text for text in extra_private if text and len(text) >= _SHORTEST_PRIVATE}
    return _scrub(async_redact_data(diag, TO_REDACT), private)


async def async_get_config_entry_diagnostics(hass: HomeAssistant, entry: ConfigEntry) -> dict[str, Any]:
    diag = _summary(hass, entry, await _version(hass))
    coordinators = list(entry.runtime_data.coordinators.values())
    diag["locks"] = {f"lock {number}": _lock(hass, entry, c) for number, c in enumerate(coordinators, 1)}
    return _finish(hass, entry, diag)


async def async_get_device_diagnostics(
    hass: HomeAssistant, entry: ConfigEntry, device: dr.DeviceEntry
) -> dict[str, Any]:
    """One lock's page: the entry's summary and that lock alone."""
    diag = _summary(hass, entry, await _version(hass))
    coordinators = entry.runtime_data.coordinators
    macs = [identifier.upper() for domain, identifier in device.identifiers if domain == DOMAIN]
    coordinator = next((coordinators[mac] for mac in macs if mac in coordinators), None)
    diag["lock"] = _lock(hass, entry, coordinator) if coordinator is not None else None
    diag["device"] = {
        "manufacturer": device.manufacturer,
        "model": device.model,
        "sw_version": device.sw_version,
        "hw_version": device.hw_version,
        "name": device.name,
        "name_by_user": device.name_by_user,
        "disabled": device.disabled_by is not None,
    }
    return _finish(hass, entry, diag, device.name, device.name_by_user)
