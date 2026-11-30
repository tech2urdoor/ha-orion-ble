"""Service handlers for Tuya BLE lock integration."""

from __future__ import annotations

import logging
import time

import voluptuous as vol

from homeassistant.core import HomeAssistant, ServiceCall, SupportsResponse
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import config_validation as cv

from .const import (
    DOMAIN,
    CRED_PASSWORD,
    CRED_FINGERPRINT,
    CRED_CARD,
    STAGE_NAMES,
)
from . import manage
from .credential_store import CredentialStore
from .ble_commands import (
    build_enroll_payload,
    build_temp_password_payload,
    parse_enroll_response,
    parse_sync_packets,
    SYNC_MARKER,
)
from .models import TuyaBLELockData

_LOGGER = logging.getLogger(__name__)

ADD_PIN_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("person"): vol.Any(str, None),
    vol.Optional("member_name"): vol.Any(str, None),
    vol.Required("pin_code"): str,
    vol.Optional("admin", default=False): bool,
})

MEMBER_ID = vol.All(vol.Coerce(int), vol.Range(min=1, max=100))

ADD_FINGERPRINT_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("person"): vol.Any(str, None),
    vol.Optional("member_name"): vol.Any(str, None),
    # The lock's own member slot, e.g. one Smart Life already made. Without it, a new
    # slot is taken from this integration's store, which knows nothing of Smart Life's.
    vol.Optional("member_id"): MEMBER_ID,
    vol.Optional("admin", default=False): bool,
    vol.Optional("unique_id"): vol.All(vol.Coerce(int), vol.Range(min=0, max=0xFFFF)),
    # Seconds to wait for the presses: the profile's own when not given (90, or 120 for a padlock).
    vol.Optional("timeout"): vol.All(vol.Coerce(int), vol.Range(min=20, max=240)),
})

ADD_CARD_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("person"): vol.Any(str, None),
    vol.Optional("member_name"): vol.Any(str, None),
    vol.Optional("admin", default=False): bool,
})

CRED_TYPE_NAMES = {"pin": CRED_PASSWORD, "card": CRED_CARD, "fingerprint": CRED_FINGERPRINT}
CRED_TYPE_LABELS = {CRED_PASSWORD: "pin", CRED_CARD: "card", CRED_FINGERPRINT: "fingerprint", 0x04: "face"}

DELETE_CREDENTIAL_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("credential_id"): str,
    vol.Optional("person"): vol.Any(str, None),
    vol.Optional("member_name"): vol.Any(str, None),
    vol.Optional("cred_type"): vol.Any("pin", "card", "fingerprint", None),
    # Delete one method by its numbers, e.g. one Smart Life enrolled: needs cred_type too.
    vol.Optional("member_id"): MEMBER_ID,
    vol.Optional("hw_id"): vol.All(vol.Coerce(int), vol.Range(min=0, max=0xFE)),
    vol.Optional("admin", default=False): bool,
})

LIST_CREDENTIALS_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("from_lock", default=False): bool,
})

PROBE_LOGIN_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
})

# Only steps that read or that the Smart Life app sends whenever it opens a lock's page.
PROBE_STEP = vol.Match(r"^(record|query(:[0-9a-fA-F]{0,32})?|sync(:[0-9a-fA-F]{2,16})?|wait:\d{1,3})$")
PROBE_SESSION_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Optional("steps", default=[]): vol.All(cv.ensure_list, [PROBE_STEP]),
    vol.Optional("hold", default=20): vol.All(vol.Coerce(int), vol.Range(min=0, max=900)),
    # This one login only, to find which part of Smart Life's login a lock answers (0.4.16).
    vol.Optional("login", default={}): vol.Schema({
        vol.Optional("auto_push_wait"): vol.All(vol.Coerce(float), vol.Range(min=0, max=10)),
        vol.Optional("post_info_wait"): vol.All(vol.Coerce(float), vol.Range(min=0, max=10)),
        vol.Optional("status_query"): bool,
    }),
})
# The probe's login overrides and the session attributes they stand in for.
PROBE_LOGIN_KNOBS = {
    "auto_push_wait": "_auto_push_wait",
    "post_info_wait": "_post_info_wait",
    "status_query": "_login_status_query",
}

ENROLLMENT_EVENT = f"{DOMAIN}_enrollment"

CREATE_TEMP_PASSWORD_SCHEMA = vol.Schema({
    vol.Required("device_id"): str,
    vol.Required("name"): str,
    vol.Required("pin_code"): str,
    vol.Required("effective_time"): str,
    vol.Required("expiry_time"): str,
})


def _resolve_member_name(hass: HomeAssistant, call_data: dict) -> str:
    """Resolve person entity or member_name to a friendly name."""
    person_entity_id = call_data.get("person")
    if person_entity_id:
        state = hass.states.get(person_entity_id)
        if state:
            return state.name
        return person_entity_id.split(".")[-1].replace("_", " ").title()
    name = call_data.get("member_name")
    if name:
        return name
    return "Member"


async def _member_for_call(hass: HomeAssistant, store: CredentialStore, call_data: dict):
    """The store member a new credential belongs to: by slot number if given, else by name."""
    member_id = call_data.get("member_id")
    if member_id is not None:
        member = store.get_member(member_id)
        if member is None:
            name = call_data.get("member_name") or (
                _resolve_member_name(hass, call_data) if call_data.get("person") else f"Member {member_id}"
            )
            member = await store.async_add_member(name, member_id=member_id)
        return member
    member_name = _resolve_member_name(hass, call_data)
    member = store.get_member_by_name(member_name)
    if not member:
        member = await store.async_add_member(member_name)
    return member


def _get_coordinator(hass: HomeAssistant, device_id: str):
    """Resolve device_id to (mac, coordinator).

    Accepts MAC address, HA device registry ID, or config entry ID.
    """
    # Check all coordinators by MAC
    for entry in hass.config_entries.async_entries(DOMAIN):
        rd: TuyaBLELockData | None = getattr(entry, "runtime_data", None)
        if not rd or not rd.coordinators:
            continue
        # Direct MAC match
        mac_upper = device_id.upper()
        if mac_upper in rd.coordinators:
            return mac_upper, rd.coordinators[mac_upper]

    # Try device registry lookup
    from homeassistant.helpers import device_registry as dr
    registry = dr.async_get(hass)
    device = registry.async_get(device_id)
    if device:
        for ident in device.identifiers:
            if ident[0] == DOMAIN:
                mac = ident[1]
                for entry in hass.config_entries.async_entries(DOMAIN):
                    rd = getattr(entry, "runtime_data", None)
                    if rd and mac in rd.coordinators:
                        return mac, rd.coordinators[mac]

    raise HomeAssistantError(
        f"Device not found: '{device_id}'. Use MAC address or HA device ID."
    )


def _get_service_dp(coordinator, service_name: str) -> int | None:
    profile = coordinator.profile or {}
    svc_cfg = profile.get("services", {}).get(service_name)
    if svc_cfg:
        return svc_cfg.get("dp")
    return None


def _get_sync_dp(coordinator, service_name: str) -> int | None:
    profile = coordinator.profile or {}
    svc_cfg = profile.get("services", {}).get(service_name)
    if svc_cfg:
        return svc_cfg.get("sync_dp")
    return None


async def async_register_services(hass: HomeAssistant) -> None:

    async def handle_add_pin(call: ServiceCall) -> None:
        device_ids = call.data["device_id"]
        member_name = _resolve_member_name(hass, call.data)
        pin_code = call.data["pin_code"]
        admin = call.data.get("admin", False)

        if not pin_code.isdigit() or len(pin_code) < 6:
            raise HomeAssistantError("PIN must be at least 6 digits")

        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        member = store.get_member_by_name(member_name)
        if not member:
            member = await store.async_add_member(member_name)

        if not isinstance(device_ids, list):
            device_ids = [device_ids]
        for device_id in device_ids:
            mac, coordinator = _get_coordinator(hass, device_id)
            dp_create = _get_service_dp(coordinator, "add_pin")
            if dp_create is None:
                raise HomeAssistantError("add_pin service not supported by this device profile")
            try:
                await coordinator._async_ensure_connected()
                pin_bytes = [int(d) for d in pin_code]
                payload = build_enroll_payload(
                    CRED_PASSWORD, member.member_id, admin=admin, password_digits=pin_bytes
                )
                result = await coordinator._session.async_send_dp_raw(
                    dp_create, payload
                )
                if result:
                    resp = parse_enroll_response(result["raw"])
                    if resp.get("stage") == "COMPLETE" and resp.get("result") == "OK":
                        await store.async_add_credential(
                            member_id=member.member_id,
                            lock_entry_id=mac,
                            cred_type=CRED_PASSWORD,
                            hw_id=resp.get("hw_id", 0),
                            name=f"{member_name} PIN",
                        )
                    else:
                        raise HomeAssistantError(f"PIN enrollment failed: {resp}")
                else:
                    raise HomeAssistantError("No response from lock during PIN enrollment")
            finally:
                await coordinator._session.async_disconnect()

    async def handle_add_fingerprint(call: ServiceCall):
        """Enrol a fingerprint: the person touches the lock's reader about six times."""
        device_id = call.data["device_id"]
        admin = call.data.get("admin", False)
        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        mac, coordinator = _get_coordinator(hass, device_id)
        if _get_service_dp(coordinator, "add_fingerprint") is None:
            raise HomeAssistantError("add_fingerprint service not supported by this device profile")
        member = await _member_for_call(hass, store, call.data)

        def progress(resp: dict) -> None:
            hass.bus.async_fire(ENROLLMENT_EVENT, {"device": mac, "member_id": member.member_id, **resp})

        reports = await manage.async_enrol_fingerprint(
            coordinator, member.member_id, admin=admin, unique_id=call.data.get("unique_id"),
            timeout=call.data.get("timeout"), on_report=progress,
        )
        final = reports[-1] if reports else None
        if manage.enrolment_finished(final):
            cred = await store.async_add_credential(
                member_id=member.member_id,
                lock_entry_id=mac,
                cred_type=CRED_FINGERPRINT,
                hw_id=final.get("hw_id", 0),
                name=f"{member.name} Fingerprint",
            )
            return {"credential_id": cred.credential_id, "member_id": member.member_id,
                    "hw_id": final.get("hw_id"), "reports": reports}
        if final is None:
            raise HomeAssistantError(
                "The lock never answered the enrolment request (no data point 1 report)"
            )
        raise HomeAssistantError(f"Fingerprint enrolment did not finish: {reports}")

    async def handle_add_card(call: ServiceCall) -> None:
        device_id = call.data["device_id"]
        member_name = _resolve_member_name(hass, call.data)
        admin = call.data.get("admin", False)

        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        member = store.get_member_by_name(member_name)
        if not member:
            member = await store.async_add_member(member_name)

        mac, coordinator = _get_coordinator(hass, device_id)
        dp_create = _get_service_dp(coordinator, "add_card")
        if dp_create is None:
            raise HomeAssistantError("add_card service not supported by this device profile")
        sync_dp = _get_sync_dp(coordinator, "add_card")
        try:
            await coordinator._async_ensure_connected()

            if sync_dp:
                await coordinator._session.async_send_dp_raw(sync_dp, SYNC_MARKER)

            payload = build_enroll_payload(CRED_CARD, member.member_id, admin=admin)
            results = await coordinator._session.async_send_dp_raw_long(
                dp_create, payload, timeout=30.0
            )

            for dp in results:
                if dp["id"] == dp_create and dp["type"] == 0 and len(dp["raw"]) >= 7:
                    resp = parse_enroll_response(dp["raw"])
                    if resp.get("stage") == "COMPLETE" and resp.get("result") == "OK":
                        await store.async_add_credential(
                            member_id=member.member_id,
                            lock_entry_id=mac,
                            cred_type=CRED_CARD,
                            hw_id=resp.get("hw_id", 0),
                            name=f"{member_name} Card",
                        )
                        return
                    elif resp.get("stage") in ("FAILED", "CANCELLED"):
                        raise HomeAssistantError(f"Card enrollment failed: {resp}")

            raise HomeAssistantError("Card enrollment timed out (no completion in 30s)")
        finally:
            await coordinator._session.async_disconnect()

    async def handle_delete_credential(call: ServiceCall):
        device_id = call.data["device_id"]
        credential_id = call.data.get("credential_id")

        store: CredentialStore = hass.data[DOMAIN]["credential_store"]
        mac, coordinator = _get_coordinator(hass, device_id)
        dp_delete = _get_service_dp(coordinator, "delete_credential")
        if dp_delete is None:
            raise HomeAssistantError("delete_credential service not supported by this device profile")

        # Each target: (store credential id or None, type, member, hw id, admin)
        targets: list[tuple[str | None, int, int, int, bool]] = []
        if call.data.get("hw_id") is not None:
            if call.data.get("member_id") is None or not call.data.get("cred_type"):
                raise HomeAssistantError("hw_id needs member_id and cred_type as well")
            cred_type = CRED_TYPE_NAMES[call.data["cred_type"]]
            member_id, hw_id = call.data["member_id"], call.data["hw_id"]
            match = next((
                cid for cid, c in store._data["credentials"].items()
                if c["lock_entry_id"] == mac and c["member_id"] == member_id
                and c["cred_type"] == cred_type and c["hw_id"] == hw_id
            ), None)
            targets.append((match, cred_type, member_id, hw_id, call.data.get("admin", False)))
        elif credential_id:
            cred_data = store._data["credentials"].get(credential_id)
            if not cred_data:
                raise HomeAssistantError(f"Credential '{credential_id}' not found")
            targets.append((credential_id, cred_data["cred_type"], cred_data["member_id"],
                            cred_data["hw_id"], call.data.get("admin", False)))
        else:
            member_name = _resolve_member_name(hass, call.data)
            member = store.get_member_by_name(member_name)
            if not member:
                raise HomeAssistantError(f"Member '{member_name}' not found")

            cred_type_filter = None
            if call.data.get("cred_type"):
                cred_type_filter = CRED_TYPE_NAMES[call.data["cred_type"]]

            targets = [
                (cid, c["cred_type"], c["member_id"], c["hw_id"], call.data.get("admin", False))
                for cid, c in store._data["credentials"].items()
                if c["member_id"] == member.member_id
                and c["lock_entry_id"] == mac
                and (cred_type_filter is None or c["cred_type"] == cred_type_filter)
            ]
            if not targets:
                ctype = call.data.get("cred_type", "any")
                raise HomeAssistantError(
                    f"No {ctype} credentials found for '{member_name}' on this lock"
                )

        answer = await manage.async_delete_methods(
            coordinator, [(cred_type, member_id, hw_id, admin) for _, cred_type, member_id, hw_id, admin in targets]
        )
        results = []
        for (cid, cred_type, member_id, hw_id, _), resp in zip(targets, answer["results"]):
            resp = {k: v for k, v in resp.items() if k != "cred_type"}
            if cid and resp.get("result") in ("ok", "not_found"):
                await store.async_delete_credential(cid)
            results.append({"member_id": member_id, "hw_id": hw_id,
                            "type": CRED_TYPE_LABELS.get(cred_type, cred_type), **resp})
        failed = [r for r in results if r.get("result") not in ("ok", "not_found")]
        if failed:
            raise HomeAssistantError(f"The lock did not confirm the deletion: {failed}")
        return {"results": results}

    async def handle_create_temp_password(call: ServiceCall) -> None:
        device_id = call.data["device_id"]
        name = call.data["name"]
        pin_code = call.data["pin_code"]
        effective_time = call.data["effective_time"]
        expiry_time = call.data["expiry_time"]

        if not pin_code.isdigit() or len(pin_code) < 6:
            raise HomeAssistantError("PIN must be at least 6 digits")

        mac, coordinator = _get_coordinator(hass, device_id)
        dp_temp = _get_service_dp(coordinator, "create_temp_password")
        if dp_temp is None:
            raise HomeAssistantError("create_temp_password service not supported by this device profile")
        try:
            await coordinator._async_ensure_connected()

            store: CredentialStore = hass.data[DOMAIN]["credential_store"]

            from datetime import datetime
            eff_ts = int(datetime.fromisoformat(effective_time).timestamp())
            exp_ts = int(datetime.fromisoformat(expiry_time).timestamp())

            pin_bytes = [int(d) for d in pin_code]
            payload = build_temp_password_payload(pin_bytes, name, eff_ts, exp_ts)
            result = await coordinator._session.async_send_dp_raw(
                dp_temp, payload
            )
            if result:
                await store.async_add_temp_password(
                    lock_entry_id=mac,
                    name=name,
                    effective=eff_ts,
                    expiry=exp_ts,
                )
            else:
                raise HomeAssistantError("No response from lock for temp password creation")
        finally:
            await coordinator._session.async_disconnect()

    async def handle_list_credentials(call: ServiceCall):
        device_id = call.data["device_id"]
        mac, coordinator = _get_coordinator(hass, device_id)
        store: CredentialStore = hass.data[DOMAIN]["credential_store"]

        creds = store.get_credentials_for_lock(mac)
        members = {m.member_id: m.name for m in store.get_members()}

        result = []
        for c in creds:
            result.append({
                "credential_id": c.credential_id,
                "member": members.get(c.member_id, f"member_{c.member_id}"),
                "member_id": c.member_id,
                "type": CRED_TYPE_LABELS.get(c.cred_type, f"unknown_{c.cred_type}"),
                "name": c.name,
                "hw_id": c.hw_id,
            })
        answer: dict = {"credentials": result}
        if not call.data.get("from_lock"):
            return answer

        # Ask the lock itself (data point 54), as the Smart Life app does each time its
        # member list is opened. Only a report comes back; nothing on the lock changes.
        answer["lock"] = await manage.async_read_methods(coordinator)
        return answer

    async def handle_probe_session(call: ServiceCall):
        """Diagnostic: log in afresh, run read-only steps, hold the link, return every frame.

        Steps: record (answer data point 69 as the Smart Life app does), query[:hex] (status
        query, optionally naming data points), sync[:hex] (data point 54, the member list),
        wait:N. Keys, the session nonce and check codes are never in the answer.
        """
        mac, coordinator = _get_coordinator(hass, call.data["device_id"])
        session = coordinator._session
        log: list[dict] = []
        overrides = call.data["login"]
        async with coordinator._op_lock:
            await session.async_disconnect()
            saved = {key: getattr(session, PROBE_LOGIN_KNOBS[key]) for key in overrides}
            for key, value in overrides.items():
                setattr(session, PROBE_LOGIN_KNOBS[key], value)
            session.start_capture()
            started = time.time()
            try:
                connected = await session.async_connect()
                for key, value in saved.items():  # the login is over: later logins are the profile's
                    setattr(session, PROBE_LOGIN_KNOBS[key], value)
                for step in call.data["steps"] if connected else []:
                    name, _, arg = step.partition(":")
                    if not session.is_connected:
                        log.append({"step": step, "skipped": "disconnected"})
                        continue
                    if name == "record":
                        sent = await coordinator._send_record_ack()
                        await session.async_watch(3.0)
                        log.append({"step": step, "sent": sent})
                    elif name == "query":
                        dps = await session.async_query_status(bytes.fromhex(arg))
                        log.append({"step": step, "dps": [d["id"] for d in dps]})
                    elif name == "sync":
                        got = await session.async_send_dp_gather(
                            54, bytes.fromhex(arg) if arg else SYNC_MARKER,
                            lambda dp: dp["raw"][:1] == b"\x01", timeout=10.0,
                        )
                        log.append({"step": step, "lock": parse_sync_packets([d["raw"] for d in got])})
                    elif name == "wait":
                        await session.async_watch(float(arg))
                        log.append({"step": step})
                if connected:
                    await session.async_watch(float(call.data["hold"]))
            finally:
                for key, value in saved.items():
                    setattr(session, PROBE_LOGIN_KNOBS[key], value)
                frames = session.stop_capture()
                await session.async_disconnect()
        return {
            "lock": mac,
            "connected": connected,
            "seconds": round(time.time() - started, 1),
            "steps": log,
            "frames": frames,
            "battery_percent": coordinator.state.get("battery_percent"),
            "battery_reported_at": coordinator.battery_reported_at,
        }

    async def handle_probe_login(call: ServiceCall):
        """Diagnostic: which shape of the first login message does this lock answer?"""
        mac, coordinator = _get_coordinator(hass, call.data["device_id"])
        async with coordinator._op_lock:
            results = await coordinator._session.async_probe_login()
        return {
            "lock": mac,
            "stored_fields": sorted(coordinator._device_data),
            "results": results,
        }

    hass.services.async_register(DOMAIN, "probe_login", handle_probe_login, schema=PROBE_LOGIN_SCHEMA, supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, "probe_session", handle_probe_session, schema=PROBE_SESSION_SCHEMA, supports_response=SupportsResponse.ONLY)
    hass.services.async_register(DOMAIN, "add_pin", handle_add_pin, schema=ADD_PIN_SCHEMA)
    hass.services.async_register(DOMAIN, "add_fingerprint", handle_add_fingerprint, schema=ADD_FINGERPRINT_SCHEMA, supports_response=SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "add_card", handle_add_card, schema=ADD_CARD_SCHEMA)
    hass.services.async_register(DOMAIN, "delete_credential", handle_delete_credential, schema=DELETE_CREDENTIAL_SCHEMA, supports_response=SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "list_credentials", handle_list_credentials, schema=LIST_CREDENTIALS_SCHEMA, supports_response=SupportsResponse.OPTIONAL)
    hass.services.async_register(DOMAIN, "create_temp_password", handle_create_temp_password, schema=CREATE_TEMP_PASSWORD_SCHEMA)
