"""Setting locks up and managing their fingerprints, with no app and no cloud.

Shared by the add screen (pairing a reset padlock), the Configure screens (fingerprints,
unbinding) and the services. Built from what a script on a computer proved on a DL101HA
padlock first: unbind, pair with keys made here, enrol, delete and list.

Every function here takes the lock's own operation lock, so nothing else talks to the lock
meanwhile, and leaves the lock disconnected when it is done.
"""

from __future__ import annotations

import asyncio
import logging
import secrets
import string
from types import SimpleNamespace
from typing import Any, Callable

from homeassistant.components import bluetooth
from homeassistant.core import HomeAssistant
from homeassistant.exceptions import HomeAssistantError

from .ble_commands import (
    SYNC_MARKER,
    build_cancel_enroll_payload,
    build_delete_payload,
    build_enroll_payload,
    parse_delete_response,
    parse_enroll_response,
    parse_sync_packets,
)
from .const import CRED_FINGERPRINT
from .tuya_source import A201_PREFIX, FD50_PREFIX, MANUFACTURER_ID, decrypt_a201_uuid, decrypt_advert_uuid

_LOGGER = logging.getLogger(__name__)

# The one protocol 3 (A201) product here: the Orion DL101HA padlock. A padlock's advert
# doesn't carry its product id in plain text, so a paired one is given this profile.
PADLOCK_PRODUCT = "etn50s9o"
# Door locks the add screen offers to pair: only models worked out here. The DL026HA (2026-11-15: a new one
# bought to try it). Tuya's BLE SDK pairs an unbound protocol 4 device that isn't "advanced encryption" from
# unencrypted frames carrying its uuid, with no auth key; the DL026HAs advertise security type 00.
PAIRABLE_DOOR_LOCKS = frozenset({"yjzyyfqc"})
FD50_BOUND = 0x08
# A door lock checks the code inside every unlock against the one set on it (data point 70, check_code_set),
# which Smart Life writes at setup. A lock paired here gets one we make, written the way three DL026HAs set up
# by Smart Life report theirs: [member slot 2][ff ff][8 ASCII digits][00 ff ff 00]. A new DL026HA paired here
# took it that way and unlocks with it.
DP_CHECK_CODE = 70
CHECK_CODE_TAIL = bytes.fromhex("00ffff00")
# The first script to pair a padlock waited this long between the pair and the login that proves it.
SETTLE_SECONDS = 2.0
# A DL101HA paired from Home Assistant: the pair took, but the one login that followed failed; the same login passed three minutes later. So the proof is tried again.
VERIFY_TRIES = 3
VERIFY_GAP_SECONDS = 5.0
# A DL101HA never answers its unbind: it drops the link, and was next heard advertising
# NOT BOUND about a minute and a half later (twice, once from each side).
UNBIND_WAIT_SECONDS = 150.0
UNBIND_POLL_SECONDS = 2.0
# A DL101HA allows about 10 seconds to register every angle of a fingerprint, all the presses
# together. The lock then gives up and says nothing, and the add
# sat on Press now until its 120 s ran out. So the wait ends 15 s after the last report.
ENROL_IDLE_SECONDS = 15.0
# A padlock asleep neither advertises nor takes a connection, and one touch kept a DL101HA awake
# only 15 to 20 seconds. A pair and an add sent while it slept tried to connect blind, timed out after about a minute, and the padlock woke just after. So work on a
# padlock first waits for a proxy to hear it again, for this long, while the screen asks for a touch.
WAKE_WAIT_SECONDS = 120.0
WAKE_POLL_SECONDS = 0.5
# A door lock sleeps too, some of the time. A new DL026HA, unbound, went quiet about 30 s after its batteries went
# in or a touch, and the add screen's first Pair connected blind and timed out. Straight after its pair no proxy
# heard it for 40 to 85 s. Bound and settled, a DL026HA is heard every second. So a pair always waits to hear an unbound lock afresh, and other work on a
# door lock waits for a touch only when no proxy that can connect has heard it for this long.
QUIET_SECONDS = 10.0


def service_cfg(coordinator: Any, name: str) -> dict:
    """The profile's settings for one service ({} if the model has none)."""
    return (coordinator.profile or {}).get("services", {}).get(name) or {}


def can_pair_unbound(profile: dict | None) -> bool:
    """Whether this model is set up by pairing it unbound (and so can be unbound from here)."""
    return (profile or {}).get("setup") == "pair_unbound"


def sleeps(profile: dict | None) -> bool:
    """Whether this model goes quiet between touches, so has to be woken before a connection."""
    return (profile or {}).get("sleeps") is True


def _heard_at(hass: HomeAssistant, address: str) -> float | None:
    info = bluetooth.async_last_service_info(hass, address, connectable=True)
    return None if info is None else info.time


def quiet(hass: HomeAssistant, address: str) -> bool:
    """True when a proxy that can connect heard the lock once, but not in the last QUIET_SECONDS.

    A lock no proxy has heard isn't waited for: connecting then fails as it always did, with its own error.
    """
    heard = _heard_at(hass, address.upper())
    return heard is not None and bluetooth.MONOTONIC_TIME() - heard > QUIET_SECONDS


def needs_wake(hass: HomeAssistant, address: str, profile: dict | None, *, unbound: bool = False) -> bool:
    """Whether work on this lock first waits for a proxy to hear it again, asking for a touch meanwhile."""
    return sleeps(profile) or unbound or quiet(hass, address)


async def async_wait_awake(hass: HomeAssistant, address: str, timeout: float | None = None) -> bool:
    """True once a proxy that can connect hears the lock again, False if none does in time.

    Home Assistant moves a device's last-heard time with every advert, an identical repeat
    included (checked on the live system 2026-11-14: a second or two apart while awake), so a
    time newer than the one at the start means the lock is advertising now.
    """
    address = address.upper()
    timeout = WAKE_WAIT_SECONDS if timeout is None else timeout
    first = _heard_at(hass, address)
    waited = 0.0
    while waited < timeout:
        await asyncio.sleep(WAKE_POLL_SECONDS)
        waited += WAKE_POLL_SECONDS
        now = _heard_at(hass, address)
        if now is not None and (first is None or now > first):
            return True
    return False


async def async_wake(
    hass: HomeAssistant,
    address: str,
    profile: dict | None,
    name: str,
    on_awake: Callable[[], None] | None = None,
    *,
    unbound: bool = False,
) -> None:
    """For a lock that sleeps, isn't bound yet, or has gone quiet, wait until it is heard again; then tell on_awake."""
    if needs_wake(hass, address, profile, unbound=unbound) and not await async_wait_awake(hass, address):
        raise HomeAssistantError(
            f"{name} didn't wake: no Bluetooth proxy heard it for {WAKE_WAIT_SECONDS / 60:.0f} minutes. "
            "Touch its pad or keypad, then try again."
        )
    if on_awake is not None:
        on_awake()


def new_padlock_keys() -> tuple[str, str]:
    """A local key in Tuya's own shape (16 letters and digits) and a 22-character device id."""
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(16)), secrets.token_hex(11)


def new_check_code() -> str:
    """Eight random digits, the shape of the check codes Smart Life set on three door locks."""
    return "".join(secrets.choice(string.digits) for _ in range(8))


def check_code_payload(record: dict) -> bytes | None:
    """Data point 70 for the record's check code, or None if it has none."""
    try:
        prefix = bytes.fromhex(record.get("unlock_prefix", ""))
        code = bytes.fromhex(record.get("check_code", ""))
    except ValueError:
        return None
    if len(prefix) != 4 or len(code) != 8:
        return None
    return prefix + code + CHECK_CODE_TAIL


def a201_advert(info: Any) -> dict | None:
    """uuid, bound flag and protocol from a protocol 3 (A201) advert, or None.

    Maker data byte 0 bit 7 is the bound flag and byte 1 the protocol, as local-tuya-ble
    reads them. A DL101HA advertised NOT BOUND after its unbind.
    """
    service_data = next(
        (bytes(data) for suuid, data in (getattr(info, "service_data", None) or {}).items()
         if str(suuid).lower().startswith(A201_PREFIX)),
        None,
    )
    maker = (getattr(info, "manufacturer_data", None) or {}).get(MANUFACTURER_ID)
    if service_data is None or maker is None or len(maker) < 22:
        return None
    maker = bytes(maker)
    try:
        uuid = decrypt_a201_uuid(service_data, maker)
    except Exception:  # noqa: BLE001 - a malformed advert is just not a padlock
        return None
    if not uuid:
        return None
    return {"uuid": uuid, "bound": bool(maker[0] & 0x80), "protocol": maker[1]}


def fd50_advert(info: Any) -> dict | None:
    """uuid, bound flag and product id from a protocol 4 (FD50) advert, or None.

    Tuya's BLE SDK (tuya_ble_main.c): the service data is [frame control][00][product id type 0][length 8]
    [product id]; frame control bit 0x08 is the bound flag (0x49 on three bound DL026HAs) and an unbound
    device sends its product id in plain text (a bound one's is encrypted). The uuid is in the 0x07D0
    data, AES-CBC under md5 of the service data, bound or not.
    """
    service_data = next(
        (bytes(data) for suuid, data in (getattr(info, "service_data", None) or {}).items()
         if str(suuid).lower().startswith(FD50_PREFIX)),
        None,
    )
    maker = (getattr(info, "manufacturer_data", None) or {}).get(MANUFACTURER_ID)
    if service_data is None or len(service_data) < 4 or maker is None:
        return None
    try:
        uuid = decrypt_advert_uuid(service_data, bytes(maker))
    except Exception:  # noqa: BLE001 - a malformed advert is just not a lock
        return None
    if not uuid:
        return None
    bound = bool(service_data[0] & FD50_BOUND)
    product_id = None
    length = service_data[3]
    if not bound and service_data[2] == 0 and len(service_data) >= 4 + length:
        try:
            text = service_data[4 : 4 + length].decode("ascii")
        except UnicodeDecodeError:
            text = ""
        product_id = text if text.isalnum() else None
    return {"uuid": uuid, "bound": bound, "protocol": 4, "product_id": product_id}


def says_paired(advert: Any, record: dict) -> bool | None:
    """Whether a lock held here says in its advert that it is paired; None if the advert can't say (0.4.24).

    Two DL026HAs lost their pairing with their fingerprints and settings intact. Each took a connection and said
    nothing, or slept, while its advert said "not bound" all along.

    Only for the models the add screen pairs, because the card for a lost pairing sends people there. "Not paired" has
    to come with something that names the lock: the product id, which a door lock sends in plain text only then, or a
    padlock's uuid. The first needs no 0x07D0 data, which many proxies' copies lack.
    """
    product = record.get("product_id")
    if product == PADLOCK_PRODUCT:
        found = a201_advert(advert)
        return found["bound"] if found is not None and found["uuid"] == record.get("uuid") else None
    if product not in PAIRABLE_DOOR_LOCKS:
        return None
    data = next(
        (bytes(data) for suuid, data in (getattr(advert, "service_data", None) or {}).items()
         if str(suuid).lower().startswith(FD50_PREFIX)),
        b"",
    )
    if len(data) < 4:
        return None
    if data[0] & FD50_BOUND:
        return True
    return False if data[4 : 4 + data[3]] == product.encode() else None


def _with_maker_data(hass: HomeAssistant, info: Any) -> Any:
    """The advert as heard, or, when it lacks Tuya's 0x07D0 data, the freshest proxy's copy that has it.

    Home Assistant keeps one advert per address, from the proxy it rates best. Some proxies pass a
    padlock's service data on without its manufacturer data, and without that its uuid and bound flag
    can't be read. A reset DL101HA was heard not bound by three proxies, but
    the copies Home Assistant kept came from two others, which had no 0x07D0 data, so the add screen's
    Pair offered nothing.
    """
    if (getattr(info, "manufacturer_data", None) or {}).get(MANUFACTURER_ID):
        return info
    address = getattr(info, "address", None)
    if not address:
        return info
    try:
        devices = bluetooth.async_scanner_devices_by_address(hass, address, connectable=False)
    except Exception:  # noqa: BLE001 - Bluetooth not set up: go by the advert alone
        return info
    best, best_rank = None, None
    for device in devices:
        advertisement = getattr(device, "advertisement", None)
        if not (getattr(advertisement, "manufacturer_data", None) or {}).get(MANUFACTURER_ID):
            continue
        heard = (getattr(device.scanner, "discovered_device_timestamps", None) or {}).get(address)
        rssi = getattr(advertisement, "rssi", None)
        rank = (heard if heard is not None else float("-inf"), rssi if rssi is not None else -999)
        if best_rank is None or rank > best_rank:
            best, best_rank = advertisement, rank
    if best is None:
        return info
    return SimpleNamespace(
        address=address,
        name=getattr(info, "name", None) or getattr(best, "local_name", None),
        rssi=getattr(best, "rssi", None),
        # The uuid is decrypted under the service data, so it comes from the same advert as the maker data.
        service_data=getattr(best, "service_data", None) or getattr(info, "service_data", None) or {},
        manufacturer_data=best.manufacturer_data,
        service_uuids=getattr(best, "service_uuids", None) or getattr(info, "service_uuids", None) or [],
    )


def door_locks_in_range(hass: HomeAssistant) -> dict[str, dict]:
    """Every protocol 4 (FD50) device heard, by address: uuid, bound flag, product id if unbound, name."""
    found: dict[str, dict] = {}
    for info in (
        *bluetooth.async_discovered_service_info(hass, connectable=True),
        *bluetooth.async_discovered_service_info(hass, connectable=False),
    ):
        if not any(str(s).lower().startswith(FD50_PREFIX) for s in (getattr(info, "service_data", None) or {})):
            continue
        advert = fd50_advert(_with_maker_data(hass, info))
        if advert is None:
            continue
        address = info.address.upper()
        found.setdefault(address, {**advert, "address": address, "name": getattr(info, "name", None)})
    return found


def padlocks_in_range(hass: HomeAssistant) -> dict[str, dict]:
    """Every protocol 3 padlock heard, by address: uuid, bound flag, name."""
    found: dict[str, dict] = {}
    # A connectable adapter's view first; a passive scanner's copy only fills a gap.
    for info in (
        *bluetooth.async_discovered_service_info(hass, connectable=True),
        *bluetooth.async_discovered_service_info(hass, connectable=False),
    ):
        if not any(str(s).lower().startswith(A201_PREFIX) for s in (getattr(info, "service_data", None) or {})):
            continue
        advert = a201_advert(_with_maker_data(hass, info))
        if advert is None or advert["protocol"] != 3:
            continue
        address = info.address.upper()
        found.setdefault(address, {**advert, "address": address, "name": getattr(info, "name", None)})
    return found


def _session(hass: HomeAssistant, address: str, record: dict, profile: dict):
    from . import session_for

    return session_for(hass, None, address, record, profile)


async def async_verify_keys(hass: HomeAssistant, address: str, record: dict, profile: dict) -> bool:
    """Log in under the record's keys and check the lock says it is bound."""
    session = _session(hass, address, record, profile)
    try:
        return bool(await session.async_connect() and session.bound_flag == 1)
    finally:
        await session.async_disconnect()


async def async_pair_padlock(hass: HomeAssistant, address: str, record: dict, profile: dict) -> dict:
    """Pair an unbound padlock or door lock with the record's keys, then prove it with a fresh login.

    The record must already be saved (DeviceStore pending): if the pair takes and its answer
    is lost, those keys are the only ones the padlock answers to.
    """
    answer = await _session(hass, address, record, profile).async_pair_unbound()
    _LOGGER.info("Pair of %s answered %s; logging in under the new key", address, answer)
    await asyncio.sleep(SETTLE_SECONDS)
    verified = False
    for attempt in range(1, VERIFY_TRIES + 1):
        try:
            verified = await async_verify_keys(hass, address, record, profile)
        except Exception as err:  # noqa: BLE001 - a weak link; the next try may get through
            _LOGGER.info("Login to %s under its new key failed (try %d of %d): %s", address, attempt, VERIFY_TRIES, err)
        if verified:
            break
        if attempt < VERIFY_TRIES:
            await asyncio.sleep(VERIFY_GAP_SECONDS)
    outcome = {"answer": answer, "verified": verified}
    if verified:
        outcome.update(await async_write_check_code(hass, address, record, profile))
    return outcome


async def async_write_check_code(hass: HomeAssistant, address: str, record: dict, profile: dict) -> dict:
    """Write the record's check code to a door lock just paired here (data point 70). {} for a padlock.

    Never raises: the pair already stands, and the code is kept in the record either way, so an unlock
    test at the lock shows whether it took. Untried on a real lock (2026-11-15).
    """
    payload = check_code_payload(record)
    if payload is None or (profile or {}).get("protocol_version", 3) < 4:
        return {}
    session = _session(hass, address, record, profile)
    try:
        if not await session.async_connect():
            return {"check_code": "not written: no login"}
        echo = await session.async_send_dp_raw(DP_CHECK_CODE, payload)
        if echo is None:
            result = "written, no echo"
        elif echo.get("raw") == payload:
            result = "written and echoed"
        else:
            result = f"written, echoed {len(echo.get('raw') or b'')} other bytes"
    except Exception as err:  # noqa: BLE001 - reported on the screen and in the log
        result = f"not written: {type(err).__name__}: {err}"
    finally:
        await session.async_disconnect()
    _LOGGER.info("Check code for %s: %s", address, result)
    return {"check_code": result}


async def async_wait_unbound(
    hass: HomeAssistant, address: str, timeout: float | None = None
) -> bool:
    """True once the padlock is heard advertising NOT BOUND, False if not within timeout."""
    address = address.upper()
    timeout = UNBIND_WAIT_SECONDS if timeout is None else timeout
    waited = 0.0
    while True:
        heard = padlocks_in_range(hass).get(address)
        if heard is not None and not heard["bound"]:
            return True
        if waited >= timeout:
            return False
        await asyncio.sleep(UNBIND_POLL_SECONDS)
        waited += UNBIND_POLL_SECONDS


async def _connect(
    coordinator: Any, touch_first: bool = False, on_awake: Callable[[], None] | None = None
) -> None:
    session = coordinator._session
    if touch_first:
        # A touch while a link was held made a DL101HA drop it within 7 to 22 seconds, and an
        # enrol or delete sent with no touch just before was dropped or ignored.
        # So the person touches the pad first, and a new connection logs in and writes at once.
        await session.async_disconnect()
    if session.is_connected:
        if on_awake is not None:
            on_awake()
    else:
        await async_wake(coordinator.hass, coordinator.mac, coordinator.profile, coordinator.device_name, on_awake)
    try:
        await coordinator._async_ensure_connected()
    except Exception as err:  # noqa: BLE001 - UpdateFailed and Bluetooth errors alike
        raise HomeAssistantError(
            f"Couldn't connect to {coordinator.device_name}. A lock asleep needs a touch on its pad or keypad first. ({err})"
        ) from err


async def _read_list(session: Any, dp: int, timeout: float) -> dict:
    reports = await session.async_send_dp_gather(
        dp, SYNC_MARKER, lambda d: d["raw"][:1] == b"\x01", timeout=timeout
    )
    return parse_sync_packets([d["raw"] for d in reports])


def _list_dp(coordinator: Any) -> int:
    dp = service_cfg(coordinator, "list_credentials").get("dp") or service_cfg(
        coordinator, "add_fingerprint"
    ).get("sync_dp")
    if dp is None:
        raise HomeAssistantError("Reading the lock's list is not supported by this device profile")
    return dp


async def async_read_methods(coordinator: Any) -> dict:
    """The lock's own list of unlocking methods (data point 54). Changes nothing on the lock."""
    dp = _list_dp(coordinator)
    timeout = float(service_cfg(coordinator, "list_credentials").get("timeout") or 12.0)
    async with coordinator._op_lock:
        session = coordinator._session
        try:
            await _connect(coordinator)
            return await _read_list(session, dp, timeout)
        finally:
            await session.async_disconnect()


def enrolment_finished(report: dict | None) -> bool:
    return bool(report) and report.get("stage") == "COMPLETE" and report.get("result") == "OK"


async def async_enrol_fingerprint(
    coordinator: Any,
    member_id: int,
    *,
    admin: bool = False,
    unique_id: int | None = None,
    timeout: float | None = None,
    on_report: Callable[[dict], None] | None = None,
    on_awake: Callable[[], None] | None = None,
) -> list[dict]:
    """Enrol a fingerprint; the person presses the reader about five times.

    Returns every progress report, parsed; the last one says how it ended. An enrolment that
    didn't finish is cancelled, so the lock stops waiting for a finger. Never retried: the
    padlock keeps enrolling after a link drops, and a retry would talk over it.
    """
    cfg = service_cfg(coordinator, "add_fingerprint")
    dp = cfg.get("dp")
    if dp is None:
        raise HomeAssistantError("add_fingerprint service not supported by this device profile")
    timeout = float(timeout or cfg.get("timeout") or 90)
    reports: list[dict] = []

    def progress(dp_report: dict) -> None:
        resp = parse_enroll_response(dp_report["raw"])
        reports.append(resp)
        _LOGGER.info("Fingerprint enrolment on %s: %s", coordinator.mac, resp)
        if on_report is not None:
            on_report(resp)

    async with coordinator._op_lock:
        session = coordinator._session
        session.plain_answers = True  # as every proven enrolment ran (0.4.7)
        try:
            await _connect(coordinator, bool(cfg.get("touch_first")), on_awake)
            if cfg.get("sync_dp"):
                await session.async_send_dp_raw(cfg["sync_dp"], SYNC_MARKER)
            payload = build_enroll_payload(CRED_FINGERPRINT, member_id, admin=admin, unique_id=unique_id)
            await session.async_send_dp_raw_long(
                dp, payload, timeout=timeout, on_report=progress,
                idle_timeout=float(cfg.get("idle_timeout") or ENROL_IDLE_SECONDS),
            )
            final = reports[-1] if reports else None
            if not enrolment_finished(final) and (final is None or final.get("stage") not in ("FAILED", "CANCELLED")):
                try:
                    await session.async_send_dp_fire_and_forget(
                        dp, 0, build_cancel_enroll_payload(CRED_FINGERPRINT, member_id, admin)
                    )
                except Exception:  # noqa: BLE001 - best effort
                    pass
        finally:
            await session.async_disconnect()
            session.plain_answers = False
    return reports


async def async_delete_methods(
    coordinator: Any,
    targets: list[tuple[int, int, int, bool]],
    *,
    read_after: bool = False,
    on_awake: Callable[[], None] | None = None,
) -> dict:
    """Delete methods by (type, member, hardware number, admin), on one connection.

    Returns {"results": [parsed answer per target], "lock": the list read afterwards on the
    same link, or None}. On a DL101HA a fresh connection took up to a minute, so the list
    is read before letting go.
    """
    cfg = service_cfg(coordinator, "delete_credential")
    dp = cfg.get("dp")
    if dp is None:
        raise HomeAssistantError("delete_credential service not supported by this device profile")
    timeout = float(cfg.get("timeout") or 6.0)
    results: list[dict] = []
    listing = None
    async with coordinator._op_lock:
        session = coordinator._session
        session.plain_answers = True  # as every proven delete ran (0.4.7)
        try:
            await _connect(coordinator, bool(cfg.get("touch_first")), on_awake)
            for cred_type, member_id, hw_id, admin in targets:
                payload = build_delete_payload(cred_type, member_id, hw_id, admin=admin)
                answers = await session.async_send_dp_gather(
                    dp, payload, lambda d: len(d["raw"]) >= 7, timeout=timeout
                )
                answer = next((a for a in answers if len(a["raw"]) >= 7), None)
                resp = parse_delete_response(answer["raw"]) if answer else {"result": "no_answer"}
                _LOGGER.info("Delete type %d member %d hw %d on %s: %s",
                             cred_type, member_id, hw_id, coordinator.mac, resp)
                results.append({"cred_type": cred_type, "member_id": member_id, "hw_id": hw_id, **resp})
            if read_after and session.is_connected:
                list_timeout = float(service_cfg(coordinator, "list_credentials").get("timeout") or 12.0)
                listing = await _read_list(session, _list_dp(coordinator), list_timeout)
        finally:
            await session.async_disconnect()
            session.plain_answers = False
    return {"results": results, "lock": listing}


async def async_unbind(coordinator: Any) -> str:
    """Tuya's unbind: wipes every credential, and the lock then advertises not bound."""
    async with coordinator._op_lock:
        session = coordinator._session
        try:
            await _connect(coordinator, touch_first=True)
            try:
                return await session.async_unbind()
            except Exception as err:  # noqa: BLE001 - the unbind went out; its advert decides
                # A DL101HA drops the link instead of answering, so an error after the
                # command was sent says nothing about whether it took.
                _LOGGER.info("Unbind of %s got no answer (%s)", coordinator.mac, err)
                return "no_answer"
        finally:
            await session.async_disconnect()
