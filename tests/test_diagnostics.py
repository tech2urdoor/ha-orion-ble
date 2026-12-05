"""The diagnostics download: enough for a bug report, nothing that identifies a lock, a person or a home, and
nothing sent to a lock to make it."""

from __future__ import annotations

import json
import time
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from homeassistant.helpers import device_registry as dr

from custom_components.tuya_ble_lock import diagnostics
from custom_components.tuya_ble_lock.const import CRED_FINGERPRINT, CRED_PASSWORD, DOMAIN, STORAGE_KEY_DEVICES

from .conftest import LOCK_A, LOCK_B
from .test_flow_and_entities import _add, _add_first_lock

# Made up, every one, and each must be missing from the download in every spelling a message might use.
SEC_KEY = "s3cK3yFAKEfake99"
PENDING = "AA:BB:CC:00:00:09"
PENDING_KEY = "feedfacefeedface"
MEMBER = "Pat Example"
FINGERPRINT = "Pat right thumb"
TEMP_PASSWORD_NAME = "Cleaner Thursday"
PROXY_ADDRESS = "DE:AD:BE:EF:00:07"
PROXY_NAME = "example-proxy-seven"
RENAMED = "Example renamed lock"


def spellings(address: str) -> set[str]:
    octets = address.split(":")
    joined = "".join(octets)
    return {address, address.lower(), address.replace(":", "-"), joined, joined.lower(),
            "".join(reversed(octets)), "".join(reversed(octets)).lower()}


async def _hub(hass, hass_storage):
    """Two locks with keys, check codes, a member, a named fingerprint, a temporary password and a pairing
    under way, all heard through a named proxy, and one with an error that quotes its address."""
    entry = await _add_first_lock(hass)
    await _add(hass, LOCK_B, login_scheme="sec", sec_key=SEC_KEY)
    await hass.async_block_till_done()
    data = entry.runtime_data
    await data.device_store.async_set_pending(PENDING, {"login_key": PENDING_KEY, "uuid": "pendinguuid0000"})
    store = data.credential_store
    member = await store.async_add_member(MEMBER)
    await store.async_add_credential(member.member_id, LOCK_A["address"], CRED_FINGERPRINT, 60, FINGERPRINT)
    await store.async_add_temp_password(LOCK_A["address"], TEMP_PASSWORD_NAME, 0, 2_000_000_000)
    a = data.coordinators[LOCK_A["address"]]
    a._process_dp_reports([{"id": 47, "raw": b"\x00"}, {"id": 8, "raw": b"\x00\x00\x00\x34"}])
    a.note_unlock_by(MEMBER)
    a.last_activity = {"dp": 71, "method": "bluetooth", "value": 1, "at": time.time() - 30, "from_log": True,
                       "by": "home_assistant", "who": MEMBER, "label": f"{MEMBER}, from Home Assistant"}
    a.last_exception = TimeoutError(f"{LOCK_A['address']} through {PROXY_NAME} ({PROXY_ADDRESS}) didn't answer")
    secrets = {SEC_KEY, PENDING_KEY, MEMBER, FINGERPRINT, TEMP_PASSWORD_NAME, PROXY_NAME, RENAMED}
    secrets |= spellings(PENDING) | spellings(PROXY_ADDRESS)
    for lock in (LOCK_A, LOCK_B):
        record = hass_storage[STORAGE_KEY_DEVICES]["data"]["devices"][lock["address"]]
        secrets |= spellings(lock["address"]) | {
            lock["uuid"], lock["id"], lock["local_key"], lock["local_key"][:6], lock["code"].decode(),
            lock["code"].hex(), lock["name"], record["login_key"], record["check_code"],
        }
        if record.get("virtual_id"):
            secrets.add(record["virtual_id"])
    return entry, secrets


def _heard_through_a_named_proxy():
    """The proxies say who heard each lock, by the proxy's address and name."""
    from homeassistant.components import bluetooth

    info = SimpleNamespace(time=bluetooth.MONOTONIC_TIME() - 2, rssi=-68, source=PROXY_ADDRESS)
    scanner = SimpleNamespace(name=f"{PROXY_NAME} ({PROXY_ADDRESS})")
    return (
        patch.object(diagnostics.bluetooth, "async_last_service_info", return_value=info),
        patch.object(diagnostics.bluetooth, "async_scanner_by_source", return_value=scanner),
    )


def _device(hass, entry, address):
    return next(
        device for device in dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
        if (DOMAIN, address) in device.identifiers
    )


def _assert_nothing_private(diag, secrets) -> None:
    text = json.dumps(diag).lower()
    found = sorted(secret for secret in secrets if secret.lower() in text)
    assert found == [], found


async def test_the_entry_download_holds_nothing_private(hass, hass_storage) -> None:
    entry, secrets = await _hub(hass, hass_storage)
    heard, scanner = _heard_through_a_named_proxy()
    with heard, scanner:
        diag = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    _assert_nothing_private(diag, secrets)
    assert "le" not in diag["locks"]  # locks are numbered, never keyed by address
    assert "didn't answer" in diag["locks"]["lock 1"]["status"]["last_error"]


async def test_the_device_download_holds_nothing_private(hass, hass_storage) -> None:
    entry, secrets = await _hub(hass, hass_storage)
    registry = dr.async_get(hass)
    device = _device(hass, entry, LOCK_A["address"])
    registry.async_update_device(device.id, name_by_user=RENAMED)
    device = registry.async_get(device.id)
    heard, scanner = _heard_through_a_named_proxy()
    with heard, scanner:
        diag = await diagnostics.async_get_device_diagnostics(hass, entry, device)
    _assert_nothing_private(diag, secrets)
    assert diag["lock"]["record"]["has_check_code"] is True
    assert diag["device"]["name_by_user"] == "**REDACTED**"


async def test_what_a_bug_report_needs(hass, hass_storage) -> None:
    entry, _secrets = await _hub(hass, hass_storage)
    heard, scanner = _heard_through_a_named_proxy()
    with heard, scanner:
        diag = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    json.dumps(diag)  # it has to be written out as JSON
    assert diag["integration_version"]
    assert diag["entry"]["title"] == "**REDACTED**"
    assert (diag["locks_held"], diag["pairings_pending"], diag["members"], diag["temporary_passwords"]) == (2, 1, 1, 1)
    assert set(diag["locks"]) == {"lock 1", "lock 2"}
    a, b = diag["locks"]["lock 1"], diag["locks"]["lock 2"]
    assert set(a) == {"model", "record", "connection", "heard", "status", "credentials"}
    assert a["model"]["product_id"] == "yjzyyfqc" and a["model"]["protocol_version"] == 4
    assert a["record"]["login_scheme"] == "old" and b["record"]["login_scheme"] == "sec"
    assert a["record"]["has_login_key"] is True and a["record"]["has_sec_key"] is False
    assert b["record"]["has_sec_key"] is True
    assert a["status"]["state"]["motor_state"] is not None and a["status"]["state"]["battery_percent"] == 52
    assert a["status"]["seconds_since_battery_report"] is not None
    assert a["status"]["last_activity"]["method"] == "bluetooth"
    assert a["status"]["last_activity"]["by"] == "home_assistant"
    assert "who" not in a["status"]["last_activity"] and "label" not in a["status"]["last_activity"]
    assert a["status"]["last_error"].startswith("TimeoutError: **REDACTED** through **REDACTED**")
    assert a["status"]["read_every_seconds"] == 12 * 3600
    assert a["credentials"] == {"fingerprints": 1} and b["credentials"] == {}
    assert a["connection"]["connected"] is False and a["connection"]["in_cooldown"] in (True, False)
    assert a["heard"] == {"heard": True, "seconds_since_heard": a["heard"]["seconds_since_heard"], "rssi": -68}


async def test_making_it_sends_nothing_to_a_lock(hass, hass_storage) -> None:
    """Diagnostics are read from memory. Every call that could reach a lock is replaced and none may run."""
    entry, _secrets = await _hub(hass, hass_storage)
    mocks = []
    patches = []
    for coordinator in entry.runtime_data.coordinators.values():
        session = coordinator._session
        for name in dir(type(session)):
            if name.startswith(("async_", "_collect", "_write", "_send")) and callable(getattr(session, name)):
                mock = AsyncMock()
                patches.append(patch.object(session, name, mock))
                mocks.append((name, mock))
        for name in ("async_refresh", "async_request_refresh", "async_manual_refresh", "async_one_shot_status"):
            mock = AsyncMock()
            patches.append(patch.object(coordinator, name, mock))
            mocks.append((name, mock))
    for p in patches:
        p.start()
    try:
        await diagnostics.async_get_config_entry_diagnostics(hass, entry)
        device = _device(hass, entry, LOCK_B["address"])
        await diagnostics.async_get_device_diagnostics(hass, entry, device)
    finally:
        for p in patches:
            p.stop()
    assert mocks, "nothing was guarded"
    called = [name for name, mock in mocks if mock.called]
    assert called == [], called


async def test_a_lock_never_heard_or_read(hass, hass_storage) -> None:
    entry = await _add_first_lock(hass)
    with patch.object(diagnostics.bluetooth, "async_last_service_info", return_value=None):
        diag = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    lock = diag["locks"]["lock 1"]
    assert lock["heard"] == {"heard": False, "seconds_since_heard": None, "rssi": None}
    assert lock["status"]["last_activity"] is None and lock["status"]["last_error"] is None
    assert lock["connection"]["seconds_since_failed_login"] is None
    assert diag["pairings_pending"] == 0 and diag["members"] == 0
    json.dumps(diag)


async def test_a_password_is_counted_by_kind_and_its_name_stays_out(hass, hass_storage) -> None:
    entry, secrets = await _hub(hass, hass_storage)
    store = entry.runtime_data.credential_store
    await store.async_add_credential(1, LOCK_B["address"], CRED_PASSWORD, 2, "Pat Example front PIN 4321")
    heard, scanner = _heard_through_a_named_proxy()
    with heard, scanner:
        diag = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    assert diag["locks"]["lock 2"]["credentials"] == {"passwords": 1}
    _assert_nothing_private(diag, secrets | {"Pat Example front PIN 4321", "4321"})


async def test_a_proxy_named_in_an_error_is_hidden_when_it_no_longer_hears_the_lock(hass, hass_storage) -> None:
    """No pattern finds a proxy's name, so every proxy Home Assistant knows is hidden, heard or not."""
    entry, secrets = await _hub(hass, hass_storage)
    known = [SimpleNamespace(name=f"{PROXY_NAME} ({PROXY_ADDRESS})", source=PROXY_ADDRESS)]
    with (
        patch.object(diagnostics.bluetooth, "async_last_service_info", return_value=None),
        patch.object(diagnostics.bluetooth, "async_current_scanners", return_value=known),
    ):
        diag = await diagnostics.async_get_config_entry_diagnostics(hass, entry)
    _assert_nothing_private(diag, secrets)
    assert "didn't answer" in diag["locks"]["lock 1"]["status"]["last_error"]


def test_every_secret_a_record_holds_is_redacted_by_key_too() -> None:
    """The free-text masking alone would catch these in the tests above. This keeps the key list honest on its own,
    so a value the masking misses (one too short to hunt, say) is still blanked wherever its key turns up."""
    assert set(diagnostics.SECRET_FIELDS) <= diagnostics.TO_REDACT
    record = {key: f"fake-{key}" for key in diagnostics.SECRET_FIELDS} | {"member_slot": 7, "name": "x"}
    redacted = diagnostics.async_redact_data(record, diagnostics.TO_REDACT)
    assert set(redacted.values()) == {"**REDACTED**"}
