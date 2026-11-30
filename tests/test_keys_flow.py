"""Adding a lock by typing its keys: no Tuya integration involved (0.3.1, 2026-11-14)."""

from __future__ import annotations

import hashlib
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from homeassistant.config_entries import SOURCE_USER
from homeassistant.data_entry_flow import FlowResultType

from custom_components.tuya_ble_lock.config_flow import record_from_keys
from custom_components.tuya_ble_lock.const import DOMAIN, STORAGE_KEY_DEVICES
from custom_components.tuya_ble_lock.tuya_source import any_advert_uuid, decrypt_a201_uuid

from .conftest import LOCK_A, advert

A201 = "0000a201-0000-1000-8000-00805f9b34fb"
DISCOVERED = "custom_components.tuya_ble_lock.config_flow.bluetooth.async_discovered_service_info"

# Made-up padlock. No real key belongs in this folder.
PADLOCK = {
    "address": "AA:BB:CC:00:00:09",
    "uuid": "pppp5555qqqq6666",
    "id": "bf00000000000000000p",
    "local_key": "k3yPPPPPPPPPPPPP",
    "name": "Test Padlock",
}


def padlock_advert(lock: dict, uuid: str | None = None) -> SimpleNamespace:
    """An A201 advertisement laid out as the DL101HA's real ones are (checked 2026-11-14)."""
    service_data = b"\x00" + hashlib.sha1(lock["address"].encode()).digest()[:8]
    key = hashlib.md5(service_data[1:]).digest()
    enc = Cipher(algorithms.AES(key), modes.CBC(key)).encryptor()
    cipher = enc.update((uuid or lock["uuid"]).encode()) + enc.finalize()
    return SimpleNamespace(
        name="LJ",
        address=lock["address"],
        rssi=-70,
        service_data={A201: service_data},
        manufacturer_data={0x07D0: bytes.fromhex("400304000000") + cipher},
        service_uuids=[A201],
    )


def _keys_for(lock: dict, **extra) -> dict:
    data = {
        "address": lock["address"],
        "name": lock["name"],
        "product_id": extra.pop("product_id", "etn50s9o"),
        "device_id": lock["id"],
        "uuid": lock["uuid"],
        "local_key": lock["local_key"],
        "login_scheme": "old",
        "member_slot": 1,
    }
    data.update(extra)
    return data


async def _keys_form(hass, adverts):
    with patch(DISCOVERED, return_value=adverts):
        result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
        if result["type"] is FlowResultType.MENU:
            result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "keys"})
    return result


async def _submit(hass, result, data, adverts):
    with patch(DISCOVERED, return_value=adverts):
        return await hass.config_entries.flow.async_configure(result["flow_id"], data)


def _stored(hass_storage):
    return hass_storage[STORAGE_KEY_DEVICES]["data"]["devices"]


def test_padlock_advert_uuid_decodes():
    info = padlock_advert(PADLOCK)
    assert any_advert_uuid(info) == PADLOCK["uuid"]
    assert decrypt_a201_uuid(b"\x01abc", bytes(22)) is None  # not the 00 layout
    assert any_advert_uuid(advert(LOCK_A)) == LOCK_A["uuid"]  # FD50 still works


async def test_without_tuya_the_add_screen_asks_for_keys(hass, hass_storage):
    adverts = [padlock_advert(PADLOCK)]
    result = await _keys_form(hass, adverts)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "keys"
    assert set(result["data_schema"].schema["address"].container) == {PADLOCK["address"]}

    result = await _submit(hass, result, _keys_for(PADLOCK), adverts)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    await hass.async_block_till_done()

    record = _stored(hass_storage)[PADLOCK["address"]]
    assert record == record_from_keys(
        name=PADLOCK["name"], product_id="etn50s9o", device_id=PADLOCK["id"],
        uuid=PADLOCK["uuid"], local_key=PADLOCK["local_key"],
    )
    assert record["key_source"] == "manual"
    assert bytes.fromhex(record["login_key"]) == PADLOCK["local_key"][:6].encode()
    assert "check_code" not in record
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert PADLOCK["address"] in entry.runtime_data.coordinators


async def test_the_menu_offers_pair_and_keys(hass):
    with patch(DISCOVERED, return_value=[]):
        result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["pair", "keys"]


async def test_a_door_lock_keeps_its_typed_check_code(hass, hass_storage):
    adverts = [advert(LOCK_A)]
    result = await _keys_form(hass, adverts)
    data = _keys_for(LOCK_A, product_id="yjzyyfqc", check_code="13572468", member_slot=3)
    result = await _submit(hass, result, data, adverts)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    await hass.async_block_till_done()
    record = _stored(hass_storage)[LOCK_A["address"]]
    assert record["unlock_prefix"] == "0003ffff"
    assert bytes.fromhex(record["check_code"]) == b"13572468"


async def test_typed_keys_outlast_the_tuya_integration(hass, hass_storage, tuya_entry):
    adverts = [advert(LOCK_A)]
    result = await _keys_form(hass, adverts)
    result = await _submit(hass, result, _keys_for(LOCK_A, product_id="yjzyyfqc", local_key="t9pedKEYxxxxxxxx"), adverts)
    entry = result["result"]
    await hass.async_block_till_done()
    # The Tuya integration holds a different key for the same lock; a reload must not take it.
    assert tuya_entry.runtime_data.manager.device_map[LOCK_A["id"]].local_key != "t9pedKEYxxxxxxxx"
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    record = _stored(hass_storage)[LOCK_A["address"]]
    assert record["local_key"] == "t9pedKEYxxxxxxxx"
    assert bytes.fromhex(record["login_key"]) == b"t9pedK"
    assert record["key_source"] == "manual"
    # The check code was left blank. Until 0.4.11 the Tuya integration's filled the gap; now nothing does.
    assert "check_code" not in record and "unlock_prefix" not in record


@pytest.mark.parametrize(
    ("change", "field", "error"),
    [
        ({"uuid": "9999888877776666"}, "uuid", "uuid_mismatch"),
        ({"local_key": "short"}, "local_key", "bad_local_key"),
        ({"device_id": "bf 00"}, "device_id", "bad_device_id"),
        ({"check_code": "1234"}, "check_code", "bad_check_code"),
        ({"login_scheme": "sec"}, "sec_key", "sec_key_needed"),
    ],
)
async def test_typed_keys_are_checked(hass, hass_storage, change, field, error):
    adverts = [padlock_advert(PADLOCK)]
    result = await _keys_form(hass, adverts)
    result = await _submit(hass, result, _keys_for(PADLOCK, **change), adverts)
    assert result["type"] is FlowResultType.FORM
    assert result["step_id"] == "keys"
    assert result["errors"] == {field: error}
    assert STORAGE_KEY_DEVICES not in hass_storage


async def test_keys_step_with_nothing_in_range(hass):
    result = await _keys_form(hass, [])
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_devices_found"
