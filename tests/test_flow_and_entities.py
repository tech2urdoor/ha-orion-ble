"""Setup flow, entity creation, lock state and the unlock command, with no real lock."""

from __future__ import annotations

import struct
from unittest.mock import AsyncMock, patch

import pytest
from homeassistant.config_entries import SOURCE_BLUETOOTH, SOURCE_USER
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr, entity_registry as er

from custom_components.tuya_ble_lock.const import DOMAIN, STORAGE_KEY_DEVICES

from .conftest import LOCK_A, LOCK_B, advert, lock_keys, tuya_device

NOW = 1_800_000_000
DISCOVERED = "custom_components.tuya_ble_lock.config_flow.bluetooth.async_discovered_service_info"


async def _discover(hass, lock, **kwargs):
    return await hass.config_entries.flow.async_init(
        DOMAIN, context={"source": SOURCE_BLUETOOTH}, data=advert(lock, **kwargs)
    )


async def _add(hass, lock=LOCK_A, **keys):
    """Add a lock from the add screen by its keys, with only that lock in range."""
    adverts = [advert(lock)]
    with patch(DISCOVERED, return_value=adverts):
        result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
        assert result["type"] is FlowResultType.MENU, result
        result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "keys"})
        assert result["step_id"] == "keys", result
        return await hass.config_entries.flow.async_configure(result["flow_id"], lock_keys(lock, **keys))


async def _add_first_lock(hass, lock=LOCK_A, **keys):
    result = await _add(hass, lock, **keys)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    await hass.async_block_till_done()
    return result["result"]


def _stored(hass_storage):
    return hass_storage[STORAGE_KEY_DEVICES]["data"]["devices"]


async def test_a_lock_added_by_its_keys_keeps_no_login(hass, hass_storage):
    entry = await _add_first_lock(hass)

    # Nothing account-shaped is kept: upstream stored an email and password here.
    assert entry.data == {}
    assert entry.options == {}

    record = _stored(hass_storage)[LOCK_A["address"]]
    assert bytes.fromhex(record["login_key"]) == LOCK_A["local_key"][:6].encode()
    assert record["unlock_prefix"] == "0001ffff"
    assert bytes.fromhex(record["check_code"]) == LOCK_A["code"]
    assert "auth_key" not in record

    # No entity may publish a credential.
    states = {s.entity_id: s for s in hass.states.async_all()}
    assert states, "no entities were created"
    for bad in ("login_key", "auth_key", "virtual_id", "uuid"):
        assert not [e for e in states if bad in e], states.keys()
    secrets = {LOCK_A["local_key"], LOCK_A["local_key"][:6], LOCK_A["code"].decode(), record["login_key"], record["check_code"]}
    for state in states.values():
        blob = f"{state.state} {state.attributes}"
        assert not [s for s in secrets if s in blob], state.entity_id


async def test_entities_for_dl026ha(hass):
    entry = await _add_first_lock(hass)
    registry = er.async_get(hass)
    domains = sorted(e.domain for e in er.async_entries_for_config_entry(registry, entry.entry_id))
    # 0.4.4 adds the device page's fingerprint controls: a name (text), a choice (select),
    # Add and Delete (buttons) and a Fingerprints sensor. 0.4.13 adds Battery low (binary sensor)
    # and Last activity (sensor), from the lock's own alarms and opening records.
    assert domains == [
        "binary_sensor", "button", "button", "button", "lock", "number", "select", "select",
        "sensor", "sensor", "sensor", "switch", "switch", "text",
    ], domains

    registry = dr.async_get(hass)
    device = registry.async_get_device_by_identifier((DOMAIN, LOCK_A["address"]), entry.entry_id)
    assert device.name == LOCK_A["name"]
    # Orion's lock, not "DL026HA by Tuya"; and no made-up hub it is "connected via".
    assert (device.manufacturer, device.model, device.model_id) == (
        "Orion", "Grid Connect fingerprint door lock", "DL026HA")
    assert device.via_device_id is None
    assert registry.async_get_device_by_identifier((DOMAIN, entry.entry_id), entry.entry_id) is None


async def test_a_hub_left_by_an_earlier_version_is_removed(hass):
    # Up to 0.4.3 every lock's page said "Connected via Tuya BLE Locks", a hub device that did nothing.
    entry = await _add_first_lock(hass)
    registry = dr.async_get(hass)
    hub = registry.async_get_or_create(
        config_entry_id=entry.entry_id, identifiers={(DOMAIN, entry.entry_id)},
        name="Tuya BLE Locks", manufacturer="Tuya", model="BLE Lock Hub",
    )
    device = registry.async_get_device_by_identifier((DOMAIN, LOCK_A["address"]), entry.entry_id)
    registry.async_update_device(device.id, via_device_id=hub.id)

    assert await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert registry.async_get(hub.id) is None
    assert registry.async_get(device.id).via_device_id is None


async def test_lock_state_only_follows_the_locks_report(hass):
    entry = await _add_first_lock(hass)
    coordinator = entry.runtime_data.coordinators[LOCK_A["address"]]
    entity_id = er.async_get(hass).async_get_entity_id("lock", DOMAIN, f"{LOCK_A['address']}_lock")

    assert hass.states.get(entity_id).state == "unknown"

    coordinator._process_dp_reports([{"id": 47, "raw": b"\x01"}])
    await hass.async_block_till_done()
    assert hass.states.get(entity_id).state == "unlocked"

    coordinator._process_dp_reports([{"id": 47, "raw": b"\x00"}])
    await hass.async_block_till_done()
    assert hass.states.get(entity_id).state == "locked"

    # Auto-lock being switched on or off says nothing about the bolt.
    coordinator._process_dp_reports([{"id": 33, "raw": b"\x00"}])
    await hass.async_block_till_done()
    assert hass.states.get(entity_id).state == "locked"

    coordinator._process_dp_reports([{"id": 8, "raw": b"\x00\x00\x00\x34"}])
    await hass.async_block_till_done()
    battery = er.async_get(hass).async_get_entity_id("sensor", DOMAIN, f"{LOCK_A['address']}_battery")
    assert hass.states.get(battery).state == "52"


# Only unlock: the DL026HA opens on a lock command too, so none is sent (remote_lock: false).
@pytest.mark.parametrize(("service", "action"), [("unlock", 1)])
async def test_command_carries_this_locks_own_code(hass, service, action):
    entry = await _add_first_lock(hass, LOCK_B)
    coordinator = entry.runtime_data.coordinators[LOCK_B["address"]]
    entity_id = er.async_get(hass).async_get_entity_id("lock", DOMAIN, f"{LOCK_B['address']}_lock")
    session = coordinator._session
    session.is_connected = True
    send = AsyncMock()

    async def collect(timeout=3.0):
        # The lock answers with its bolt state.
        coordinator._process_dp_reports([{"id": 47, "raw": bytes([action])}])
        return []

    with (
        patch.object(session, "async_send_dp_fire_and_forget", send),
        patch.object(session, "_collect", side_effect=collect) as collected,
        patch("custom_components.tuya_ble_lock.coordinator.time.time", return_value=NOW),
    ):
        await hass.services.async_call("lock", service, {"entity_id": entity_id}, blocking=True)
        session.is_connected = False
        await hass.async_block_till_done()

    dp, dp_type, payload = send.call_args.args
    assert (dp, dp_type) == (71, 0)
    assert payload == (
        bytes.fromhex("0002ffff") + LOCK_B["code"] + bytes([action]) + struct.pack(">I", NOW) + b"\x00\x00"
    )
    assert len(payload) == 19
    assert collected.call_args.kwargs == {"timeout": 8.0}
    assert hass.states.get(entity_id).state == ("unlocked" if action else "locked")


async def test_command_without_a_report_assumes_nothing(hass):
    entry = await _add_first_lock(hass)
    coordinator = entry.runtime_data.coordinators[LOCK_A["address"]]
    entity_id = er.async_get(hass).async_get_entity_id("lock", DOMAIN, f"{LOCK_A['address']}_lock")
    session = coordinator._session
    session.is_connected = True
    with (
        patch.object(session, "async_send_dp_fire_and_forget", AsyncMock()),
        patch.object(session, "_collect", AsyncMock(return_value=[])),
    ):
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
        session.is_connected = False
        await hass.async_block_till_done()
    assert hass.states.get(entity_id).state == "unknown"


async def test_unreachable_lock_raises_and_sends_nothing(hass):
    entry = await _add_first_lock(hass)
    coordinator = entry.runtime_data.coordinators[LOCK_A["address"]]
    entity_id = er.async_get(hass).async_get_entity_id("lock", DOMAIN, f"{LOCK_A['address']}_lock")
    send = AsyncMock()
    with patch.object(coordinator._session, "async_send_dp_fire_and_forget", send), pytest.raises(Exception):
        await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
    send.assert_not_called()
    state = hass.states.get(entity_id)
    assert state.state == "unknown"


async def test_second_lock_joins_the_same_hub(hass, hass_storage):
    entry = await _add_first_lock(hass)
    result = await _add(hass, LOCK_B)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "device_added"
    await hass.async_block_till_done()

    assert len(hass.config_entries.async_entries(DOMAIN)) == 1
    assert set(_stored(hass_storage)) == {LOCK_A["address"], LOCK_B["address"]}
    assert set(entry.runtime_data.coordinators) == {LOCK_A["address"], LOCK_B["address"]}
    assert _stored(hass_storage)[LOCK_B["address"]]["unlock_prefix"] == "0002ffff"


async def test_same_lock_is_not_offered_twice(hass):
    await _add_first_lock(hass)
    with patch(DISCOVERED, return_value=[advert(LOCK_A)]):
        result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
        result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "keys"})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_devices_found"
    result = await _discover(hass, LOCK_A)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "already_configured"


@pytest.mark.parametrize("with_tuya", [False, True])
async def test_discovery_adds_nothing_and_shows_no_card(hass, hass_storage, request, with_tuya):
    # Until 0.4.11 a discovered lock the Tuya integration held was offered on a card, with Tuya's keys.
    if with_tuya:
        request.getfixturevalue("tuya_entry")
    result = await _discover(hass, LOCK_A)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "not_supported"
    assert STORAGE_KEY_DEVICES not in hass_storage
    assert not hass.config_entries.async_entries(DOMAIN)
    assert not hass.config_entries.flow.async_progress()


async def test_the_add_screen_offers_pair_and_keys_only(hass):
    with patch(DISCOVERED, return_value=[]):
        result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["pair", "keys"]


async def test_a_lock_re_paired_in_tuya_keeps_the_keys_stored_here(hass, hass_storage, tuya_entry):
    # Until 0.4.11 a reload took a re-paired lock's new key and check code from the Tuya integration.
    entry = await _add_first_lock(hass)
    before = dict(_stored(hass_storage)[LOCK_A["address"]])
    changed = dict(LOCK_A, local_key="n3wKEYxxxxxxxxxx", code=b"99990000", central=4)
    tuya_entry.runtime_data.manager.device_map[LOCK_A["id"]] = tuya_device(changed)
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert _stored(hass_storage)[LOCK_A["address"]] == before


async def test_lock_keeps_working_with_tuya_integration_gone(hass, hass_storage, tuya_entry):
    entry = await _add_first_lock(hass)
    before = dict(_stored(hass_storage)[LOCK_A["address"]])
    # An unloaded Tuya entry has no runtime_data at all.
    del tuya_entry.runtime_data
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert _stored(hass_storage)[LOCK_A["address"]] == before
    assert LOCK_A["address"] in entry.runtime_data.coordinators


async def test_removing_the_integration_deletes_the_keys(hass, hass_storage):
    entry = await _add_first_lock(hass)
    assert STORAGE_KEY_DEVICES in hass_storage
    await hass.config_entries.async_remove(entry.entry_id)
    await hass.async_block_till_done()
    assert STORAGE_KEY_DEVICES not in hass_storage


async def test_battery_never_shows_what_the_tuya_integration_holds(hass, tuya_entry):
    """Until 0.4.11 Tuya's figure, carried by a hub, stood in when the lock had sent none. Now only the lock's own."""
    device = next(d for d in tuya_entry.runtime_data.manager.device_map.values() if d.uuid == LOCK_B["uuid"])
    device.status["residual_electricity"] = 51
    await _add_first_lock(hass, LOCK_B)
    battery = er.async_get(hass).async_get_entity_id("sensor", DOMAIN, f"{LOCK_B['address']}_battery")
    state = hass.states.get(battery)
    assert state.state == "unknown"
    assert "source" not in state.attributes
