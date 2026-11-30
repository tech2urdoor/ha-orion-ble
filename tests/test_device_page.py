"""Fingerprints from a lock's own device page (0.4.4).

Home Assistant gives a hub's Configure screens no way in from a device page, so the page carries a name
field, Add fingerprint, a Fingerprint choice, Delete fingerprint, and a Fingerprints sensor that says
what to do next. These run against the simulated factory padlock of test_padlock_setup, paired first.
"""

from __future__ import annotations

import asyncio
from datetime import timedelta
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import entity_registry as er
from homeassistant.helpers.event import async_track_state_change_event
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.tuya_ble_lock import fingerprints, manage
from custom_components.tuya_ble_lock.const import DOMAIN

from .test_keys_flow import PADLOCK
from .test_padlock_setup import _pair, _until, no_settle, padlock  # noqa: F401 - fixtures
from .test_simulated_lock import clock  # noqa: F401 - a fixture

MAC = PADLOCK["address"]
NAME = "Test Padlock A"  # what _pair names it


def _ids(hass) -> SimpleNamespace:
    registry = er.async_get(hass)

    def get(domain, suffix):
        return registry.async_get_entity_id(domain, DOMAIN, f"{MAC}_{suffix}")

    return SimpleNamespace(
        name=get("text", "fingerprint_name"), add=get("button", "add_fingerprint"),
        choice=get("select", "fingerprint"), delete=get("button", "delete_fingerprint"),
        sensor=get("sensor", "fingerprints"),
    )


def _desk(hass) -> fingerprints.Desk:
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    return entry.runtime_data.coordinators[MAC].fingerprint_desk


def _shown(hass, entity_id) -> list[str]:
    """Every state the entity shows from now on, in order."""
    seen: list[str] = []

    @callback
    def changed(event):
        new = event.data["new_state"]
        if new is not None and (not seen or seen[-1] != new.state):
            seen.append(new.state)

    async_track_state_change_event(hass, [entity_id], changed)
    return seen


async def _press(hass, entity_id) -> None:
    await hass.services.async_call("button", "press", {"entity_id": entity_id}, blocking=True)


async def _paired(hass) -> SimpleNamespace:
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    await hass.async_block_till_done()
    return _ids(hass)


async def test_a_padlock_page_carries_the_fingerprint_controls(hass, hass_storage, padlock):
    ids = await _paired(hass)
    assert None not in vars(ids).values(), ids
    assert hass.states.get(ids.sensor).state == "0 named here"
    assert hass.states.get(ids.choice).attributes["options"] == ["None chosen"]
    assert hass.states.get(ids.name).state == ""
    registry = er.async_get(hass)
    for entity_id in (ids.name, ids.add, ids.choice, ids.delete):
        assert registry.async_get(entity_id).entity_category == "config", entity_id
    assert registry.async_get(ids.sensor).entity_category is None  # shown with the sensors, not tucked away


async def test_a_fingerprint_added_from_the_page_is_named_counted_and_deleted(hass, hass_storage, padlock):
    ids = await _paired(hass)
    connects = padlock.connects
    shown = _shown(hass, ids.sensor)

    await hass.services.async_call("text", "set_value", {"entity_id": ids.name, "value": " Right thumb "}, blocking=True)
    await _press(hass, ids.add)
    await hass.async_block_till_done(wait_background_tasks=True)

    assert padlock.fingerprints == {60: 1}
    assert padlock.connects == connects + 1  # a fresh link after the wake
    assert shown[0] == "Touch the pad to wake it", shown
    assert shown[1] == "Wait for its light, don't press yet", shown
    assert "Press now: 0 of 5" in shown and "Press again: 4 of 5" in shown, shown
    assert shown[-1] == "Added Right thumb as 60", shown
    store = hass.data[DOMAIN]["credential_store"]
    [cred] = store.get_credentials_for_lock(MAC)
    assert (cred.hw_id, cred.member_id, cred.name) == (60, 1, "Right thumb")
    state = hass.states.get(ids.sensor)
    assert state.attributes["fingerprints"] == [{"number": 60, "member": 1, "name": "Right thumb"}]
    assert state.attributes["busy"] is False
    assert state.attributes["last_result"].startswith(f"Saved on {NAME} as fingerprint 60, member 1, named Right thumb")
    assert hass.states.get(ids.name).state == ""  # cleared for the next one
    assert hass.states.get(ids.choice).attributes["options"] == ["None chosen", "Right thumb (60)"]

    # The result stays two minutes, then the sensor counts again.
    async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=fingerprints.RESULT_SECONDS + 1))
    await hass.async_block_till_done()
    assert hass.states.get(ids.sensor).state == "1 named here"

    # Delete: choose it, press Delete fingerprint.
    await hass.services.async_call("select", "select_option", {"entity_id": ids.choice, "option": "Right thumb (60)"},
                                   blocking=True)
    assert hass.states.get(ids.choice).state == "Right thumb (60)"
    await _press(hass, ids.delete)
    await hass.async_block_till_done(wait_background_tasks=True)
    assert padlock.fingerprints == {}
    assert store.get_credentials_for_lock(MAC) == []
    assert shown[-1] == "Deleted Right thumb", shown
    assert "Deleting Right thumb" in shown, shown
    assert hass.states.get(ids.sensor).attributes["last_result"] == f"Deleted Right thumb (60) from {NAME}."
    assert hass.states.get(ids.choice).state == "None chosen"
    assert hass.states.get(ids.choice).attributes["options"] == ["None chosen"]


async def test_an_add_with_no_name_is_named_for_its_member(hass, hass_storage, padlock):
    ids = await _paired(hass)
    await _press(hass, ids.add)
    await hass.async_block_till_done(wait_background_tasks=True)
    store = hass.data[DOMAIN]["credential_store"]
    [cred] = store.get_credentials_for_lock(MAC)
    assert cred.name == f"{store.get_member(1).name} Fingerprint"
    assert hass.states.get(ids.sensor).state == f"Added {cred.name} as 60"


async def test_delete_with_nothing_chosen_says_what_to_do(hass, hass_storage, padlock):
    ids = await _paired(hass)
    with pytest.raises(HomeAssistantError, match="Choose the fingerprint to delete under Fingerprint first"):
        await _press(hass, ids.delete)
    assert padlock.dp_writes == []


async def test_a_second_press_while_one_runs_is_refused(hass, hass_storage, padlock):
    ids = await _paired(hass)
    release, started = asyncio.Event(), asyncio.Event()

    async def enrol(coordinator, member_id, on_report=None, on_awake=None, **kwargs):
        on_awake()
        on_report({"stage": "STARTED", "count": 5})
        started.set()
        await release.wait()
        final = {"stage": "COMPLETE", "hw_id": 62}
        on_report(final)
        return [final]

    with (patch.object(manage, "async_enrol_fingerprint", enrol),
          patch.object(manage, "enrolment_finished", lambda f: bool(f) and f.get("stage") == "COMPLETE")):
        await _press(hass, ids.add)
        await started.wait()
        assert hass.states.get(ids.sensor).state == "Press now: 0 of 5"
        assert hass.states.get(ids.sensor).attributes["busy"] is True
        with pytest.raises(HomeAssistantError, match=f"{NAME} is busy with a fingerprint already"):
            await _press(hass, ids.add)
        await fingerprints.async_save(hass, MAC, 1, 60, "Thumb")
        await hass.services.async_call("select", "select_option", {"entity_id": ids.choice, "option": "Thumb (60)"},
                                       blocking=True)
        with pytest.raises(HomeAssistantError, match="busy"):
            await _press(hass, ids.delete)
        release.set()
        await hass.async_block_till_done(wait_background_tasks=True)
    assert hass.states.get(ids.sensor).state == "Added Member 1 Fingerprint as 62"
    assert hass.states.get(ids.sensor).attributes["busy"] is False


async def test_an_add_the_lock_gave_up_on_says_too_slow(hass, hass_storage, padlock):
    ids = await _paired(hass)

    async def enrol(coordinator, member_id, on_report=None, on_awake=None, **kwargs):
        on_awake()
        reports = [{"stage": "STARTED", "count": 5}, {"stage": "IN_PROGRESS", "count": 1},
                   {"stage": "IN_PROGRESS", "count": 2}]
        for report in reports:
            on_report(report)
        return reports

    with (patch.object(manage, "async_enrol_fingerprint", enrol),
          patch.object(manage, "enrolment_finished", lambda f: bool(f) and f.get("stage") == "COMPLETE")):
        await hass.services.async_call("text", "set_value", {"entity_id": ids.name, "value": "Thumb"}, blocking=True)
        await _press(hass, ids.add)
        await hass.async_block_till_done(wait_background_tasks=True)
    state = hass.states.get(ids.sensor)
    assert state.state == "Not added: too slow, 2 of 5 presses"
    assert "roughly 10 seconds" in state.attributes["last_result"]
    assert hass.states.get(ids.name).state == "Thumb"  # kept for the next try
    assert hass.data[DOMAIN]["credential_store"].get_credentials_for_lock(MAC) == []


async def test_a_padlock_that_never_wakes_is_left_alone_and_the_page_says_so(hass, hass_storage, padlock, proxies):
    ids = await _paired(hass)
    connects = padlock.connects
    proxies.awake = False
    with patch.object(manage, "WAKE_WAIT_SECONDS", 0.05):
        await _press(hass, ids.add)
        assert hass.states.get(ids.sensor).state == "Touch the pad to wake it"
        await _until(lambda: not _desk(hass).busy)
        await hass.async_block_till_done()
    state = hass.states.get(ids.sensor)
    assert state.state == "Not added: it didn't wake", state
    assert "didn't wake" in state.attributes["last_result"]
    assert padlock.connects == connects and padlock.fingerprints == {}


async def test_the_page_follows_names_changed_elsewhere(hass, hass_storage, padlock):
    # Configure and the services save through the same store; the page follows each change.
    ids = await _paired(hass)
    await fingerprints.async_save(hass, MAC, 2, 61, "Guest")
    await hass.async_block_till_done()
    assert hass.states.get(ids.choice).attributes["options"] == ["None chosen", "Guest (61)"]
    assert hass.states.get(ids.sensor).state == "1 named here"
    await hass.services.async_call("select", "select_option", {"entity_id": ids.choice, "option": "Guest (61)"},
                                   blocking=True)

    # A number the lock reuses gets the new name only.
    await fingerprints.async_save(hass, MAC, 2, 61, "Guest left")
    await hass.async_block_till_done()
    assert hass.states.get(ids.choice).attributes["options"] == ["None chosen", "Guest left (61)"]
    assert hass.states.get(ids.choice).state == "Guest left (61)"

    await fingerprints.async_forget(hass, MAC, 2, 61)
    await hass.async_block_till_done()
    assert hass.states.get(ids.choice).attributes["options"] == ["None chosen"]
    assert hass.states.get(ids.sensor).state == "0 named here"
    # The choice pointed at a fingerprint that has gone: delete says so and asks again.
    with pytest.raises(HomeAssistantError, match="isn't recorded here any more"):
        await _press(hass, ids.delete)
    assert _desk(hass).chosen is None
