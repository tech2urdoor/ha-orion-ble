"""The action unlock_within (0.4.23): Unlock on a padlock, with a time limit.

A plain press can open a padlock minutes later, because it waits out the padlock's rest after a login (0.4.9). On a
DL101HA on 2026-12-25 such a press sent its command more than seven minutes after it was made. With a time limit no
unlock command goes out after it. Here every wait runs on one fake clock, so a time is the padlock's own.
"""

from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import pytest
import voluptuous as vol
import yaml
from bleak.exc import BleakError
from homeassistant.exceptions import HomeAssistantError, ServiceNotSupported
from homeassistant.helpers import device_registry as dr, entity_registry as er
from homeassistant.setup import async_setup_component
from homeassistant.util import dt as dt_util

from custom_components.tuya_ble_lock import ble_session
from custom_components.tuya_ble_lock import coordinator as coordinator_module
from custom_components.tuya_ble_lock.const import DOMAIN

from .conftest import LOCK_B
from .test_padlock import (  # noqa: F401 - padlock_b is a fixture
    SimulatedPadlock, _controls, _ids, _logged_in_and_dropped, _shown, padlock_b,
)
from .test_simulated_lock import SimulatedLock, _setup, clock, fake_modules  # noqa: F401 - clock is a fixture

UNLOCK = (6, 1, b"\x01")


@pytest.fixture
def one_clock(clock):  # noqa: F811
    """The time limit is kept in the coordinator, so it goes by the padlock's clock too."""
    with patch.object(coordinator_module, "time", fake_modules(clock)[0]):
        yield clock


@pytest.fixture
async def padlock(hass, padlock_b, one_clock):  # noqa: F811
    """Sets up a simulated padlock: `await padlock(link_takes=…, …)` gives (padlock, coordinator, links made).

    link_takes is how long a Bluetooth connection takes to form, or a list of them, the last one for all after it.
    """
    started = []

    async def start(link_takes: float | list[float] = 0.0, **behaviour):
        takes = link_takes if isinstance(link_takes, list) else [link_takes]
        simulated = SimulatedPadlock(LOCK_B, clock=one_clock, **behaviour)
        entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
        coordinator._read_when_heard = False
        links: list[float] = []

        async def connect(**kwargs):
            links.append(one_clock.now)
            one_clock.now += takes[min(len(links), len(takes)) - 1]
            simulated.is_connected = True
            return simulated

        for each in (patches[0], patch.object(ble_session, "establish_connection", side_effect=connect)):
            each.start()
            started.append(each)
        started.append(entry)
        return simulated, coordinator, links

    yield start
    entry = started.pop()
    await hass.config_entries.async_unload(entry.entry_id)
    for each in started:
        each.stop()


async def _unlock_within(hass, seconds: float, **target):
    target = target or {"entity_id": _controls(hass)[0]}
    await hass.services.async_call(DOMAIN, "unlock_within", {"seconds": seconds, **target}, blocking=True)


async def test_it_opens_a_padlock_that_answers_in_time(hass, padlock):
    simulated, _, _ = await padlock()
    await _unlock_within(hass, 120)
    assert simulated.dp_writes == [UNLOCK]
    assert _shown(hass) == "on"
    assert hass.states.get(_ids(hass)[1]).state == "From Home Assistant"  # matched to the press, as a plain one is


async def test_a_rest_that_outlasts_the_limit_is_not_waited_out(hass, padlock, one_clock):
    # The plain press waits here and opens: test_an_unlock_pressed_inside_the_padlocks_login_rest_waits_it_out_and_opens.
    simulated, coordinator, _ = await padlock(rests_after_login=300)
    first = await _logged_in_and_dropped(hass, coordinator, simulated)
    one_clock.now += 60
    pressed = one_clock.now
    with pytest.raises(HomeAssistantError, match="didn't answer over Bluetooth"):
        await _unlock_within(hass, 120)
    assert simulated.dp_writes == [UNLOCK]  # the first press only
    assert simulated.last_login == first
    assert one_clock.now - pressed < 120  # it says so now, not when the time is up


async def test_a_rest_that_ends_inside_the_limit_is_waited_out(hass, padlock, one_clock):
    simulated, coordinator, _ = await padlock(rests_after_login=300)
    first = await _logged_in_and_dropped(hass, coordinator, simulated)
    one_clock.now = first + 260
    pressed = one_clock.now
    await _unlock_within(hass, 120)
    assert simulated.dp_writes == [UNLOCK, UNLOCK]
    assert 70 <= simulated.unlock_times[1] - pressed <= 120
    assert _shown(hass) == "on"


async def test_no_login_is_started_when_the_rest_ends_as_the_time_is_up(hass, padlock, one_clock):
    simulated, coordinator, links = await padlock(rests_after_login=300)
    first = await _logged_in_and_dropped(hass, coordinator, simulated)
    one_clock.now += 200
    limit = coordinator._session.login_rest_left() + 1
    up = one_clock.now + limit
    with pytest.raises(HomeAssistantError, match="the time limit was up"):
        await _unlock_within(hass, limit)
    assert simulated.last_login == first and max(links) < up
    assert simulated.dp_writes == [UNLOCK]  # the first press only


async def test_a_login_that_gets_through_after_the_limit_sends_nothing(hass, padlock, one_clock):
    simulated, coordinator, links = await padlock(link_takes=50)
    pressed = one_clock.now
    with pytest.raises(HomeAssistantError, match="wasn't unlocked: the time limit was up before"):
        await _unlock_within(hass, 45)
    assert len(links) == 1 and simulated.last_login - pressed > 45  # in, but too late
    assert simulated.dp_writes == [] and not simulated.unlocked
    # The padlock isn't left connected: the link drops as after any other press.
    assert coordinator._session.is_connected and coordinator._idle_timer is not None
    assert hass.states.get(_ids(hass)[0]).state == "100"  # what the login brought is shown


async def test_no_login_is_started_after_the_limit(hass, padlock, one_clock):
    simulated, coordinator, links = await padlock(link_takes=40, ignores_device_info=99)
    pressed = one_clock.now
    with pytest.raises(HomeAssistantError):
        await _unlock_within(hass, 60)
    limited = len(links)
    assert limited < 3 and max(links) - pressed < 60
    assert simulated.dp_writes == [] and not coordinator._session.is_connected
    # Without a limit it is tried three times.
    links.clear()
    with pytest.raises(HomeAssistantError):
        await hass.services.async_call("button", "press", {"entity_id": _controls(hass)[0]}, blocking=True)
    assert len(links) == 3


async def test_the_second_command_is_held_back_after_the_limit(hass, padlock, caplog):
    # A padlock that reports no unlock in 15 s is sent the command once more, but not after the limit.
    simulated, _, _ = await padlock(ignores_unlocks=5)
    with pytest.raises(HomeAssistantError, match="after one unlock command, and the time limit is up"):
        await _unlock_within(hass, 15)
    assert simulated.dp_writes == [UNLOCK]
    assert "sending it again" not in caplog.text


async def test_the_second_command_goes_out_inside_the_limit(hass, padlock, one_clock):
    simulated, _, _ = await padlock(ignores_unlocks=1)
    pressed = one_clock.now
    await _unlock_within(hass, 60)
    assert simulated.dp_writes == [UNLOCK, UNLOCK]
    assert simulated.unlock_times[1] - pressed < 60
    assert _shown(hass) == "on"


async def test_waiting_for_the_padlock_to_be_free_counts(hass, padlock, one_clock):
    # A read holds the padlock until the time is up. Nothing is sent, and nothing is passed off as a good read.
    simulated, coordinator, links = await padlock()
    coordinator.last_update_success = False
    booked = coordinator._recheck_cancel = lambda: None  # a read after an earlier unlock
    await coordinator._op_lock.acquire()
    press = hass.async_create_task(_unlock_within(hass, 30))
    for _ in range(5):
        await hass.loop.create_task(_nothing())
    one_clock.now += 31
    coordinator._op_lock.release()
    with pytest.raises(HomeAssistantError, match="the time limit was up"):
        await press
    assert links == [] and simulated.dp_writes == []
    assert coordinator.last_update_success is False
    assert coordinator._recheck_cancel is booked  # left as it was: nothing was sent


async def _nothing() -> None:
    """One turn of the loop."""


async def test_a_command_that_breaks_off_at_the_limit_is_not_sent_again(hass, padlock, one_clock):
    simulated, coordinator, links = await padlock()
    tries = []

    async def breaks_off(*args):
        tries.append(one_clock.now)
        one_clock.now += 30
        raise BleakError("the write timed out")

    with patch.object(coordinator._session, "async_send_dp_fire_and_forget", side_effect=breaks_off):
        with pytest.raises(HomeAssistantError, match="the time limit was up"):
            await _unlock_within(hass, 30)
    assert len(tries) == 1 and len(links) == 1
    assert not simulated.is_connected and coordinator._session._client is None  # and the link isn't left open


async def test_a_broken_off_command_is_not_sent_again_after_a_slow_login(hass, padlock, one_clock):
    # Time was left when it broke off, but not once the padlock had been logged in to again.
    simulated, coordinator, links = await padlock(link_takes=[0, 60])
    send, tries = coordinator._session.async_send_dp_fire_and_forget, []

    async def breaks_off_once(*args):
        tries.append(one_clock.now)
        if len(tries) == 1:
            raise BleakError("the link dropped")
        await send(*args)

    with patch.object(coordinator._session, "async_send_dp_fire_and_forget", side_effect=breaks_off_once):
        with pytest.raises(HomeAssistantError, match="the time limit was up"):
            await _unlock_within(hass, 45)
    assert len(tries) == 1 and len(links) == 2
    assert simulated.dp_writes == [] and coordinator._idle_timer is not None


@pytest.mark.parametrize(("behaviour", "opens"), [
    ({}, 3),  # a padlock that answers: every press is made
    # Slow links and a short rest: the second press gets through 150 s after the first was made, and is dropped.
    ({"link_takes": 35, "rests_after_login": 80}, 1),
])
async def test_the_readme_example_gives_three_presses_one_limit(hass, padlock, one_clock, behaviour, opens):
    readme = (Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")
    [example] = [block for block in re.findall(r"```yaml\n(.*?)```", readme, re.S) if "unlock_within" in block]
    simulated, coordinator, _ = await padlock(**behaviour)
    # Home Assistant's own script engine runs it. Only its pause is stood in for, to run on the padlock's clock.
    text = json.dumps(yaml.safe_load(example)).replace("button.my_padlock_unlock", _controls(hass)[0])
    script = json.loads(text.replace('{"delay": 10}', '{"action": "test.pause"}'))
    assert text.count('{"delay": 10}') == 1

    async def pause(call):
        await coordinator._session.async_disconnect()  # the padlock drops the link after each press
        one_clock.now += 10

    hass.services.async_register("test", "pause", pause)
    assert await async_setup_component(hass, "script", {"script": {"open_it": script}})
    start = dt_util.utcnow()
    pressed = one_clock.now
    with patch.object(dt_util, "now", side_effect=lambda *_: start + timedelta(seconds=one_clock.now)):
        await hass.services.async_call("script", "open_it", blocking=True)
    assert len(simulated.unlock_times) == opens
    assert all(at - pressed < 120 for at in simulated.unlock_times)
    assert one_clock.now - pressed < 240


async def test_a_padlock_can_be_given_as_a_device(hass, padlock):
    simulated, _, _ = await padlock()
    [entry] = hass.config_entries.async_entries(DOMAIN)
    device = dr.async_get(hass).async_get_device_by_identifier((DOMAIN, LOCK_B["address"]), entry.entry_id)
    await _unlock_within(hass, 60, device_id=device.id)
    assert simulated.dp_writes == [UNLOCK]


async def test_another_button_given_by_name_is_refused(hass, padlock):
    simulated, _, links = await padlock()
    refresh = er.async_get(hass).async_get_entity_id("button", DOMAIN, f"{LOCK_B['address']}_refresh")
    with pytest.raises(ServiceNotSupported):
        await _unlock_within(hass, 60, entity_id=refresh)
    assert links == [] and simulated.dp_writes == []


@pytest.mark.parametrize("seconds", [0, -5, 901, "soon"])
async def test_a_limit_out_of_range_is_refused(hass, padlock, seconds):
    simulated, _, links = await padlock()
    with pytest.raises(vol.Invalid):
        await _unlock_within(hass, seconds)
    assert links == [] and simulated.dp_writes == []


async def test_a_door_lock_has_no_time_limit(hass, one_clock):
    simulated = SimulatedLock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1]:
        with pytest.raises(HomeAssistantError, match="can't be unlocked with a time limit"):
            await coordinator.async_unlock(within=60)
        await hass.config_entries.async_unload(entry.entry_id)
    assert simulated.dp_writes == [] and not simulated.unlocked
