"""What the integration costs a lock's battery (0.4.25): how long the link stays up, and which locks a reload reads."""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import pytest
from homeassistant.components import bluetooth
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.tuya_ble_lock.const import DOMAIN

from .conftest import LOCK_A, LOCK_B, background_done
from .test_padlock import SimulatedPadlock, padlock_b  # noqa: F401 - padlock_b is a fixture
from .test_simulated_lock import SimulatedLock, _setup, clock  # noqa: F401 - clock is a fixture


@pytest.fixture
async def door(hass, clock):  # noqa: F811
    """A DL026HA that has been read once, as at startup, with nothing running."""
    simulated = SimulatedLock(LOCK_B)
    entry, entity_id, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    with patches[0], patches[1] as connect:
        coordinator._read_when_heard = False
        await coordinator.async_refresh()
        yield simulated, coordinator, connect, entry
        if (left := hass.config_entries.async_get_entry(entry.entry_id)) is not None and left.state.recoverable:
            await hass.config_entries.async_unload(entry.entry_id)


def _left(hass, coordinator) -> float:
    """Seconds until the integration next thinks about dropping the link."""
    return coordinator._idle_timer.when() - hass.loop.time()


async def _timer(coordinator) -> None:
    """The idle timer goes off."""
    coordinator._idle_timer.cancel()
    await coordinator._idle_disconnect(coordinator._profile["quiet_disconnect"])


async def test_a_read_lets_go_of_a_door_lock_once_it_has_gone_quiet(hass, clock, door):  # noqa: F811
    simulated, coordinator, _, _ = door
    await coordinator._async_ensure_connected()
    simulated._report(8, 2, (50).to_bytes(4, "big"))  # its report again, 3.6 s after the last
    coordinator._let_go_when_quiet()
    assert 4 < _left(hass, coordinator) <= 5  # up to 0.4.24: 60
    clock.now += 3.6
    simulated._report(8, 2, (50).to_bytes(4, "big"))
    clock.now += 1.4
    await _timer(coordinator)
    assert simulated.is_connected and 3 < _left(hass, coordinator) < 4  # 5 s after the last one, not the first
    clock.now += 3.7
    await _timer(coordinator)
    assert not simulated.is_connected and coordinator._idle_timer is None


async def test_a_lock_that_never_goes_quiet_is_let_go_after_the_minute(hass, door):
    simulated, coordinator, _, _ = door
    await coordinator._async_ensure_connected()
    coordinator._let_go_when_quiet()
    simulated._report(8, 2, (50).to_bytes(4, "big"))
    coordinator._link_until = hass.loop.time() - 1
    await _timer(coordinator)
    assert not simulated.is_connected


async def test_a_read_that_ends_in_silence_drops_the_link_at_once(hass, clock, door):  # noqa: F811
    simulated, coordinator, connect, _ = door
    await background_done(hass)
    logins = connect.call_count
    await coordinator.async_refresh()  # its reports come at the login, then it is listened to for 6 s
    assert connect.call_count == logins + 1 and _left(hass, coordinator) <= 0
    await asyncio.sleep(0.05)  # the timer is due now, on the loop's own clock
    assert not simulated.is_connected


@pytest.mark.parametrize(("do", "short"), [
    (lambda lock: lock.async_set_passage_mode(True), True),
    (lambda lock: lock.async_set_volume(0), True),
    (lambda lock: lock.async_set_auto_lock_time(30), True),
    (lambda lock: lock.async_unlock(), False),  # the door locking itself again is heard on this link
])
async def test_what_keeps_the_link_after_a_command(hass, door, do, short):
    _, coordinator, _, _ = door
    await do(coordinator)
    assert (_left(hass, coordinator) <= 5) is short
    assert short or _left(hass, coordinator) > 55


async def test_a_padlock_keeps_the_minute(hass, padlock_b, clock):  # noqa: F811
    # One on firmware 2.1 ignores a login for five minutes after its last, so a press needs the link that is still up.
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, SimulatedPadlock(LOCK_B))
    with patches[0], patches[1]:
        coordinator._read_when_heard = False
        await coordinator.async_refresh()
        clock.now += 30
        coordinator._let_go_when_quiet()
        assert _left(hass, coordinator) > 55
        await hass.config_entries.async_unload(entry.entry_id)


async def test_a_reload_doesnt_wake_a_lock_that_was_just_read(hass, clock, door):  # noqa: F811
    simulated, coordinator, connect, entry = door
    await background_done(hass)
    logins, state = connect.call_count, dict(coordinator.state)
    clock.now += 3600 - coordinator._session.since_login()
    with patch("custom_components.tuya_ble_lock.coordinator.time.time", return_value=_now()):
        assert await hass.config_entries.async_reload(entry.entry_id)
        await background_done(hass)
    again = entry.runtime_data.coordinators[LOCK_B["address"]]
    assert again is not coordinator and connect.call_count == logins
    assert again.state == state and again.battery_reported_at == coordinator.battery_reported_at
    # The next read is 12 hours after the last one, not after the reload.
    assert 10.9 * 3600 < again.update_interval.total_seconds() < 11.1 * 3600
    assert 3599 < again._session.since_login() < 3601
    async_fire_time_changed(hass, dt_util.utcnow() + again.update_interval + again.update_interval * 0.01)
    await background_done(hass)
    assert connect.call_count == logins + 1 and again.update_interval.total_seconds() == 12 * 3600


def _now() -> float:
    import time

    return time.time()


def _change_keys(coordinator) -> None:
    """The keys it was read with aren't the ones in the store now: it has been paired again."""
    coordinator._device_data = {**coordinator._device_data, "local_key": "0ldK3yGoneB4Now!"}


@pytest.mark.parametrize("why", [
    lambda c: setattr(c, "last_update_success", False),
    lambda c: setattr(c.silence, "since", 1.0),
    lambda c: setattr(c, "_asking", True),
    lambda c: setattr(c, "_recheck_cancel", lambda: None),
    lambda c: setattr(c._session, "_last_login", None),
    lambda c: setattr(c._session, "_last_login", c._session._last_login - 12 * 3600),
    _change_keys,
])
async def test_a_reload_reads_a_lock_with_anything_left_open(hass, door, why):
    _, coordinator, connect, entry = door
    await background_done(hass)
    logins = connect.call_count
    why(coordinator)
    assert await hass.config_entries.async_reload(entry.entry_id)
    await background_done(hass)
    assert connect.call_count == logins + 1


async def test_what_a_reload_hands_over_is_used_once_and_goes_with_the_integration(hass, door):
    _, _, connect, entry = door
    await background_done(hass)
    await hass.config_entries.async_unload(entry.entry_id)
    assert LOCK_B["address"] in hass.data[DOMAIN]["handed_over"]
    await hass.config_entries.async_setup(entry.entry_id)
    assert "handed_over" not in hass.data[DOMAIN]
    await hass.config_entries.async_unload(entry.entry_id)
    with patch.object(connect, "side_effect", None):
        await hass.config_entries.async_remove(entry.entry_id)
    assert "handed_over" not in hass.data.get(DOMAIN, {})


@pytest.mark.parametrize(("product", "mode"), [
    ("yjzyyfqc", bluetooth.BluetoothScanningMode.PASSIVE),
    ("etn50s9o", bluetooth.BluetoothScanningMode.ACTIVE),  # its request flag is in the scan response
])
async def test_only_a_padlock_is_asked_for_its_scan_response(hass, monkeypatch, product, mode):
    from . import conftest

    monkeypatch.setitem(conftest.KEY_OVERRIDES, LOCK_A["address"], {"product_id": product})
    with patch("custom_components.tuya_ble_lock.bluetooth.async_register_callback", return_value=lambda: None) as reg:
        entry, _, _, patches = await _setup(hass, LOCK_A, SimulatedLock(LOCK_A))
    assert {call.args[3] for call in reg.call_args_list} == {mode}
    await hass.config_entries.async_unload(entry.entry_id)
