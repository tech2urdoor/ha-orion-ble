"""A lock that has lost its pairing (0.4.24), against simulated locks.

Two DL026HAs took a connection and said nothing, while their adverts said "not bound" all along. The card needs both: the
advert, and a login that failed.
"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr, issue_registry as ir
from homeassistant.helpers.translation import async_get_translations

from custom_components.tuya_ble_lock import async_remove_config_entry_device
from custom_components.tuya_ble_lock import coordinator as coordinator_module
from custom_components.tuya_ble_lock.const import DOMAIN, STORAGE_KEY_SILENT
from custom_components.tuya_ble_lock.manage import says_paired

from .conftest import FD50, LOCK_B, background_done
from .test_keys_flow import padlock_advert
from .test_padlock import SimulatedPadlock, padlock_b  # noqa: F401 - padlock_b is a fixture
from .test_simulated_lock import SimulatedLock, _setup, clock  # noqa: F401 - clock is a fixture
from .test_unanswered import MAC, NAME, Lab, _restarted, wall  # noqa: F401 - wall is a fixture

DOOR = {"product_id": "yjzyyfqc", "uuid": LOCK_B["uuid"]}
PADLOCK = {"product_id": "etn50s9o", "uuid": LOCK_B["uuid"]}
LOST = f"{NAME} has lost its pairing, so it doesn't answer Home Assistant: see Settings > Repairs"


def door(control: int, product: bytes = b"yjzyyfqc") -> SimpleNamespace:
    """A DL026HA's advert without the 0x07D0 data, as many proxies pass it on. Only an unpaired one's id is readable."""
    told = product if not control & 0x08 else bytes(range(0x90, 0x98))
    data = bytes([control, 0, 0, len(told)]) + told
    return SimpleNamespace(address=MAC, manufacturer_data={}, service_data={FD50: data}, device=None)


def padlock(bound: bool) -> SimpleNamespace:
    info = padlock_advert(LOCK_B)
    maker = bytearray(info.manufacturer_data[0x07D0])
    maker[0] = 0x80 if bound else 0x00
    return SimpleNamespace(address=MAC, manufacturer_data={0x07D0: bytes(maker)}, service_data=info.service_data,
                           device=None)


PAIRED, UNPAIRED = door(0x49), door(0x41)


@pytest.mark.parametrize(("advert", "record", "says"), [
    (PAIRED, DOOR, True),
    (door(0x4B), DOOR, True),  # paired, and asking for a connection
    (UNPAIRED, DOOR, False),
    (door(0x41, b"otherone"), DOOR, None),  # not this lock's product: a garbled advert isn't a lost pairing
    (SimpleNamespace(service_data={FD50: b"\x41"}, manufacturer_data={}), DOOR, None),
    (SimpleNamespace(service_data={}, manufacturer_data={}), DOOR, None),
    (UNPAIRED, {"product_id": "wwbdbt3h"}, None),  # a model the add screen can't pair
    (UNPAIRED, {}, None),
    (padlock(True), PADLOCK, True),
    (padlock(False), PADLOCK, False),
    (padlock(False), {**PADLOCK, "uuid": "eeee5555ffff6666"}, None),
    (SimpleNamespace(service_data=padlock(False).service_data, manufacturer_data={}), PADLOCK, None),
])
def test_what_an_advert_says_of_a_lock_held_here(advert, record, says):
    assert says_paired(advert, record) is says


class DoorLab(Lab):
    """A DL026HA. One that has lost its pairing takes a connection and says nothing."""

    def fail(self, kind: str) -> None:
        super().fail(kind)
        if kind == "no_answer":
            self.simulated._handle = lambda frame: None

    def hear(self, advert) -> None:
        self.coordinator.async_on_advert(advert)

    def told(self) -> list[str]:
        return [card.translation_key for card in self.cards()]


async def _lab(hass, simulated, clocks):
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    await background_done(hass)
    coordinator._read_when_heard = False
    return entry, patches, lambda heard, connect: DoorLab(hass, entry, simulated, heard, connect, clocks)


@pytest.fixture
async def lab(hass, clock, wall):  # noqa: F811
    entry, patches, make = await _lab(hass, SimulatedLock(LOCK_B), (clock, wall))
    with patches[0] as heard, patches[1] as connect:
        yield make(heard, connect)
        if hass.config_entries.async_get_entry(entry.entry_id) is not None:
            await hass.config_entries.async_unload(entry.entry_id)


@pytest.fixture
def proxies_hold():
    """What the proxies' own copies of the lock's advert say: (signal, advert, how many seconds ago)."""
    copies: list[tuple] = []

    def devices(hass, address, connectable=True):
        now = coordinator_module.bluetooth.MONOTONIC_TIME()
        return [SimpleNamespace(
            scanner=SimpleNamespace(discovered_device_timestamps={MAC: now - age}),
            advertisement=SimpleNamespace(rssi=rssi, manufacturer_data=advert.manufacturer_data,
                                          service_data=advert.service_data),
        ) for rssi, advert, age in copies]

    with patch.object(coordinator_module.bluetooth, "async_scanner_devices_by_address", side_effect=devices):
        yield copies


async def test_the_card_goes_up_as_soon_as_a_silent_lock_says_it_isnt_paired(lab):
    await lab.refresh()
    lab.fail("not_heard")  # it sleeps between touches
    await lab.poll()
    assert lab.cards() == []
    lab.fail("no_answer")
    lab.hear(UNPAIRED)  # touched
    [card] = lab.cards()  # with no new login, and nowhere near a day
    assert card.translation_key == "unpaired" and card.severity is ir.IssueSeverity.WARNING
    assert card.learn_more_url.endswith("#when-a-lock-loses-its-pairing")
    texts = await async_get_translations(lab.hass, "en", "issues", {DOMAIN})
    title, text = (texts[f"component.{DOMAIN}.issues.unpaired.{part}"].format(**card.translation_placeholders)
                   for part in ("title", "description"))
    assert title == f"{NAME} has lost its pairing" and "Pair a new or reset lock" in text and "{" not in text


async def test_the_card_goes_up_at_the_first_failed_login_of_a_lock_that_said_so_before(lab):
    lab.hear(UNPAIRED)
    assert lab.cards() == []  # an advert alone is no proof
    lab.fail("no_answer")
    await lab.poll()
    assert lab.told() == ["unpaired"]


async def test_a_press_and_the_diagnostics_say_so_too(lab):
    lab.hear(PAIRED)
    assert (await lab.diagnostics())["connection"]["advert_says_paired"] is True
    lab.fail("no_answer")
    lab.hear(UNPAIRED)
    with pytest.raises(HomeAssistantError) as caught:
        await lab.refresh()
    assert str(caught.value) == LOST
    lock = await lab.diagnostics()
    assert lock["connection"]["advert_says_paired"] is False
    assert lock["connection"]["login_failure"] == "no_answer"  # how it failed is still told
    assert NAME not in lock["status"]["last_error"]


async def test_a_login_that_works_outweighs_the_advert(lab):
    lab.hear(UNPAIRED)
    await lab.refresh()
    assert lab.coordinator.says_paired is True and lab.coordinator.silence.unpaired is False
    lab.fail("no_link")
    await lab.poll()
    assert lab.cards() == []  # the old advert isn't held against it


async def test_a_far_proxys_old_copy_puts_up_no_card(lab, proxies_hold):
    lab.hear(PAIRED)
    lab.fail("no_link")
    await lab.poll()
    lab.coordinator._loaded_at = float("-inf")
    proxies_hold[:] = [(-92, UNPAIRED, 1), (-70, PAIRED, 1), (-60, UNPAIRED, 300)]
    lab.hear(UNPAIRED)
    assert lab.cards() == [] and lab.coordinator.says_paired is True
    proxies_hold[:] = [(-92, PAIRED, 1), (-70, UNPAIRED, 1)]
    lab.hear(UNPAIRED)
    assert lab.told() == ["unpaired"]


async def test_an_advert_that_was_never_passed_on_is_read_at_a_failed_login(lab, proxies_hold):
    # Home Assistant skips repeats, so a lock already saying so when the integration loads tells it nothing new.
    lab.fail("no_answer")
    proxies_hold[:] = [(-70, UNPAIRED, 5)]
    lab.coordinator._loaded_at = coordinator_module.bluetooth.MONOTONIC_TIME()
    await lab.poll()
    assert lab.cards() == []  # heard before it loaded: a lock paired here a moment ago looks like this
    lab.coordinator._loaded_at -= 60
    await lab.poll()
    assert lab.told() == ["unpaired"]


async def test_it_takes_the_place_of_the_other_card_even_one_that_was_ignored(lab):
    lab.fail("no_answer")
    for _ in range(3):
        await lab.poll()
    [card] = lab.cards()
    assert card.translation_key == "silent_no_answer"
    ir.async_ignore_issue(lab.hass, DOMAIN, card.issue_id, True)
    lab.hear(UNPAIRED)
    [card] = lab.cards()
    assert card.translation_key == "unpaired" and card.dismissed_version is None
    lab.hear(PAIRED)  # paired, but not with the keys held here: another app has it
    assert lab.told() == ["silent_no_answer"]


async def test_a_lock_paired_elsewhere_within_the_day_waits_for_its_day(lab):
    lab.fail("no_answer")
    lab.hear(UNPAIRED)
    await lab.poll()
    assert lab.told() == ["unpaired"]
    lab.hear(PAIRED)
    assert lab.cards() == []
    await lab.wait(14)
    assert lab.told() == ["silent_no_answer"]


async def test_a_restart_keeps_the_card_and_an_answer_takes_it_down(lab, hass_storage):
    lab.fail("no_answer")
    lab.hear(UNPAIRED)
    await lab.poll()
    assert hass_storage[STORAGE_KEY_SILENT]["data"][MAC]["unpaired"] is True
    lab.heard.return_value = None  # asleep when Home Assistant comes back
    _restarted(lab.hass)
    await lab.hass.config_entries.async_reload(lab.entry.entry_id)
    assert lab.told() == ["unpaired"]
    lab.answer()
    await lab.refresh()
    assert lab.cards() == [] and hass_storage[STORAGE_KEY_SILENT]["data"] == {}


async def test_deleting_the_lock_to_pair_it_again_takes_the_card_down(lab, hass_storage):
    lab.fail("no_answer")
    lab.hear(UNPAIRED)
    await lab.poll()
    device = dr.async_get(lab.hass).async_get_device_by_identifier((DOMAIN, MAC), lab.entry.entry_id)
    assert await async_remove_config_entry_device(lab.hass, lab.entry, device)
    await lab.hass.async_block_till_done()
    assert lab.cards() == [] and hass_storage[STORAGE_KEY_SILENT]["data"] == {}


async def test_a_padlock_that_was_reset_gets_the_card_too(hass, padlock_b, clock, wall):  # noqa: F811
    entry, patches, make = await _lab(hass, SimulatedPadlock(LOCK_B), (clock, wall))
    with patches[0] as heard, patches[1] as connect:
        lab = make(heard, connect)
        lab.fail("no_answer")
        lab.hear(padlock(True))
        await lab.poll()
        assert lab.cards() == []
        lab.hear(padlock(False))
        assert lab.told() == ["unpaired"]
        await hass.config_entries.async_unload(entry.entry_id)
