"""A lock that stops answering (0.4.22), against simulated locks.

A failed read is a failed read, on screen and in the diagnostics; the ways a login fails are told apart; and a lock
that has answered nothing for a day gets a card under Repairs until it answers again.
"""

from __future__ import annotations

import dataclasses
import json
import logging
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace

import pytest
from bleak.exc import BleakError
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr, entity_registry as er, issue_registry as ir
from homeassistant.helpers.translation import async_get_translations
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import async_fire_time_changed

from custom_components.tuya_ble_lock import async_remove_config_entry_device, diagnostics, unanswered
from custom_components.tuya_ble_lock.const import DOMAIN, STORAGE_KEY_SILENT
from custom_components.tuya_ble_lock.coordinator import (
    CONNECT_COOLDOWN_SECONDS, NEVER_FAILED, POLL_INTERVAL, REQUEST_RETRIES,
)

from .conftest import LOCK_B, background_done
from .test_diagnostics import spellings
from .test_padlock import SimulatedPadlock, _advert, _unlock, padlock_b  # noqa: F401 - padlock_b is a fixture
from .test_simulated_lock import SimulatedLock, _setup, clock  # noqa: F401 - clock is a fixture

ROOT = Path(__file__).resolve().parent.parent
NAME = LOCK_B["name"]
MAC = LOCK_B["address"]
HOUR = 3600

# What a press shows for each way a login fails.
SAID = {
    "not_heard": f"{NAME} can't be reached: no Bluetooth adapter or proxy that can connect hears it",
    "no_link": f"{NAME} can't be reached: the Bluetooth connection didn't form",
    "unfinished": f"{NAME} didn't answer over Bluetooth: it connected, but the login broke off",
    "no_answer": f"{NAME} didn't answer over Bluetooth: it connected but said nothing",
    "unreadable": f"{NAME} answered over Bluetooth, but the answer couldn't be decrypted",
}


@pytest.fixture
def wall(monkeypatch):
    """The wall clock that a lock's silence is timed by."""
    clock = SimpleNamespace(now=1_790_000_000.0)
    monkeypatch.setattr(unanswered, "time", SimpleNamespace(time=lambda: clock.now))
    return clock


class Lab:
    """A lock set up in Home Assistant, whose logins can be made to fail in each of the ways."""

    def __init__(self, hass, entry, simulated, heard, connect, clocks) -> None:
        self.hass, self.entry, self.simulated = hass, entry, simulated
        self.heard, self.connect, self._clocks = heard, connect, clocks
        self._device, self._connects = heard.return_value, connect.side_effect

    @property
    def coordinator(self):
        return self.entry.runtime_data.coordinators[MAC]

    def fail(self, kind: str) -> None:
        self.answer()
        if kind == "not_heard":
            self.heard.return_value = None
            self.coordinator._session._ble_device = None
        elif kind == "no_link":
            self.connect.side_effect = BleakError("no connection")
        elif kind == "unfinished":
            self.simulated._handle = lambda frame: setattr(self.simulated, "is_connected", False)
        elif kind == "no_answer":
            self.simulated.ignores_device_info = 99
        elif kind == "unreadable":
            self.simulated.garbles_device_info = 99

    def answer(self) -> None:
        self.heard.return_value, self.connect.side_effect = self._device, self._connects
        self.simulated.__dict__.pop("_handle", None)
        self.simulated.ignores_device_info = self.simulated.garbles_device_info = 0

    async def wait(self, hours: float) -> None:
        """Let this much time pass in one go, and Home Assistant's timers due in it fire. The pauses after a failed
        login and between two reads on request go by the real clock, which a test doesn't move: they end by hand."""
        for clock in self._clocks:
            clock.now += hours * HOUR
        self.coordinator._last_connect_failure = NEVER_FAILED
        self.coordinator._request_read_at = None
        async_fire_time_changed(self.hass, dt_util.utcnow() + timedelta(hours=hours, seconds=2))
        await background_done(self.hass)

    async def poll(self) -> None:
        """Half a day on, Home Assistant's own 12-hour timer reads the lock."""
        await self.wait(12)

    async def refresh(self) -> None:
        button = er.async_get(self.hass).async_get_entity_id("button", DOMAIN, f"{MAC}_refresh")
        await self.hass.services.async_call("button", "press", {"entity_id": button}, blocking=True)

    async def diagnostics(self) -> dict:
        found = await diagnostics.async_get_config_entry_diagnostics(self.hass, self.entry)
        return found["locks"]["lock 1"]

    def cards(self) -> list[ir.IssueEntry]:
        """The cards on show."""
        return [i for (domain, _), i in ir.async_get(self.hass).issues.items() if domain == DOMAIN and i.active]


@pytest.fixture
async def lab(hass, padlock_b, clock, wall):  # noqa: F811
    """A DL101HA padlock that answers."""
    simulated = SimulatedPadlock(LOCK_B)
    entry, _, coordinator, patches = await _setup(hass, LOCK_B, simulated)
    await background_done(hass)
    coordinator._read_when_heard = False
    with patches[0] as heard, patches[1] as connect:
        yield Lab(hass, entry, simulated, heard, connect, (clock, wall))
        if hass.config_entries.async_get_entry(entry.entry_id) is not None:
            await hass.config_entries.async_unload(entry.entry_id)


@pytest.mark.parametrize("kind", SAID)
async def test_a_failed_login_says_which_kind_it_was(lab, kind):
    lab.fail(kind)
    with pytest.raises(HomeAssistantError) as refresh:
        await lab.refresh()
    assert str(refresh.value) == SAID[kind]
    with pytest.raises(HomeAssistantError) as unlock:
        await _unlock(lab.hass)
    assert str(unlock.value) == SAID[kind]
    lock = await lab.diagnostics()
    assert lock["status"]["last_read_worked"] is False
    assert lock["status"]["last_error"] == "UpdateFailed: " + SAID[kind].replace(NAME, "**REDACTED**")
    assert lock["connection"]["login_failure"] == kind
    assert lock["connection"]["failed_logins_in_a_row"] == 2
    assert lock["connection"]["seconds_since_failed_login"] is not None
    # Up to 0.4.21 a lock that took the connection and said nothing was left connected.
    assert lab.coordinator._session._client is None
    if kind not in ("not_heard", "no_link"):
        assert lab.simulated.is_connected is False


@pytest.mark.parametrize("drops", [True, False])
async def test_part_of_an_answer_is_a_login_that_broke_off(lab, clock, drops):  # noqa: F811
    # Up to 0.4.22 it was told as an answer that couldn't be decrypted, and the README's advice for that one ends with
    # pairing the lock again, which wipes its fingerprints.
    lab.simulated.cuts_answers = 99
    real = lab.simulated._handle

    def handle(frame):
        real(frame)
        lab.simulated.is_connected = not drops

    lab.simulated._handle = handle
    started = clock.now
    with pytest.raises(HomeAssistantError) as caught:
        await lab.refresh()
    assert str(caught.value) == SAID["unfinished"]
    if drops:
        assert clock.now - started < 15  # nothing more is waited for once the link is gone


async def test_the_best_of_three_attempts_is_the_one_told(lab):
    # The lock took a connection and said nothing on it. The next one dropped, and the third never formed.
    lab.fail("no_answer")
    links = []

    async def connect(**kwargs):
        links.append(kwargs)
        if len(links) == 2:
            lab.simulated._handle = lambda frame: setattr(lab.simulated, "is_connected", False)
        if len(links) == 3:
            raise BleakError("no connection")
        lab.simulated.is_connected = True
        return lab.simulated

    lab.connect.side_effect = connect
    with pytest.raises(HomeAssistantError) as caught:
        await lab.refresh()
    assert str(caught.value) == SAID["no_answer"] and len(links) == 3


async def test_failed_polls_are_failed_reads_and_the_controls_stay(lab, caplog):
    # Up to 0.4.21, 41 failed polls in a row left nothing above debug in the log and "last read worked".
    lab.fail("no_answer")
    for _ in range(3):
        await lab.poll()
    assert lab.coordinator.last_update_success is False
    assert lab.coordinator.silence.failures == 3  # Home Assistant's timer went on after each
    errors = [r.getMessage() for r in caplog.records if r.levelno >= logging.ERROR]
    assert len(errors) == 1 and SAID["no_answer"] in errors[0]  # said once, not at every poll
    states = [s for s in lab.hass.states.async_all() if s.entity_id.split(".")[0] != "tts"]
    assert len(states) >= 11 and [s.entity_id for s in states if s.state == "unavailable"] == []
    # Home Assistant skips a press on an unavailable entity: these two have to reach the lock.
    lab.answer()
    await lab.refresh()
    assert lab.coordinator.last_update_success is True
    await _unlock(lab.hass)
    assert lab.simulated.unlocked
    lock = await lab.diagnostics()
    assert lock["status"]["last_read_worked"] is True
    assert (lock["connection"]["login_failure"], lock["connection"]["failed_logins_in_a_row"]) == (None, 0)
    assert lock["connection"]["seconds_since_it_last_answered"] is None


async def test_a_read_skipped_in_the_pause_is_not_a_good_one(lab):
    lab.fail("no_answer")
    await lab.coordinator.async_refresh()
    links = lab.connect.call_count
    lab.answer()
    await lab.coordinator.async_refresh()  # inside the 10 minutes after a failed login: not tried
    assert lab.connect.call_count == links
    assert lab.coordinator.last_update_success is False


async def test_a_login_that_works_ends_the_pause(lab, clock):  # noqa: F811
    # The reads booked after an unlock were skipped when a login had failed shortly before it.
    lab.fail("no_answer")
    await lab.coordinator.async_refresh()
    lab.answer()
    await _unlock(lab.hass)
    await lab.coordinator._session.async_disconnect()
    clock.now += 400  # past this model's rest after a login
    logins = lab.simulated.time_answers
    await lab.coordinator.async_refresh()
    assert lab.simulated.time_answers == logins + 1
    assert lab.coordinator.last_update_success is True


@pytest.mark.parametrize("cut_by", ["the lock", "a timeout", "this side"])
async def test_a_login_that_breaks_off_after_the_answer_fails_at_once(lab, clock, cut_by):  # noqa: F811
    real = lab.simulated._handle

    def cut(frame):
        if frame["cmd"] == 0x0001 and cut_by != "this side":
            raise BleakError("not connected") if cut_by == "the lock" else TimeoutError
        real(frame)
        if cut_by == "this side":  # an unload in the middle of a login
            lab.coordinator._session._client = None

    lab.simulated._handle = cut
    started = clock.now
    with pytest.raises(HomeAssistantError) as caught:
        await _unlock(lab.hass)
    assert str(caught.value) == SAID["unfinished"]
    # The answer began this model's 5.5-minute rest. An unlock doesn't wait that out to open the lock unasked.
    assert clock.now - started < 60
    assert lab.simulated.dp_writes == [] and not lab.simulated.unlocked
    # No half-made session is left for the next press to use.
    assert lab.coordinator._session.is_connected is False
    if cut_by != "this side":
        assert lab.simulated.is_connected is False


async def test_a_fault_in_the_code_isnt_passed_off_as_the_locks(lab, caplog):
    def fault(*_):
        raise ValueError("a bug")

    lab.coordinator._session._derive_session = fault
    await lab.coordinator.async_refresh()
    assert lab.coordinator.last_update_success is False
    assert isinstance(lab.coordinator.last_exception, ValueError)
    [error] = [r for r in caplog.records if r.levelno >= logging.ERROR]
    assert "Unexpected error" in error.getMessage() and error.exc_info  # with its traceback, for a bug report
    assert lab.simulated.is_connected is False


@pytest.mark.parametrize("heard_before", [True, False])
async def test_a_failed_startup_read_is_a_failed_read(lab, heard_before):
    lab.fail("no_answer")
    links = lab.connect.call_count
    if heard_before:  # a proxy had heard it when the integration loaded
        await lab.hass.config_entries.async_reload(lab.entry.entry_id)
    else:  # a proxy hears it only now
        lab.coordinator._read_when_heard = True
        lab.coordinator.async_on_advert(_advert(0x81))
    await background_done(lab.hass)
    assert lab.connect.call_count == links + 1  # one attempt
    assert lab.coordinator.last_update_success is False
    assert str(lab.coordinator.last_exception) == SAID["no_answer"]
    assert (await lab.diagnostics())["connection"]["login_failure"] == "no_answer"


async def test_a_startup_read_that_works_is_one_login(hass, clock):  # noqa: F811
    simulated = SimulatedLock(LOCK_B)  # a DL026HA door lock
    entry, _, _, patches = await _setup(hass, LOCK_B, simulated)
    await background_done(hass)
    with patches[0], patches[1] as connect:
        await hass.config_entries.async_reload(entry.entry_id)
        await background_done(hass)
        coordinator = entry.runtime_data.coordinators[MAC]
        assert connect.call_count == 1 and coordinator._session.login_count == 1
        assert coordinator.last_update_success is True and coordinator.last_exception is None
        assert coordinator.state["battery_percent"] == 77
        await hass.config_entries.async_unload(entry.entry_id)


async def test_a_miss_inside_the_rest_after_a_login_is_no_sign_of_trouble(lab, clock, caplog):  # noqa: F811
    await lab.coordinator.async_refresh()
    await lab.coordinator._session.async_disconnect()
    clock.now += 60
    lab.fail("no_answer")
    await lab.coordinator.async_refresh()
    assert lab.coordinator.last_update_success is True and lab.coordinator.silence.failures == 0
    assert [r for r in caplog.records if r.levelno >= logging.ERROR] == []


@pytest.mark.parametrize("asking", [True, False])
async def test_a_request_missed_inside_the_rest_is_read_when_the_rest_is_over(lab, clock, asking):  # noqa: F811
    # Two openings within minutes: the padlock asks again, ignores the login, and goes on asking. Its flag staying up
    # is no new request, so nothing read it until the 12-hour poll.
    lab.simulated.clock, lab.simulated.rests_after_login = clock, 300
    lab.coordinator.async_on_advert(_advert(0x80))
    await lab.coordinator.async_refresh()
    await lab.coordinator._session.async_disconnect()
    logins = lab.simulated.time_answers
    clock.now += 60
    if asking:
        lab.coordinator.async_on_advert(_advert(0x81))
        await background_done(lab.hass)
    else:
        await lab.coordinator.async_refresh()
    assert lab.simulated.ignored_in_rest >= 1 and lab.simulated.time_answers == logins
    # The model's rest is 330 s, and this login came some 70 s into it.
    clock.now += 280
    async_fire_time_changed(lab.hass, dt_util.utcnow() + timedelta(seconds=280))
    await background_done(lab.hass)
    assert lab.simulated.time_answers == logins + (1 if asking else 0)
    assert lab.coordinator.update_interval == timedelta(hours=12)


async def test_a_padlock_that_asks_and_doesnt_answer_is_tried_at_15_minutes_1_hour_and_4_hours(lab):
    lab.fail("no_answer")
    lab.coordinator.async_on_advert(_advert(0x81))  # its flag stays up from here on, which is no new request
    await background_done(lab.hass)
    for tries, hours in enumerate([0.25, 1, 4, 12, 12], start=1):
        assert lab.coordinator.silence.failures == tries
        await lab.wait(hours - 0.02)
        assert lab.coordinator.silence.failures == tries  # not yet
        await lab.wait(hours)
    assert lab.coordinator.silence.failures == 6


async def test_each_request_gets_all_three_tries(lab):
    # Out of range for two days, and nobody has opened it: only the polls have failed.
    lab.fail("not_heard")
    for _ in range(4):
        await lab.poll()
        assert lab.coordinator.update_interval == POLL_INTERVAL
    lab.fail("no_answer")
    for _ in range(2):
        lab.coordinator.async_on_advert(_advert(0x81))  # back, and opened
        await background_done(lab.hass)
        assert lab.coordinator.update_interval == timedelta(minutes=15)
        await lab.wait(0.25)
        assert lab.coordinator.update_interval == timedelta(hours=1)
        lab.coordinator.async_on_advert(_advert(0x80))


async def test_an_answer_ends_the_tries(lab):
    lab.fail("no_answer")
    lab.coordinator.async_on_advert(_advert(0x81))
    await background_done(lab.hass)
    await lab.wait(0.25)
    lab.answer()
    await lab.wait(1)
    assert lab.simulated.time_answers == 1 and lab.coordinator.last_update_success is True
    assert lab.coordinator.update_interval == POLL_INTERVAL
    lab.fail("no_answer")  # with its flag still up
    await lab.poll()
    assert lab.coordinator.update_interval == timedelta(minutes=15)


def test_the_tries_fit_between_the_pause_and_the_poll():
    # Any sooner is skipped by the pause after a failed login, and an interval of zero turns Home Assistant's timer off.
    assert timedelta(seconds=CONNECT_COOLDOWN_SECONDS) < REQUEST_RETRIES[0]
    assert list(REQUEST_RETRIES) == sorted(REQUEST_RETRIES) and REQUEST_RETRIES[-1] < POLL_INTERVAL


async def test_a_miss_inside_the_rest_doesnt_make_a_failed_read_good(lab, clock):  # noqa: F811
    real = lab.simulated._handle
    lab.simulated._handle = lambda frame: real(frame) if frame["cmd"] != 0x0001 else (_ for _ in ()).throw(BleakError())
    await lab.coordinator.async_refresh()  # it answered, which starts its rest, and the login broke off
    assert lab.coordinator.last_update_success is False
    clock.now += 60
    lab.fail("no_answer")
    lab.coordinator._last_connect_failure = NEVER_FAILED
    await lab.coordinator.async_refresh()
    assert lab.coordinator.last_update_success is False


@pytest.mark.parametrize("kind", SAID)
async def test_a_day_without_an_answer_puts_up_a_card_that_says_why(lab, wall, kind):
    await lab.poll()
    last_answer = wall.now
    lab.fail(kind)
    await lab.poll()
    await lab.poll()
    await lab.wait(0.9)
    assert lab.cards() == []  # the second poll, a day after the last answer, has only just been tried
    await lab.wait(1)
    [card] = lab.cards()
    assert lab.coordinator.silence.failures == 2  # up when the day is over, not at the next failed login
    assert card.translation_key == f"silent_{kind}" and card.severity is ir.IssueSeverity.WARNING
    since = dt_util.as_local(dt_util.utc_from_timestamp(last_answer)).strftime("%Y-%m-%d %H:%M")
    assert card.translation_placeholders == {"name": NAME, "since": since}
    # What the Repairs screen shows, from where it gets it.
    texts = await async_get_translations(lab.hass, "en", "issues", {DOMAIN})
    title, text = (texts[f"component.{DOMAIN}.issues.{card.translation_key}.{part}"].format(
        **card.translation_placeholders) for part in ("title", "description"))
    assert title == f"{NAME} has stopped answering"
    assert text.startswith(f"Home Assistant hasn't been able to read {NAME} since {since}: ")
    lab.answer()
    await lab.poll()
    assert lab.cards() == []  # it answers again


async def test_the_card_says_how_the_latest_login_failed(lab):
    lab.fail("no_link")
    for _ in range(3):
        await lab.poll()  # a day and a half
    assert [c.translation_key for c in lab.cards()] == ["silent_no_link"]
    lab.fail("no_answer")
    await lab.poll()
    assert [c.translation_key for c in lab.cards()] == ["silent_no_answer"]


def _restarted(hass) -> None:
    """What a restart does to the cards: Home Assistant keeps that they were there, and shows none."""
    registry = ir.async_get(hass)
    registry.issues = {key: dataclasses.replace(issue, active=False) for key, issue in registry.issues.items()}


async def test_a_restart_brings_the_card_back_and_doesnt_start_the_day_again(lab, wall, hass_storage):
    await lab.poll()
    last_answer = wall.now
    lab.fail("no_answer")
    await lab.poll()
    assert hass_storage[STORAGE_KEY_SILENT]["data"] == {MAC: {"since": last_answer, "how": "no_answer"}}
    await lab.wait(6)
    lab.heard.return_value = None  # nothing has heard it yet when the integration loads, so nothing is read
    await lab.hass.config_entries.async_reload(lab.entry.entry_id)
    assert lab.cards() == []
    await lab.wait(7)
    [card] = lab.cards()  # a day since it last answered, not since the restart
    assert lab.coordinator.silence.failures == 0  # with no login since the restart
    ir.async_ignore_issue(lab.hass, DOMAIN, card.issue_id, True)

    lab.heard.return_value = None
    _restarted(lab.hass)
    assert lab.cards() == []
    await lab.hass.config_entries.async_reload(lab.entry.entry_id)
    [again] = lab.cards()
    assert again.translation_placeholders == card.translation_placeholders
    assert again.dismissed_version is not None  # one that was ignored stays ignored
    lab.answer()
    await lab.poll()
    assert lab.cards() == [] and hass_storage[STORAGE_KEY_SILENT]["data"] == {}


async def _silent_for_a_day(lab) -> ir.IssueEntry:
    lab.fail("no_answer")
    await lab.poll()
    await lab.poll()
    await lab.wait(1)
    [card] = lab.cards()
    return card


async def test_no_card_goes_up_while_the_integration_is_off(lab, wall):
    lab.fail("no_answer")
    await lab.poll()
    await lab.hass.config_entries.async_unload(lab.entry.entry_id)
    wall.now += 30 * HOUR
    async_fire_time_changed(lab.hass, dt_util.utcnow() + timedelta(hours=30))
    await lab.hass.async_block_till_done()
    assert lab.cards() == []
    lab.heard.return_value = None
    await lab.hass.config_entries.async_setup(lab.entry.entry_id)


async def test_a_card_gives_nothing_away_in_a_diagnostics_download(lab):
    # Home Assistant adds an integration's cards to its diagnostics, in this form.
    card = await _silent_for_a_day(lab)
    text = json.dumps(card.to_json()).lower()
    assert [s for s in spellings(MAC) | {NAME} if s.lower() in text] == []


async def test_deleting_the_lock_takes_its_card_with_it(lab, hass_storage):
    await _silent_for_a_day(lab)
    device = dr.async_get(lab.hass).async_get_device_by_identifier((DOMAIN, MAC), lab.entry.entry_id)
    assert await async_remove_config_entry_device(lab.hass, lab.entry, device)
    await lab.hass.async_block_till_done()
    assert lab.cards() == [] and hass_storage[STORAGE_KEY_SILENT]["data"] == {}


async def test_removing_the_integration_takes_every_card_with_it(lab, hass_storage):
    await _silent_for_a_day(lab)
    await lab.hass.config_entries.async_remove(lab.entry.entry_id)
    await lab.hass.async_block_till_done()
    assert lab.cards() == [] and STORAGE_KEY_SILENT not in hass_storage


def test_every_way_to_fail_has_its_words():
    texts = json.loads((ROOT / "custom_components/tuya_ble_lock/translations/en.json").read_text())["issues"]
    assert set(texts) == {f"silent_{kind.key}" for kind in unanswered.LoginFailure} | {"unpaired"}
    assert set(SAID) == {kind.key for kind in unanswered.LoginFailure}
    for text in texts.values():
        assert "{name}" in text["title"] and "{name}" in text["description"] and "{since}" in text["description"]
    # Each card's link goes to a heading that is there.
    lines = (ROOT / "README.md").read_text().splitlines()
    headings = [line.lstrip("#").strip().lower().replace(" ", "-") for line in lines if line.startswith("##")]
    assert {link.split("#")[1] for link in unanswered.LEARN_MORE.values()} <= set(headings)
