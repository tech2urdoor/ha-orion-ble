"""A lock that stops answering: how its logins fail, and a card under Repairs after a day of it (0.4.22), or at once
when the lock itself says it has lost its pairing (0.4.24).

Up to 0.4.21 every failed login gave the same message, and a failed read was passed off as a good one. A DL101HA
that asked to be read and finished no login looked healthy for weeks: nothing above debug in the log, every entity
available, and "last_read_worked: true" in the diagnostics.

A login now ends as worked or as one of LoginFailure. When a lock's logins have all failed for a day, a card under
Settings > Repairs says which it was, and the next login that works takes the card away.

A lock that has lost its pairing can't answer, and new batteries don't help it. That card needs two things that agree:
the lock's advert says it isn't paired, and a login has failed. An advert alone can be a far proxy's old copy.
"""

from __future__ import annotations

import time
from datetime import datetime
from enum import IntEnum

from homeassistant.config_entries import ConfigEntry
from homeassistant.core import CALLBACK_TYPE, HomeAssistant, callback
from homeassistant.helpers import device_registry as dr, issue_registry as ir
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.storage import Store
from homeassistant.util import dt as dt_util

from .const import DOMAIN, STORAGE_KEY_SILENT, STORAGE_VERSION

# A day without an answer, and an hour more, because the second 12-hour poll is only just being tried by then.
SILENT_SECONDS = 25 * 3600
LEARN_MORE = {
    "silent": "https://github.com/tech2urdoor/ha-orion-ble#when-a-lock-stops-answering",
    "unpaired": "https://github.com/tech2urdoor/ha-orion-ble#when-a-lock-loses-its-pairing",
}


class LoginFailure(IntEnum):
    """How far a login got before it failed. Least far first, so max() keeps the best of several attempts."""

    NOT_HEARD = 0  # no adapter or proxy that can connect hears the lock
    NO_LINK = 1  # it is heard, and no connection was completed: none formed, or it dropped as it was being set up
    UNFINISHED = 2  # it connected, and the login broke off
    NO_ANSWER = 3  # it stayed connected and said nothing
    UNREADABLE = 4  # it answered, and nothing it sent could be decrypted

    @property
    def key(self) -> str:
        return self.name.lower()


_LINES = {
    None: "{name} didn't answer over Bluetooth",
    LoginFailure.NOT_HEARD: "{name} can't be reached: no Bluetooth adapter or proxy that can connect hears it",
    LoginFailure.NO_LINK: "{name} can't be reached: the Bluetooth connection didn't form",
    LoginFailure.UNFINISHED: "{name} didn't answer over Bluetooth: it connected, but the login broke off",
    LoginFailure.NO_ANSWER: "{name} didn't answer over Bluetooth: it connected but said nothing",
    LoginFailure.UNREADABLE: "{name} answered over Bluetooth, but the answer couldn't be decrypted",
}


_UNPAIRED = "{name} has lost its pairing, so it doesn't answer Home Assistant: see Settings > Repairs"


def describe(name: str, failure: LoginFailure | None, unpaired: bool = False) -> str:
    """How a login failed, in one line for the screen, the log and the diagnostics."""
    return (_UNPAIRED if unpaired else _LINES[failure]).format(name=name)


class SilentLocks:
    """The locks that have stopped answering, kept so that a restart neither loses a card nor starts its day again.

    In a file of their own: this is written whenever a lock goes quiet, and the file that holds the only copy of the
    locks' keys shouldn't be.
    """

    def __init__(self, hass: HomeAssistant) -> None:
        self._hass = hass
        self._store: Store[dict[str, dict]] = Store(hass, STORAGE_VERSION, STORAGE_KEY_SILENT)
        self._data: dict[str, dict] = {}

    async def async_load(self) -> None:
        self._data = await self._store.async_load() or {}

    def get(self, mac: str) -> dict:
        return self._data.get(mac, {})

    @callback
    def async_set(self, mac: str, record: dict | None) -> None:
        """Keep a lock's record, or drop it (None). Written only when something changes."""
        if self._data.get(mac) == record:
            return
        if record is None:
            del self._data[mac]
        else:
            self._data[mac] = record
        self._hass.async_create_task(self._store.async_save(self._data), f"{DOMAIN}_silent_save")

    async def async_remove(self) -> None:
        """Delete the storage file. Used when the integration is removed."""
        await self._store.async_remove()


class Silence:
    """How one lock's logins are going, and its card under Repairs."""

    def __init__(self, hass: HomeAssistant, entry: ConfigEntry, mac: str, name: str, kept: SilentLocks) -> None:
        self._hass = hass
        self._entry_id = entry.entry_id
        self._mac = mac
        self._name = name
        self._kept = kept
        # The last login that worked, or when this began to watch if none has.
        self._answered_at = time.time()
        # The logins that failed in a row since then.
        self.failures = 0
        # Since when the lock hasn't answered, and how its last login failed. None while it answers.
        record = kept.get(mac)
        self.since: float | None = record.get("since")
        self.how: LoginFailure | None = next((f for f in LoginFailure if f.key == record.get("how")), None)
        # The lock's own advert says it isn't paired.
        self.unpaired: bool = record.get("unpaired", False)
        self._cancel_timer: CALLBACK_TYPE | None = None
        entry.async_on_unload(self.async_stop)

    @callback
    def async_login_ended(self, failure: LoginFailure | None) -> None:
        """A login worked (None), or failed like this."""
        if failure is None:
            self._answered_at = time.time()
            self.async_clear()
            return
        self.failures += 1
        self.how = failure
        if self.since is None:
            self.since = self._answered_at
        self._keep()
        self.async_show()

    @callback
    def async_paired(self, paired: bool) -> None:
        """The lock's advert says it is paired, or that it isn't. While every login works, that is no news."""
        if self.unpaired is not paired:
            return
        self.unpaired = not paired
        if self.since is not None and self.how is not None:
            self._keep()
            self.async_show()

    def _keep(self) -> None:
        record = {"since": self.since, "how": self.how.key}
        self._kept.async_set(self._mac, {**record, "unpaired": True} if self.unpaired else record)

    @callback
    def async_clear(self) -> None:
        """It answers again, or it is being removed: no record, no card."""
        self.async_stop()
        self.failures, self.since, self.how, self.unpaired = 0, None, None, False
        self._kept.async_set(self._mac, None)
        if (device := self._device()) is not None:
            for card in LEARN_MORE:
                ir.async_delete_issue(self._hass, DOMAIN, _issue_id(card, device))

    @callback
    def async_show(self, _now: datetime | None = None) -> None:
        """Put the card up if a day has passed without an answer, or wait until one has. A lost pairing doesn't wait.

        It waits on its own timer: the next login can be half a day off. A restart takes down the card and the timer,
        so setup calls this too.
        """
        self.async_stop()
        if self.since is None or self.how is None:
            return
        # A card each, so that ignoring "has stopped answering" doesn't hide a lost pairing. Only one is ever up.
        card, other = ("unpaired", "silent") if self.unpaired else ("silent", "unpaired")
        device = self._device()
        if device is not None:
            ir.async_delete_issue(self._hass, DOMAIN, _issue_id(other, device))
        if not self.unpaired and (left := self.since + SILENT_SECONDS - time.time()) > 0:
            self._cancel_timer = async_call_later(self._hass, left, self.async_show)
            return
        if device is None:
            return
        ir.async_create_issue(
            self._hass,
            DOMAIN,
            _issue_id(card, device),
            is_fixable=False,
            # A diagnostics download lists this integration's issues. A persistent one goes out with its placeholders,
            # the lock's name among them; one that isn't goes out as an id and a date.
            is_persistent=False,
            learn_more_url=LEARN_MORE[card],
            severity=ir.IssueSeverity.WARNING,
            translation_key="unpaired" if self.unpaired else f"silent_{self.how.key}",
            translation_placeholders={
                "name": device.name_by_user or device.name or self._name,
                "since": dt_util.as_local(dt_util.utc_from_timestamp(self.since)).strftime("%Y-%m-%d %H:%M"),
            },
        )

    @callback
    def async_stop(self) -> None:
        """Stop waiting for the day to pass."""
        if self._cancel_timer is not None:
            self._cancel_timer()
            self._cancel_timer = None

    def _device(self) -> dr.DeviceEntry | None:
        return dr.async_get(self._hass).async_get_device_by_identifier((DOMAIN, self._mac), self._entry_id)


def _issue_id(card: str, device: dr.DeviceEntry) -> str:
    """By Home Assistant's own id for the device. A diagnostics download shows it, so never the lock's address."""
    return f"{card}_{device.id}"


@callback
def async_clear_all(hass: HomeAssistant) -> None:
    """Take down every card. Used when the integration is removed."""
    for domain, issue_id in list(ir.async_get(hass).issues):
        if domain == DOMAIN:
            ir.async_delete_issue(hass, domain, issue_id)
