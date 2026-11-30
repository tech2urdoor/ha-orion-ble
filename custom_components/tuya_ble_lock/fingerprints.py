"""Fingerprints on a lock's own device page (0.4.4), and the names Home Assistant keeps for them.

Home Assistant gives a hub's Configure screens no way in from a device page, so every lock that can
enrol gets these on its page: "New fingerprint name", "Add fingerprint", a "Fingerprint" choice of
the ones named here, "Delete fingerprint", and a "Fingerprints" sensor that counts them and, while an
add or a delete runs, says what to do next ("Touch the pad to wake it", "Press now: 2 of 5").

A fingerprint added from the device page goes to member 1; Configure can put one under another
member. The names live in the credential store; each change here or in Configure or in a service
sends SIGNAL, so the page follows.
"""

from __future__ import annotations

import logging
from typing import Any

from homeassistant.core import HomeAssistant, callback
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.dispatcher import async_dispatcher_send
from homeassistant.helpers.event import async_call_later

from . import manage
from .const import CRED_FINGERPRINT, DOMAIN, SIGNAL_FINGERPRINTS

_LOGGER = logging.getLogger(__name__)

SIGNAL = SIGNAL_FINGERPRINTS
NONE_CHOSEN = "None chosen"
DEVICE_PAGE_MEMBER = 1
# How long "Added ..." or "Not added: ..." stays on the sensor before it shows the count again.
RESULT_SECONDS = 120.0


def supported(profile: dict | None) -> bool:
    services = (profile or {}).get("services", {})
    return "add_fingerprint" in services and "delete_credential" in services


def _store(hass: HomeAssistant):
    return hass.data.get(DOMAIN, {}).get("credential_store")


def known(hass: HomeAssistant, mac: str) -> list:
    """The fingerprints Home Assistant has a name for on this lock, by number."""
    store = _store(hass)
    if store is None:
        return []
    found = [c for c in store.get_credentials_for_lock(mac) if c.cred_type == CRED_FINGERPRINT]
    return sorted(found, key=lambda c: (c.hw_id, c.created_at))


def name_for(hass: HomeAssistant, mac: str, hw_id: Any) -> str | None:
    for cred in known(hass, mac):
        if cred.hw_id == hw_id:
            return cred.name
    return None


def label(cred) -> str:
    return f"{cred.name} ({cred.hw_id})"


@callback
def changed(hass: HomeAssistant) -> None:
    async_dispatcher_send(hass, SIGNAL)


async def async_save(hass: HomeAssistant, mac: str, member_id: int, hw_id: int, name: str):
    """Name a fingerprint the lock just enrolled. A number reused by the lock gets the new name only."""
    store = _store(hass)
    if store is None:
        return None
    member = store.get_member(member_id) or await store.async_add_member(
        f"Member {member_id}", member_id=member_id
    )
    for cred in known(hass, mac):
        if cred.hw_id == hw_id:
            await store.async_delete_credential(cred.credential_id)
    record = await store.async_add_credential(
        member_id=member_id, lock_entry_id=mac, cred_type=CRED_FINGERPRINT,
        hw_id=hw_id, name=name or f"{member.name} Fingerprint",
    )
    changed(hass)
    return record


async def async_forget(hass: HomeAssistant, mac: str, member_id: int, hw_id: int) -> None:
    store = _store(hass)
    if store is None:
        return
    for cred in known(hass, mac):
        if cred.hw_id == hw_id and cred.member_id == member_id:
            await store.async_delete_credential(cred.credential_id)
    changed(hass)


def enrol_failure(final: dict | None, presses: int, total: int) -> tuple[str, str]:
    """Why an enrolment didn't finish: a few words for the device page, and the whole of it."""
    if final is None:
        return ("the lock didn't start",
                "the lock never started the enrolment. Add it again, and touch the pad when the screen asks.")
    if final.get("stage") in ("STARTED", "IN_PROGRESS"):
        # The lock gives up quietly: roughly 10 seconds (watched, not timed) for every press together,
        # counted from when the enrolment begins, not from Submit.
        return (f"too slow, {presses} of {total} presses",
                f"the lock stopped waiting after {presses} of {total} presses. It allows only a short "
                "time, roughly 10 seconds, for all of them, so press again straight after each flash or beep. Add it "
                "again to start over.")
    return (f"{final.get('stage')}", f"it ended as {final.get('stage')} ({final.get('result')}).")


class Desk:
    """What one lock's device page shows and does for its fingerprints."""

    def __init__(self, hass: HomeAssistant, entry, coordinator) -> None:
        self.hass = hass
        self._entry = entry
        self.coordinator = coordinator
        self.new_name = ""
        self.chosen: int | None = None  # hardware number
        self.status: str | None = None  # None: the sensor shows the count
        self.last_result: str | None = None
        self.busy = False
        self._presses = 0
        self._total = 5
        self._clear = None

    @property
    def _name(self) -> str:
        return self.coordinator.device_name

    @property
    def _mac(self) -> str:
        return self.coordinator.mac

    def _show(self, status: str | None, result: str | None = None, *, for_a_while: bool = False) -> None:
        if self._clear is not None:
            self._clear()
            self._clear = None
        self.status = status
        if result is not None:
            self.last_result = result
        if for_a_while:
            self._clear = async_call_later(self.hass, RESULT_SECONDS, self._expire)
        changed(self.hass)

    @callback
    def _expire(self, _now) -> None:
        self._clear = None
        self.status = None
        changed(self.hass)

    def _begin(self) -> None:
        if self.busy:
            raise HomeAssistantError(f"{self._name} is busy with a fingerprint already. Wait for it to finish.")
        self.busy = True
        if manage.sleeps(self.coordinator.profile):
            self._show("Touch the pad to wake it")
        elif manage.quiet(self.hass, self._mac):
            self._show("Touch the keypad to wake it")
        else:
            self._show("Connecting")

    def _end(self, status: str, result: str) -> None:
        self.busy = False
        self._show(status, result, for_a_while=True)

    # ---- add ----

    def start_add(self) -> None:
        self._begin()
        name = self.new_name.strip()
        self._entry.async_create_background_task(
            self.hass, self._add(name), f"{DOMAIN}_add_fingerprint_{self._mac}"
        )

    def _on_awake(self) -> None:
        self._show("Wait for its light, don't press yet")

    def _on_report(self, resp: dict) -> None:
        stage = resp.get("stage")
        if stage == "STARTED":
            self._total = resp.get("count") or 5
            self._show(f"Press now: 0 of {self._total}")
        elif stage == "IN_PROGRESS":
            # The report numbers the presses taken so far (a DL101HA sent counts 1, 2).
            count = resp.get("count")
            self._presses = count if isinstance(count, int) and count > 0 else self._presses + 1
            self._show(f"Press again: {self._presses} of {self._total}")

    async def _add(self, name: str) -> None:
        self._presses, self._total = 0, 5
        try:
            reports = await manage.async_enrol_fingerprint(
                self.coordinator, DEVICE_PAGE_MEMBER, on_report=self._on_report, on_awake=self._on_awake
            )
        except Exception as err:  # noqa: BLE001 - shown on the page, not raised into nothing
            _LOGGER.warning("Fingerprint add on %s failed: %s", self._mac, err)
            short = "it didn't wake" if "didn't wake" in str(err) else "no connection"
            self._end(f"Not added: {short}", f"The fingerprint wasn't added: {err}")
            return
        final = reports[-1] if reports else None
        if not manage.enrolment_finished(final):
            short, whole = enrol_failure(final, self._presses, self._total)
            self._end(f"Not added: {short}", f"The fingerprint wasn't added: {whole}")
            return
        hw_id = final.get("hw_id", 0)
        record = await async_save(self.hass, self._mac, DEVICE_PAGE_MEMBER, hw_id, name)
        saved = record.name if record is not None else f"fingerprint {hw_id}"
        self.new_name = ""
        self._end(
            f"Added {saved} as {hw_id}",
            f"Saved on {self._name} as fingerprint {hw_id}, member {DEVICE_PAGE_MEMBER}, named {saved}. "
            "Try it on the pad.",
        )

    # ---- delete ----

    def start_delete(self) -> None:
        if self.chosen is None:
            raise HomeAssistantError("Choose the fingerprint to delete under Fingerprint first.")
        cred = next((c for c in known(self.hass, self._mac) if c.hw_id == self.chosen), None)
        if cred is None:
            self.chosen = None
            changed(self.hass)
            raise HomeAssistantError("That fingerprint isn't recorded here any more. Choose again.")
        self._begin()
        self._entry.async_create_background_task(
            self.hass, self._delete(cred), f"{DOMAIN}_delete_fingerprint_{self._mac}"
        )

    async def _delete(self, cred) -> None:
        def awake() -> None:
            self._show(f"Deleting {cred.name}")

        try:
            answer = await manage.async_delete_methods(
                self.coordinator, [(CRED_FINGERPRINT, cred.member_id, cred.hw_id, False)], on_awake=awake
            )
        except Exception as err:  # noqa: BLE001 - shown on the page
            _LOGGER.warning("Fingerprint delete on %s failed: %s", self._mac, err)
            short = "it didn't wake" if "didn't wake" in str(err) else "no connection"
            self._end(f"Not deleted: {short}", f"{label(cred)} wasn't deleted: {err}")
            return
        result = (answer.get("results") or [{}])[0].get("result")
        if result in ("ok", "not_found"):
            await async_forget(self.hass, self._mac, cred.member_id, cred.hw_id)
            if self.chosen == cred.hw_id:
                self.chosen = None
            whole = (f"Deleted {label(cred)} from {self._name}." if result == "ok"
                     else f"{label(cred)} wasn't on {self._name}; forgotten here.")
            self._end(f"Deleted {cred.name}", whole)
            return
        self._end("Not deleted", f"The lock didn't confirm deleting {label(cred)} (answer: {result}).")


def desk_for(hass: HomeAssistant, entry, coordinator) -> Desk:
    desk = getattr(coordinator, "fingerprint_desk", None)
    if desk is None:
        desk = Desk(hass, entry, coordinator)
        coordinator.fingerprint_desk = desk
    return desk
