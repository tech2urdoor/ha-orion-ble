"""Configure: a lock's fingerprints, and unbinding a padlock, from Home Assistant's own screens.

Everything here works with no Tuya app, hub or cloud. Pick a lock, then list its fingerprints (read from the lock itself), add one, delete one, or
for a padlock, unbind it (which wipes it and takes it out of Home Assistant). Adding a
padlock is on the add screen (config_flow.py, "Pair a reset padlock").

Each lock action runs as a progress screen, and every step talks to the lock through
manage.py, the same code the services use. What the padlock wants:
a touch on its pad just before an enrol or delete, and the person follows its light, not the
screen.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any, Awaitable, Callable

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers import device_registry as dr
from homeassistant.helpers import selector

from . import fingerprints, manage
from .const import CRED_FINGERPRINT, DOMAIN

_LOGGER = logging.getLogger(__name__)

MEMBER_RANGE = range(1, 101)


class TuyaBLELockOptionsFlow(config_entries.OptionsFlow):
    def __init__(self) -> None:
        self._mac: str | None = None
        self._lock_name = ""
        self._task: asyncio.Task | None = None
        self._outcome: Any = None
        self._error: str | None = None
        self._message = ""
        self._choices: dict[str, tuple[int, int]] = {}
        self._enrol: dict = {}
        self._presses = 0
        self._total = 5
        # Set when the lock says it is ready for the finger. Until then the screen says not to
        # press: a DL101HA took presses made straight after Submit as wrong fingers.
        self._enrol_ready = False
        # Set once a proxy hears the lock (a padlock asleep needs a touch first). Until then the
        # screen asks for that touch: an add once timed out just as the padlock woke.
        self._awake = False

    # ---- helpers ----

    @property
    def _coordinators(self) -> dict:
        data = getattr(self.config_entry, "runtime_data", None)
        return getattr(data, "coordinators", None) or {}

    @property
    def _coordinator(self):
        return self._coordinators[self._mac]

    @property
    def _name(self) -> str:
        # Kept from when the lock was chosen: after an unbind the coordinator is gone.
        return self._lock_name

    def _labels(self) -> dict[int, str]:
        """What the credential store calls each of this lock's fingerprints, by hardware number."""
        store = self.hass.data.get(DOMAIN, {}).get("credential_store")
        if store is None:
            return {}
        return {c.hw_id: c.name for c in store.get_credentials_for_lock(self._mac) if c.cred_type == CRED_FINGERPRINT}

    def _describe(self, listing: dict | None) -> list[tuple[int, int, str]]:
        """(hardware number, member, label) for each fingerprint in a list read from the lock."""
        names = self._labels()
        rows = []
        for m in (listing or {}).get("methods") or []:
            if m.get("cred_type") != CRED_FINGERPRINT:
                continue
            label = f"Fingerprint {m['hw_id']} (member {m['member_id']})"
            if names.get(m["hw_id"]):
                label += f", {names[m['hw_id']]}"
            rows.append((m["hw_id"], m["member_id"], label))
        return rows

    def _list_text(self, listing: dict | None) -> str:
        if listing is None:
            return "The lock didn't send its list."
        if "methods" not in listing:
            if listing.get("packets"):
                return "The lock sent a list this integration can't read yet."
            if not listing.get("finished"):
                return "The lock didn't send its list."
        rows = self._describe(listing)
        if not rows:
            return "No fingerprints."
        return "\n".join(f"- {label}" for _, _, label in rows)

    async def _progress(
        self,
        step_id: str,
        work: Callable[[], Awaitable[Any]],
        next_step: str,
        action: str | None = None,
        placeholders: dict[str, str] | None = None,
    ) -> config_entries.ConfigFlowResult:
        """Run work() behind a progress screen; its result or error is kept for next_step.

        step_id must be the calling step: Home Assistant calls it again when work() ends.
        action names the progress text, when it differs from step_id; placeholders fill it
        beyond {name}, read afresh each time the frontend fetches the flow.
        """
        if self._task is None:
            self._outcome, self._error = None, None

            async def run() -> None:
                try:
                    self._outcome = await work()
                except HomeAssistantError as err:
                    self._error = str(err)
                except Exception as err:  # noqa: BLE001 - shown to the person, not raised
                    _LOGGER.exception("%s on %s failed", step_id, self._mac)
                    self._error = f"{type(err).__name__}: {err}"

            self._task = self.hass.async_create_task(run())
        if not self._task.done():
            return self.async_show_progress(
                step_id=step_id,
                progress_action=action or step_id,
                progress_task=self._task,
                description_placeholders={"name": self._name, **(placeholders or {})},
            )
        self._task = None
        return self.async_show_progress_done(next_step_id=next_step)

    def _result(self, message: str, then_menu: bool = True) -> config_entries.ConfigFlowResult:
        self._message = message
        return self.async_show_form(
            step_id="result" if then_menu else "result_end",
            description_placeholders={"name": self._name, "message": message},
        )

    # ---- choosing a lock ----

    async def async_step_init(self, user_input=None):
        if not self._coordinators:
            return self.async_abort(reason="no_locks")
        if user_input is not None:
            self._mac = user_input["lock"]
            self._lock_name = self._coordinators[self._mac].device_name
            return await self.async_step_lock_menu()
        labels = {mac: f"{c.device_name} ({mac})" for mac, c in self._coordinators.items()}
        return self.async_show_form(
            step_id="init", data_schema=vol.Schema({vol.Required("lock"): vol.In(labels)})
        )

    async def async_step_lock_menu(self, user_input=None):
        coordinator = self._coordinator
        options = []
        if manage.service_cfg(coordinator, "list_credentials") or manage.service_cfg(coordinator, "add_fingerprint").get("sync_dp"):
            options.append("list_fingerprints")
        if manage.service_cfg(coordinator, "add_fingerprint"):
            options.append("add_fingerprint")
        if manage.service_cfg(coordinator, "delete_credential") and "list_fingerprints" in options:
            options.append("delete_fingerprint")
        if manage.can_pair_unbound(coordinator.profile):
            options.append("unbind")
        options.append("finish")
        return self.async_show_menu(
            step_id="lock_menu", menu_options=options, description_placeholders={"name": self._name}
        )

    async def async_step_finish(self, user_input=None):
        return self.async_create_entry(data=dict(self.config_entry.options))

    async def async_step_result(self, user_input=None):
        return await self.async_step_lock_menu()

    async def async_step_result_end(self, user_input=None):
        return self.async_create_entry(data=dict(self.config_entry.options))

    # ---- list ----

    async def async_step_list_fingerprints(self, user_input=None):
        return await self._progress(
            "list_fingerprints", lambda: manage.async_read_methods(self._coordinator), "list_done"
        )

    async def async_step_list_done(self, user_input=None):
        if self._error:
            return self._result(f"Couldn't read the list: {self._error}")
        return self._result(f"On {self._name} now:\n\n{self._list_text(self._outcome)}")

    # ---- add ----

    def _member_selector(self) -> selector.SelectSelector:
        """The members Home Assistant knows, by name; a new number can be typed in.

        A plain number field showed as a slider with no number on it, which didn't say what it was
        for.
        """
        store = self.hass.data.get(DOMAIN, {}).get("credential_store")
        members = sorted(store.get_members(), key=lambda m: m.member_id) if store is not None else []
        options = [
            selector.SelectOptionDict(
                value=str(m.member_id),
                label=m.name if str(m.member_id) in m.name else f"{m.name} (member {m.member_id})",
            )
            for m in members
        ]
        if not any(o["value"] == "1" for o in options):
            options.insert(0, selector.SelectOptionDict(value="1", label="Member 1 (usually the owner)"))
        return selector.SelectSelector(
            selector.SelectSelectorConfig(
                options=options, custom_value=True, mode=selector.SelectSelectorMode.DROPDOWN
            )
        )

    async def async_step_add_fingerprint(self, user_input=None):
        errors: dict[str, str] = {}
        if user_input is not None:
            try:
                member_id = int(str(user_input["member_id"]).strip())
            except ValueError:
                member_id = 0
            if member_id in MEMBER_RANGE:
                self._enrol = {"member_id": member_id, "label": (user_input.get("label") or "").strip()}
                self._presses, self._total, self._enrol_ready, self._awake = 0, 5, False, False
                return await self.async_step_enrolling()
            errors["member_id"] = "bad_member"
        return self.async_show_form(
            step_id="add_fingerprint",
            data_schema=vol.Schema({
                vol.Required("member_id", default="1"): self._member_selector(),
                vol.Optional("label"): str,
            }),
            errors=errors,
            description_placeholders={"name": self._name},
        )

    def _on_report(self, resp: dict) -> None:
        stage = resp.get("stage")
        if stage == "STARTED":
            self._total = resp.get("count") or 5
        elif stage == "IN_PROGRESS":
            # The report numbers the presses taken so far (a DL101HA sent counts 1, 2).
            count = resp.get("count")
            self._presses = count if isinstance(count, int) and count > 0 else self._presses + 1
        if stage in ("STARTED", "IN_PROGRESS"):
            # The lock is ready for the finger, or took a press: have the screen say so, as the
            # Smart Life app counts each press. The frontend fetches the flow
            # again, which runs async_step_enrolling with the new text.
            self._enrol_ready = True
            try:
                self.async_notify_flow_changed()
            except Exception:  # noqa: BLE001 - the lock's own light still says so
                pass
        try:
            self.async_update_progress(min(self._presses / max(self._total, 1), 0.95))
        except Exception:  # noqa: BLE001 - the bar is a nicety
            pass

    def _on_awake(self) -> None:
        self._awake = True
        try:
            self.async_notify_flow_changed()
        except Exception:  # noqa: BLE001 - the screen catches up at its next fetch
            pass

    async def async_step_enrolling(self, user_input=None):
        if self._enrol_ready:
            action = "enrol_press"
        elif self._awake:
            action = "enrol_wait"
        else:
            action = "enrol_wake"
        return await self._progress(
            "enrolling",
            lambda: manage.async_enrol_fingerprint(
                self._coordinator, self._enrol["member_id"], on_report=self._on_report, on_awake=self._on_awake
            ),
            "enrol_done",
            action=action,
            placeholders={
                "presses": f"Presses taken: {self._presses} of {self._total}."
                if self._presses else "Presses taken: none yet."
            },
        )

    async def async_step_enrol_done(self, user_input=None):
        if self._error:
            return self._result(f"The fingerprint wasn't added: {self._error}")
        reports = self._outcome or []
        final = reports[-1] if reports else None
        if not manage.enrolment_finished(final):
            _short, why = fingerprints.enrol_failure(final, self._presses, self._total)
            return self._result(f"The fingerprint wasn't added: {why}")
        member_id, hw_id = self._enrol["member_id"], final.get("hw_id", 0)
        await fingerprints.async_save(self.hass, self._mac, member_id, hw_id, self._enrol["label"])
        return self._result(f"Saved on {self._name} as fingerprint {hw_id}, member {member_id}. Try it on the pad.")

    # ---- delete ----

    async def async_step_delete_fingerprint(self, user_input=None):
        return await self._progress(
            "delete_fingerprint", lambda: manage.async_read_methods(self._coordinator), "delete_pick",
            action="reading",
        )

    async def async_step_delete_pick(self, user_input=None):
        if user_input is not None:
            self._enrol = {"target": self._choices[user_input["fingerprint"]]}
            return await self.async_step_deleting()
        if self._error:
            return self._result(f"Couldn't read the list: {self._error}")
        rows = self._describe(self._outcome)
        if not rows:
            return self._result(f"{self._name} holds no fingerprints.")
        self._choices = {str(hw): (member, hw) for hw, member, _ in rows}
        return self.async_show_form(
            step_id="delete_pick",
            data_schema=vol.Schema({vol.Required("fingerprint"): vol.In({str(hw): label for hw, _, label in rows})}),
            description_placeholders={"name": self._name},
        )

    async def async_step_deleting(self, user_input=None):
        member_id, hw_id = self._enrol["target"]
        return await self._progress(
            "deleting",
            lambda: manage.async_delete_methods(
                self._coordinator, [(CRED_FINGERPRINT, member_id, hw_id, False)], read_after=True
            ),
            "delete_done",
        )

    async def async_step_delete_done(self, user_input=None):
        member_id, hw_id = self._enrol["target"]
        if self._error:
            return self._result(f"Fingerprint {hw_id} wasn't deleted: {self._error}")
        answer = self._outcome or {}
        result = (answer.get("results") or [{}])[0].get("result")
        listing = answer.get("lock")
        left = self._list_text(listing) if listing is not None else "(the list wasn't read)"
        if result in ("ok", "not_found"):
            await fingerprints.async_forget(self.hass, self._mac, member_id, hw_id)
            done = "Deleted" if result == "ok" else "It wasn't on the lock; forgotten here"
            return self._result(f"{done}: fingerprint {hw_id}. Left on {self._name}:\n\n{left}")
        return self._result(
            f"The lock didn't confirm deleting fingerprint {hw_id} (answer: {result}). Its list now:\n\n{left}"
        )

    # ---- unbind (padlocks) ----

    async def async_step_unbind(self, user_input=None):
        if user_input is not None:
            if not user_input.get("confirm"):
                return await self.async_step_lock_menu()
            return await self.async_step_unbinding()
        return self.async_show_form(
            step_id="unbind",
            data_schema=vol.Schema({vol.Required("confirm", default=False): bool}),
            description_placeholders={"name": self._name},
        )

    async def async_step_unbinding(self, user_input=None):
        async def work() -> str:
            answer = await manage.async_unbind(self._coordinator)
            # A padlock drops the link instead of answering; it is reset once it advertises not bound.
            if answer == "no_answer" and await manage.async_wait_unbound(self.hass, self._mac):
                return "ok"
            return answer

        return await self._progress("unbinding", work, "unbind_done")

    async def async_step_unbind_done(self, user_input=None):
        if self._error:
            return self._result(f"{self._name} wasn't unbound: {self._error}")
        if self._outcome == "no_answer":
            return self._result(
                f"{self._name} didn't answer the unbind, and wasn't heard saying it is reset. Nothing was "
                "removed from Home Assistant. If its light shows it was reset all the same, delete it from "
                "its device page, then add it again."
            )
        if self._outcome != "ok":
            return self._result(f"{self._name} didn't accept the unbind (answer: {self._outcome}). Nothing was removed.")
        name, mac = self._name, self._mac
        data = self.config_entry.runtime_data
        await data.device_store.async_remove_device(mac)
        if (coordinator := data.coordinators.get(mac)) is not None:
            coordinator.silence.async_clear()
        store = self.hass.data.get(DOMAIN, {}).get("credential_store")
        if store is not None:
            for c in store.get_credentials_for_lock(mac):
                await store.async_delete_credential(c.credential_id)
        registry = dr.async_get(self.hass)
        for device in dr.async_entries_for_config_entry(registry, self.config_entry.entry_id):
            if (DOMAIN, mac) in device.identifiers:
                registry.async_remove_device(device.id)
        self.hass.config_entries.async_schedule_reload(self.config_entry.entry_id)
        return self._result(
            f"{name} is unbound and its fingerprints are wiped. Until it is set up again it opens to any "
            "finger. To set it up: Settings, Devices & services, Add integration, Orion BLE Lock, "
            "Pair a reset padlock.",
            then_menu=False,
        )
