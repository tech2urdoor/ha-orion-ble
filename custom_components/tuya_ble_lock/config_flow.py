"""Config flow for Tuya BLE Smart Lock.

One hub config entry holds every lock; each lock's Bluetooth credentials live
in the device store. Unlike upstream there is no cloud login step, and since
0.4.12 nothing is read from Home Assistant's Tuya integration either. A lock is
added one of two ways:

- by pairing a factory-reset padlock, or a new or reset door lock, with keys
  Home Assistant makes itself: no app, no cloud and no keys from anywhere
  (DL101HA padlocks since 0.4.0, DL026HA door locks since 0.4.6); or
- by typing its keys (device id, uuid, local key, and for a door lock the
  check code), for a lock already set up with keys kept from before.

A Bluetooth discovery adds nothing and shows no card: every lock is chosen on
the add screen. Fingerprints and unbinding are under Configure (options_flow.py).
"""

from __future__ import annotations

import asyncio
import logging
import time
from typing import Any

import voluptuous as vol

from homeassistant import config_entries
from homeassistant.components import bluetooth
from homeassistant.const import CONF_ADDRESS, CONF_NAME
from homeassistant.core import callback
from homeassistant.exceptions import HomeAssistantError

from . import manage
from .const import DOMAIN
from .device_profiles import async_get_profile_choices, async_load_profile
from .device_store import DeviceStore
from .tuya_source import any_advert_uuid, is_tuya_advert

_LOGGER = logging.getLogger(__name__)

HUB_TITLE = "Orion BLE Locks"

# A Tuya local key is 16 characters; anything else is a paste gone wrong.
LOCAL_KEY_LENGTH = 16
LOGIN_SCHEMES = {
    "old": "md5 of the local key's first 6 characters (DL026HA, DL101HA)",
    "sec": "md5 of the local key and the sec key (newer locks)",
}


def record_from_keys(
    *,
    name: str,
    product_id: str,
    device_id: str,
    uuid: str,
    local_key: str,
    sec_key: str = "",
    login_scheme: str = "old",
    check_code: str = "",
    member_slot: int = 1,
) -> dict[str, str]:
    """The device-store record for a lock whose keys were typed in.

    Marked key_source "manual"; a pair from the add screen re-marks it
    "local_pair". The check code goes in as the lock expects it inside an unlock:
    [member slot 2B][ff ff] then the 8 ASCII digits.
    """
    record = {
        "uuid": uuid,
        "login_key": local_key[:6].encode().hex(),
        "virtual_id": (device_id.encode() + b"\x00" * 22)[:22].hex(),
        "product_id": product_id,
        "name": name,
        "tuya_device_id": device_id,
        "local_key": local_key,
        "key_source": "manual",
        "login_scheme": login_scheme,
    }
    if sec_key:
        record["sec_key"] = sec_key
    if check_code:
        record["unlock_prefix"] = (member_slot.to_bytes(2, "big") + b"\xff\xff").hex()
        record["check_code"] = check_code.encode().hex()
    return record


class TuyaBLELockConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 2

    def __init__(self) -> None:
        self._address: str | None = None
        self._record: dict[str, str] | None = None
        self._in_range: dict[str, Any] = {}
        self._padlocks: dict[str, dict] = {}
        self._pair_task: asyncio.Task | None = None
        self._pair_outcome: dict = {}
        self._pair_awake = False

    @staticmethod
    @callback
    def async_get_options_flow(config_entry):
        from .options_flow import TuyaBLELockOptionsFlow

        return TuyaBLELockOptionsFlow()

    async def _async_store(self) -> DeviceStore:
        """The running entry's device store, or a fresh one read from disk."""
        store = self.hass.data.get(DOMAIN, {}).get("device_store")
        if store is None:
            store = DeviceStore(self.hass)
            await store.async_load()
        return store

    # ---- Bluetooth discovery ----

    async def async_step_bluetooth(self, discovery_info):
        """Add nothing. Until 0.4.11 a discovery offered a lock the Tuya integration held; now every
        lock is chosen on the add screen, paired there or added by its keys."""
        address = discovery_info.address.upper()
        await self.async_set_unique_id(address)
        store = await self._async_store()
        if store.get_device(address):
            return self.async_abort(reason="already_configured")
        return self.async_abort(reason="not_supported")

    # ---- Manual setup ----

    async def async_step_user(self, user_input=None):
        """Pair a new or reset lock, or type a lock's keys."""
        return self.async_show_menu(step_id="user", menu_options=["pair", "keys"])

    # ---- Pairing a reset padlock, no app and no cloud ----

    async def async_step_pair(self, user_input=None):
        """Choose a padlock or door lock that says it is not bound (or one a pairing was left on)."""
        store = await self._async_store()
        if user_input is not None:
            address = user_input[CONF_ADDRESS]
            heard = self._padlocks[address]
            pending = store.pending.get(address)
            if pending and pending.get("uuid") == heard["uuid"]:
                # An earlier try saved keys for this padlock: if that pair took, the padlock
                # answers to them and nothing else, so they are tried again, never replaced.
                record = dict(pending)
                if user_input.get(CONF_NAME):
                    record["name"] = user_input[CONF_NAME].strip()
            else:
                local_key, device_id = manage.new_padlock_keys()
                record = record_from_keys(
                    name=(user_input.get(CONF_NAME) or "").strip() or f"{heard['kind']} {address[-5:]}",
                    product_id=heard["product_id"],
                    device_id=device_id,
                    uuid=heard["uuid"],
                    local_key=local_key,
                    # A door lock checks a code inside each unlock; a padlock's unlock carries none.
                    check_code=manage.new_check_code() if heard["kind"] == "Door lock" else "",
                )
                record["key_source"] = "local_pair"
                record["created"] = time.strftime("%Y-%m-%d %H:%M:%S")
            # Saved before anything is sent to the padlock.
            await store.async_set_pending(address, record)
            self._address, self._record = address, record
            await self.async_set_unique_id(address, raise_on_progress=False)
            return await self.async_step_pairing()

        self._padlocks = {}
        labels: dict[str, str] = {}
        heard_now = {
            address: {**heard, "product_id": manage.PADLOCK_PRODUCT, "kind": "Padlock"}
            for address, heard in manage.padlocks_in_range(self.hass).items()
        }
        for address, heard in manage.door_locks_in_range(self.hass).items():
            # A bound lock's product id is encrypted: one an earlier try saved keys for is known by them.
            product = heard.get("product_id") or (store.pending.get(address) or {}).get("product_id")
            if product in manage.PAIRABLE_DOOR_LOCKS:
                heard_now.setdefault(address, {**heard, "product_id": product, "kind": "Door lock"})
        for address, heard in heard_now.items():
            if store.get_device(address):
                continue
            pending = store.pending.get(address)
            kind = heard["kind"]
            if not heard["bound"]:
                label = f"{heard.get('name') or kind} ({address}), {kind.lower()}, not bound"
            elif pending and pending.get("uuid") == heard["uuid"]:
                label = f"{pending.get('name') or kind} ({address}), finish an earlier pairing"
            else:
                continue
            self._padlocks[address] = heard
            labels[address] = label
        if not labels:
            return self.async_abort(reason="no_unbound_padlocks")
        return self.async_show_form(
            step_id="pair",
            data_schema=vol.Schema({
                vol.Required(CONF_ADDRESS): vol.In(labels),
                vol.Optional(CONF_NAME): str,
            }),
        )

    async def async_step_pairing(self, user_input=None):
        """Pair over the Bluetooth proxies, then log in under the new key to prove it."""
        if self._pair_task is None:
            self._pair_awake = False
            self._pair_task = self.hass.async_create_task(self._async_pair())
        if not self._pair_task.done():
            return self.async_show_progress(
                step_id="pairing",
                # "Touch its pad or keypad" until a proxy hears the lock, then "Pairing".
                progress_action="pairing" if self._pair_awake else "pair_wake",
                progress_task=self._pair_task,
                description_placeholders={"name": self._record["name"]},
            )
        self._pair_task = None
        return self.async_show_progress_done(next_step_id="pair_done")

    async def _async_pair(self) -> None:
        address, record = self._address, self._record
        profile = await async_load_profile(self.hass, record["product_id"])
        heard = self._padlocks.get(address) or {}

        def awake() -> None:
            self._pair_awake = True
            try:
                self.async_notify_flow_changed()
            except Exception:  # noqa: BLE001 - the screen catches up at its next fetch
                pass

        try:
            # An unbound lock sleeps soon after a wake (a padlock, and the new DL026HA on 2026-11-20), so the
            # pair waits to hear it afresh, whatever its profile says.
            await manage.async_wake(
                self.hass, address, profile, record["name"], awake, unbound=not heard.get("bound")
            )
            if heard.get("bound"):
                verified = await manage.async_verify_keys(self.hass, address, record, profile)
                self._pair_outcome = {"answer": "not sent (it already says bound)", "verified": verified}
                if verified:
                    self._pair_outcome.update(
                        await manage.async_write_check_code(self.hass, address, record, profile)
                    )
            else:
                self._pair_outcome = await manage.async_pair_padlock(self.hass, address, record, profile)
        except HomeAssistantError as err:  # our own words, such as "didn't wake"
            _LOGGER.warning("Pairing %s failed: %s", address, err)
            self._pair_outcome = {"answer": str(err), "verified": False}
        except Exception as err:  # noqa: BLE001 - shown on the screen; the keys are kept
            _LOGGER.warning("Pairing %s failed: %s", address, err)
            self._pair_outcome = {"answer": f"{type(err).__name__}: {err}", "verified": False}

    async def async_step_pair_done(self, user_input=None):
        outcome = self._pair_outcome
        if not outcome.get("verified"):
            return self.async_abort(
                reason="pair_failed",
                description_placeholders={"name": self._record["name"], "answer": str(outcome.get("answer"))},
            )
        store = await self._async_store()
        await store.async_drop_pending(self._address)
        self._record["verified"] = time.strftime("%Y-%m-%d %H:%M:%S")
        if outcome.get("check_code"):
            self._record["check_code_written"] = outcome["check_code"]
        return await self._async_finish()

    async def async_step_keys(self, user_input=None):
        """Add a lock in range by typing its keys."""
        store = await self._async_store()
        errors: dict[str, str] = {}
        choices = await async_get_profile_choices(self.hass)

        if user_input is not None:
            address = user_input[CONF_ADDRESS]
            fields = {
                k: str(user_input.get(k) or "").strip()
                for k in ("device_id", "uuid", "local_key", "sec_key", "check_code")
            }
            scheme = user_input.get("login_scheme", "old")
            if len(fields["local_key"]) != LOCAL_KEY_LENGTH:
                errors["local_key"] = "bad_local_key"
            if not fields["device_id"].isalnum():
                errors["device_id"] = "bad_device_id"
            if not fields["uuid"].isalnum():
                errors["uuid"] = "bad_uuid"
            elif (heard := any_advert_uuid(self._in_range.get(address))) and heard != fields["uuid"]:
                errors["uuid"] = "uuid_mismatch"
            if scheme == "sec" and not fields["sec_key"]:
                errors["sec_key"] = "sec_key_needed"
            code = fields["check_code"]
            if code and not (len(code) == 8 and code.isdigit()):
                errors["check_code"] = "bad_check_code"
            if store.get_device(address):
                errors["base"] = "already_configured"
            if not errors:
                self._address = address
                self._record = record_from_keys(
                    name=user_input[CONF_NAME].strip() or address,
                    product_id=user_input["product_id"],
                    device_id=fields["device_id"],
                    uuid=fields["uuid"],
                    local_key=fields["local_key"],
                    sec_key=fields["sec_key"],
                    login_scheme=scheme,
                    check_code=code,
                    member_slot=int(user_input.get("member_slot") or 1),
                )
                await self.async_set_unique_id(address, raise_on_progress=False)
                return await self._async_finish()

        labels: dict[str, str] = {}
        for info in (
            *bluetooth.async_discovered_service_info(self.hass, connectable=True),
            *bluetooth.async_discovered_service_info(self.hass, connectable=False),
        ):
            address = info.address.upper()
            if store.get_device(address) or not is_tuya_advert(info):
                continue
            # Keep the advert that carries the encrypted uuid, so the typed uuid can be checked.
            if address not in self._in_range or not any_advert_uuid(self._in_range[address]):
                self._in_range[address] = info
            labels[address] = f"{info.name or 'Tuya'} ({address})"
        if not labels:
            return self.async_abort(reason="no_devices_found")

        defaults = user_input or {}
        schema = vol.Schema({
            vol.Required(CONF_ADDRESS, default=defaults.get(CONF_ADDRESS, vol.UNDEFINED)): vol.In(labels),
            vol.Required(CONF_NAME, default=defaults.get(CONF_NAME, vol.UNDEFINED)): str,
            vol.Required("product_id", default=defaults.get("product_id", vol.UNDEFINED)): vol.In(choices),
            vol.Required("device_id", default=defaults.get("device_id", vol.UNDEFINED)): str,
            vol.Required("uuid", default=defaults.get("uuid", vol.UNDEFINED)): str,
            vol.Required("local_key"): str,
            vol.Optional("sec_key"): str,
            vol.Required("login_scheme", default=defaults.get("login_scheme", "old")): vol.In(LOGIN_SCHEMES),
            vol.Optional("check_code"): str,
            vol.Optional("member_slot", default=defaults.get("member_slot", 1)): vol.All(
                vol.Coerce(int), vol.Range(min=0, max=65535)
            ),
        })
        return self.async_show_form(step_id="keys", data_schema=schema, errors=errors)

    # ---- Shared ending ----

    async def _async_finish(self):
        store = await self._async_store()
        await store.async_add_device(self._address, self._record)
        _LOGGER.info("Added lock %s (%s)", self._record["name"], self._address)

        entries = self._async_current_entries()
        if entries:
            self.hass.config_entries.async_schedule_reload(entries[0].entry_id)
            return self.async_abort(reason="device_added")

        await self.async_set_unique_id(DOMAIN, raise_on_progress=False)
        return self.async_create_entry(title=HUB_TITLE, data={})
