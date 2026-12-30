"""DataUpdateCoordinator for Tuya BLE lock."""

from __future__ import annotations

import asyncio
import logging
import random
import struct
import time
from collections import deque
from datetime import timedelta
from typing import Any, Callable

from bleak.exc import BleakError
from homeassistant.components import bluetooth
from homeassistant.const import EVENT_HOMEASSISTANT_STOP
from homeassistant.core import HomeAssistant, callback
from homeassistant.config_entries import ConfigEntry
from homeassistant.exceptions import HomeAssistantError
from homeassistant.helpers.event import async_call_later
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator, UpdateFailed
from homeassistant.util import dt as dt_util

from .const import DOMAIN
from .tuya_source import request_flag
from .device_profiles import parse_dp_value
from .manage import says_paired
from .unanswered import LoginFailure, Silence, SilentLocks, describe

_LOGGER = logging.getLogger(__name__)

# Unlock credentials used only when the device record has none. Upstream sent
# these to every lock: SYD8811 does NOT validate, H8 Pro rejects all-zeros.
# A lock that does validate needs its own, which the config flow stores.
DEFAULT_UNLOCK_PREFIX = struct.pack(">HH", 1, 0xFFFF)
DEFAULT_CHECK_CODE = b"12345678"

# Data points whose payload carries the check code (check_code_set,
# ble_unlock_check, remote_pd_setkey_check, and our answer to record) or a
# key (remote_no_dp_key). Kept out of this module's logs.
SENSITIVE_DPS = frozenset({61, 69, 70, 71, 73})

DP_RECORD = 69
BATTERY_DPS = frozenset({8, 520})

# Read a padlock when its advert asks for a connection (profile "read_on_request", 0.4.5). Its own log
# (who opened it, by fingerprint or member) reaches Home Assistant only at a login, so with the 12-hour
# poll a fingerprint opening showed in Last activity hours late. Tuya's BLE SDK lets a device raise a
# "request connection" flag in its advert (tuya_ble_adv_data_connecting_request_set); on the padlocks it
# is bit 0 of the first byte of the 0x07D0 data, next to the bound bit (0x80). Both padlocks showed 0x81
# on 2026-11-15 and 0x80 straight after Home Assistant logged in. A bound padlock is heard about every
# second whether or not anyone touched it, so a quiet spell can't mark a wake (the first 0.4.5 build
# assumed it could). Nothing is sent until the flag rises.
# Since 0.4.6 the door locks too: Tuya's SDK keeps their flag in the FD50 service data, and its lock
# reference firmware sends battery (data point 8) only to a logged-in client, dropping it when nobody
# is connected; a hub catches it by logging in when the flag rises. tuya_source.request_flag reads it.
# At most one read for a request in this long, so a proxy still holding an older copy of the advert
# can't start a second read straight after the first cleared the flag.
REQUEST_READ_GAP_SECONDS = 120.0
# A proxy that rarely catches the scan response keeps the flag from the last one it caught on every
# fresh advert (a proxy at -92 dBm showed a DL101HA asking for 20 s after the login had cleared
# it). So a rise counts only when the strongest proxy that heard the padlock in
# this long agrees.
NEAREST_FRESH_SECONDS = 30.0


def _redact(payload: bytes) -> str:
    """Hex of a check-code payload with the code itself blanked."""
    if len(payload) < 12:
        return "**" * len(payload)
    return payload[:4].hex() + "**" * 8 + payload[12:].hex()

# Every lock is read this often, whatever else reads it in between.
POLL_INTERVAL = timedelta(hours=12)

# When to try a lock again that asked to be read and didn't answer (0.4.22). Its flag staying up is no new request, so up
# to 0.4.21 nothing tried before the next poll. Every try uses its battery, so there are three, and then only the poll.
REQUEST_RETRIES = (timedelta(minutes=15), timedelta(hours=1), timedelta(hours=4))

# Keep BLE connection alive for this long after last operation. After a read or a changed setting, a profile's
# "quiet_disconnect" lets go sooner: once the lock has sent nothing for that many seconds (0.4.25). An open link
# costs the lock's battery, and the minute was about five sixths of every read. A DL026HA sends its report about 1 s
# after the login and twice more, 3.6 s apart, so it is done 5 s after the last. An unlock keeps the minute, in which
# the door locking itself is heard. The padlocks have none: one may ignore a login for five minutes after its last,
# so a press just after a read needs the link that is still up.
IDLE_DISCONNECT_SECONDS = 60

# The longest an unlock waits for a padlock to finish what it sends after a login (0.4.7).
SETTLE_LONGEST_SECONDS = 6.0

# Cooldown: don't retry connection if last failure was within this window
CONNECT_COOLDOWN_SECONDS = 600  # 10 minutes
# "No failed login yet" for _last_connect_failure. time.monotonic() counts from the host's boot, so 0.0 is
# not "long ago": up to 0.4.17 a host up for less than the cooldown skipped every read.
NEVER_FAILED = float("-inf")

# A Bluetooth unlock in a padlock's log is put down to an Unlock pressed in Home Assistant when it
# is logged up to this long after the press (or a little before, for clock drift).
UNLOCK_MATCH_BEFORE = 30.0
UNLOCK_MATCH_AFTER = 180.0


class LockResting(UpdateFailed):
    """A background read that went unanswered inside the lock's rest after a login, which is no sign of trouble."""


class OutOfTime(Exception):
    """An unlock's time limit was reached before its command could be sent. Never leaves this module."""


# What a press that opened nothing says, by how many unlock commands it got to send.
NOT_OPENED = (
    "{name} wasn't unlocked: the time limit was up before the command could be sent",
    "{name} didn't report opening after one unlock command, and the time limit is up",
    "{name} didn't report opening after two unlock commands",
)


class TuyaBLELockCoordinator(DataUpdateCoordinator):
    def __init__(
        self,
        hass: HomeAssistant,
        entry: ConfigEntry,
        mac: str,
        device_name: str,
        device_data: dict,
        ble_device,
        session,
        profile: dict,
        silent: SilentLocks,
    ):
        super().__init__(
            hass,
            _LOGGER,
            name=f"Tuya BLE Lock {device_name}",
            update_interval=POLL_INTERVAL,
        )
        self._entry = entry
        self._mac = mac
        self._device_name = device_name
        self._device_data = device_data
        self._session = session
        self._ble_device = ble_device
        self._op_lock = asyncio.Lock()
        self._profile = profile
        self._idle_timer: asyncio.TimerHandle | None = None
        self._link_until = 0.0  # hass.loop.time()
        self._listener_task: asyncio.Task | None = None
        self._persistent_connection: bool = False
        self._keepalive_task: asyncio.Task | None = None
        self._last_connect_failure: float = NEVER_FAILED  # monotonic timestamp
        self._stopping: bool = False
        self._warned_default_code: bool = False
        # When the lock itself last reported its battery (time.time()), if ever.
        self.battery_reported_at: float | None = None
        # The session login each data point was last reported in (0.4.17), so a decision can rest on
        # what the lock said on this connection rather than on a value from an earlier one.
        self._dp_login: dict[int, int] = {}
        # When the lock last raised the alarm its profile names as "battery low" (entities.battery_low,
        # 0.4.13): the door locks send no battery percentage on their own (2026-11-28), but an alarm
        # rides along with the next login.
        self.battery_low_at: float | None = None
        self._record_answer_task: asyncio.Task | None = None
        # The latest unlock or alarm the lock reported (profile "activity"), and the
        # events already taken: a padlock may hand over the same log at each login.
        self.last_activity: dict | None = None
        self._activity_seen: deque = deque(maxlen=64)
        self._activity_floor: float = 0.0
        # Who pressed Unlock in Home Assistant, and when (time.time(), name or ""): the padlock's
        # own log says only "Bluetooth, member 6" for it, so its entry is matched to the press.
        self._unlocked_by: deque = deque(maxlen=16)
        # Cancels the next status read after an unlock (profile "recheck_after_unlock").
        self._recheck_cancel = None
        # Reading a padlock when its advert asks for a connection (profile "read_on_request").
        self._asking: bool | None = None
        # The logins that have failed since it last began to ask, or since it last answered.
        self._failed_since_asked = 0
        self._request_read: asyncio.Task | None = None
        self._request_read_at: float | None = None
        self.request_reads = 0
        # Whether the lock's advert last said it is paired (0.4.24). None until one can say.
        self.says_paired: bool | None = None
        # Copies of its advert from before this count for nothing: a lock just paired here was heard unpaired till then.
        self._loaded_at = bluetooth.MONOTONIC_TIME()
        # The startup read, held until a proxy that can connect hears the lock.
        self._read_when_heard = False
        # True while a Refresh press runs: _async_update_data then waits out a lock's login rest.
        self._manual_refresh = False
        # The next _async_update_data is the startup read, which makes one attempt.
        self._startup_read = False

        # Listen for HA shutdown to cancel background tasks
        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, self._on_ha_stop)

        # Build state dict from profile's state_map
        self.state: dict[str, Any] = {}
        for dp_str, mapping in profile.get("state_map", {}).items():
            key = mapping.get("key", "")
            if key and key != "_ignore" and key not in self.state:
                self.state[key] = None

        # Register push callback so DP reports update state in real-time
        self._session.set_dp_report_callback(self._process_dp_reports)
        # How the logins go, whoever asked for them (0.4.22).
        self.silence = Silence(hass, entry, mac, device_name, silent)
        self._session.set_login_callback(self._login_ended)

    @callback
    def _login_ended(self, failure: LoginFailure | None) -> None:
        """Start the pause after a failed login, or end it: a lock that answers needs none."""
        if self._stopping:
            return  # cut off from this side
        self._last_connect_failure = NEVER_FAILED if failure is None else time.monotonic()
        if failure is None:
            self.says_paired = True  # it took this lock's keys, whatever an old copy of its advert says
        else:
            # Home Assistant skips repeats of an advert, so one that hasn't changed since loading was never passed on.
            self._note_pairing()
        self.silence.async_login_ended(failure)
        self.update_interval = POLL_INTERVAL
        if failure is None:
            self._failed_since_asked = 0
        elif self._asking:
            if self._failed_since_asked < len(REQUEST_RETRIES):
                self.update_interval = REQUEST_RETRIES[self._failed_since_asked]
            self._failed_since_asked += 1

    def _why(self) -> str:
        """How the last login failed, for the screen, the log and the diagnostics."""
        return describe(self._device_name, self._session.login_failure, self.silence.unpaired)

    @property
    def mac(self) -> str:
        return self._mac

    @property
    def device_name(self) -> str:
        return self._device_name

    @property
    def device_data(self) -> dict:
        return self._device_data

    @property
    def profile(self) -> dict:
        return self._profile

    def _process_dp_reports(self, dps: list[dict]) -> None:
        """Update state from DP reports using profile's state_map."""
        _LOGGER.debug("Processing %d DPs: %s", len(dps),
                        [(dp["id"], _redact(dp["raw"]) if dp["id"] in SENSITIVE_DPS
                          else dp["raw"].hex()) for dp in dps])
        state_map = self._profile.get("state_map", {})
        changed = False
        for dp in dps:
            self._dp_login[dp["id"]] = getattr(self._session, "login_count", 0)
            if self._note_activity(dp):
                changed = True
            if dp["id"] in BATTERY_DPS:
                self.battery_reported_at = time.time()
                changed = True
            if (dp["id"] == DP_RECORD and len(dp["raw"]) >= 3 and dp["raw"][2] == 0x01
                    and self._record_ack_enabled()):
                # The lock says it holds records and asks to be answered.
                self._schedule_record_answer(dp["raw"][:2])
            dp_id_str = str(dp["id"])
            mapping = state_map.get(dp_id_str)
            if not mapping:
                continue
            key = mapping.get("key", "")
            parse_type = mapping.get("parse", "raw_byte")
            if not key or key == "_ignore" or parse_type == "ignore":
                continue
            new_val = parse_dp_value(dp["raw"], parse_type)
            if self.state.get(key) != new_val:
                self.state[key] = new_val
                changed = True
        if changed:
            self.async_set_updated_data(self.state)

    def _note_activity(self, dp: dict) -> bool:
        """Record an unlock or alarm the profile names, once, and fire an event for it.

        A report that carries the lock's own time (a padlock's event log) is taken once per
        (data point, value, time), and never if older than the last one Home Assistant kept
        across a restart. A report with no time is something happening now.
        """
        cfg = self._profile.get("activity", {}).get(str(dp["id"]))
        if not cfg:
            return False
        value = parse_dp_value(dp["raw"], cfg.get("parse", "int"))
        stamp = dp.get("time")
        if stamp is not None:
            key = (dp["id"], value, stamp)
            if stamp < self._activity_floor or key in self._activity_seen:
                return False
            self._activity_seen.append(key)
        names = cfg.get("names") or []
        name = names[value] if isinstance(value, int) and 0 <= value < len(names) else None
        method = cfg.get("method", f"dp_{dp['id']}")
        activity = {
            "dp": dp["id"],
            "method": method,
            "value": value,
            "label": cfg.get("label", "{method} {value}").format(
                method=method, value=value, name=name if name is not None else value),
            "at": float(stamp) if stamp is not None else time.time(),
            "from_log": stamp is not None,
        }
        if name is not None:
            activity["name"] = name
        low_alarm = self._profile.get("entities", {}).get("battery_low", {}).get("alarm")
        if method == "alarm" and low_alarm and name == low_alarm:
            if self.battery_low_at is None or activity["at"] > self.battery_low_at:
                self.battery_low_at = activity["at"]
        if method == "bluetooth":
            who = self._pressed_by(activity["at"])
            if who is not None:
                activity["who"] = who
                activity["by"] = "home_assistant"
        activity["label"] = self.describe_activity(activity)
        if self.last_activity is None or activity["at"] >= self.last_activity["at"]:
            self.last_activity = activity
        event = dict(activity, address=self._mac, lock=self._device_name,
                     at=dt_util.utc_from_timestamp(activity["at"]).isoformat())
        self.hass.bus.async_fire(f"{DOMAIN}_activity", event)
        return True

    def note_unlock_by(self, who: str) -> None:
        """Remember who pressed Unlock in Home Assistant ("" for an automation), for the lock's log."""
        self._unlocked_by.append((time.time(), who))

    def _pressed_by(self, at: float) -> str | None:
        """Who pressed Unlock here, if a press came shortly before the lock logged an unlock at `at`.

        The padlock asks Home Assistant the time at each login, so its clock and ours agree. A press
        can take a minute or so to reach a padlock that has to be woken, so the window is generous.
        """
        for pressed, who in reversed(self._unlocked_by):
            if pressed - UNLOCK_MATCH_BEFORE <= at <= pressed + UNLOCK_MATCH_AFTER:
                return who
        return None

    def describe_activity(self, activity: dict) -> str:
        """Who and what opened it: "Alex Right thumb (fingerprint 60)", "Alex, from Home Assistant".

        Read each time, so a fingerprint named after it was used is shown by its name.
        """
        from .fingerprints import name_for

        method, value = activity.get("method"), activity.get("value")
        if method == "fingerprint":
            name = name_for(self.hass, self._mac, value)
            return f"{name} (fingerprint {value})" if name else f"Fingerprint {value}"
        if method == "bluetooth" and activity.get("by") == "home_assistant":
            who = activity.get("who")
            return f"{who}, from Home Assistant" if who else "From Home Assistant"
        if method == "alarm" and activity.get("name"):
            return "Alarm: " + str(activity["name"]).replace("_", " ")
        return str(activity.get("label") or f"{method} {value}")

    def restore_activity(self, activity: dict) -> None:
        """Take the last activity kept across a restart, so a replayed log isn't news again."""
        self.last_activity = activity
        self._activity_floor = activity["at"]
        if activity.get("from_log"):
            self._activity_seen.append((activity["dp"], activity["value"], activity["at"]))

    def _reset_idle_timer(self, quiet: float | None = None) -> None:
        """Reset the idle disconnect timer. Call after every operation.

        With `quiet`, the link goes once the lock has sent nothing for that long, or after the full time.
        """
        if self._idle_timer is not None:
            self._idle_timer.cancel()
            self._idle_timer = None
        if not self._persistent_connection:
            self._link_until = self.hass.loop.time() + IDLE_DISCONNECT_SECONDS
            self._start_idle_timer(quiet)
        # Start background listener if not already running
        self._start_listener()

    def _start_idle_timer(self, quiet: float | None) -> None:
        """Set the timer for when the link may go."""
        left = self._link_until - self.hass.loop.time()
        if quiet is not None:
            left = min(left, quiet - self._session.quiet_for())
        self._idle_timer = self.hass.loop.call_later(
            max(0.0, left), lambda: asyncio.ensure_future(self._idle_disconnect(quiet))
        )

    def _let_go_when_quiet(self) -> None:
        """After a read or a changed setting: nothing more is expected of the lock (0.4.25)."""
        self._reset_idle_timer(self._profile.get("quiet_disconnect"))

    def _start_listener(self) -> None:
        """Start background task that processes incoming BLE notifications."""
        if self._listener_task and not self._listener_task.done():
            return
        # A background task: it lives as long as the connection, and Home
        # Assistant must not wait for it when stopping or reloading.
        self._listener_task = self._entry.async_create_background_task(
            self.hass, self._notification_listener(),
            f"tuya_ble_lock_listener_{self._mac}",
        )

    async def _notification_listener(self) -> None:
        """Periodically drain notification buffer while BLE is connected.

        This catches unsolicited DP pushes (auto-lock motor_state, physical
        lock/unlock events, etc.) that arrive between explicit operations.
        """
        _LOGGER.debug("Notification listener started")
        try:
            while self._session.is_connected:
                await asyncio.sleep(2.0)
                if not self._session.is_connected:
                    break
                # Only drain if no operation is in progress (don't steal their data)
                if self._op_lock.locked():
                    continue
                if self._session._notif_buf:
                    async with self._session._lock:
                        raw = list(self._session._notif_buf)
                        self._session._notif_buf.clear()
                    if raw:
                        frames = self._session._parse(raw)
                        if frames:
                            _LOGGER.debug("Listener: %d frames from %d notifications",
                                            len(frames), len(raw))
                            await self._session._handle_time_requests(frames)
                            self._session._dispatch_dp_reports(frames)
        except Exception as exc:
            _LOGGER.debug("Notification listener error: %s", exc)
        _LOGGER.debug("Notification listener stopped")

    async def _idle_disconnect(self, quiet: float | None = None) -> None:
        """Disconnect after idle timeout, or wait on if the lock has sent something since the timer was set."""
        self._idle_timer = None
        if self._persistent_connection:
            return  # persistent mode — don't disconnect
        if self._op_lock.locked():
            # A command or refresh is in flight (seen 2026-11-11: the old timer fired
            # mid-refresh). It resets the timer itself when it finishes.
            return
        if self._session.is_connected:
            if quiet is not None and self._session.quiet_for() < quiet and self.hass.loop.time() < self._link_until:
                self._start_idle_timer(quiet)
                return
            _LOGGER.debug("%s: nothing more to do, disconnecting BLE", self._mac)
            await self._session.async_disconnect()
        # Listener will exit on its own when is_connected becomes False

    @property
    def persistent_connection(self) -> bool:
        return self._persistent_connection

    # ---- reloads ----
    #
    # Adding or deleting one lock reloads them all, and up to 0.4.24 every lock was then read. Now a lock whose last
    # login is recent and left nothing open isn't: the reload hands over what it said. A restart of Home Assistant
    # still reads every lock, because nobody was listening while it was down.

    @callback
    def async_hand_over(self) -> dict[str, Any] | None:
        """What the next coordinator for this lock needs to go on without a read, or None if it should read."""
        since = self._session.since_login()
        if (since is None or not self.last_update_success or self.silence.since is not None or self._asking
                or self._op_lock.locked() or self._recheck_cancel is not None or self._read_when_heard):
            return None
        return {
            "record": dict(self._device_data),
            "login_at": time.time() - since,
            "state": dict(self.state),
            "battery_reported_at": self.battery_reported_at,
            "battery_low_at": self.battery_low_at,
        }

    @callback
    def async_take_over(self, kept: dict[str, Any] | None) -> bool:
        """Go on from what the coordinator before the reload knew. False: read the lock."""
        if kept is None or kept["record"] != self._device_data:
            return False
        since = max(0.0, time.time() - kept["login_at"])
        if since >= POLL_INTERVAL.total_seconds():
            return False
        self.state.update(kept["state"])
        self.battery_reported_at = kept["battery_reported_at"]
        self.battery_low_at = kept["battery_low_at"]
        self._session.resume_after(since)
        self.update_interval = POLL_INTERVAL - timedelta(seconds=since)
        return True

    # ---- reading a padlock again after an unlock ----
    #
    # A padlock locks when its shackle is pushed shut, and it doesn't report that: a DL101HA read
    # unlocked for minutes after it was shut, until a refresh read data point 47 as locked. With a 12-hour poll it would read unlocked until then. So after an unlock,
    # read it again after each delay in the profile's "recheck_after_unlock" until it reads locked.

    def _recheck_delays(self) -> list[float]:
        lock_cfg = self._profile.get("entities", {}).get("lock", {})
        return [float(s) for s in lock_cfg.get("recheck_after_unlock") or []]

    def _reports_locked(self) -> bool | None:
        """True or False from the lock's own state report, None if it hasn't sent one."""
        state_cfg = self._profile.get("entities", {}).get("lock", {}).get("state") or {}
        value = self.state.get(state_cfg.get("key", ""))
        if value is None:
            return None
        return value != state_cfg.get("unlocked_value", True)

    def cancel_recheck(self) -> None:
        if self._recheck_cancel is not None:
            self._recheck_cancel()
            self._recheck_cancel = None

    def _schedule_recheck(self, step: int = 0) -> None:
        self.cancel_recheck()
        delays = self._recheck_delays()
        if self._stopping or step >= len(delays) or self._reports_locked():
            return

        @callback
        def fire(_now) -> None:
            self._recheck_cancel = None
            self.hass.async_create_task(self._async_recheck(step))

        self._recheck_cancel = async_call_later(self.hass, delays[step], fire)

    async def _async_recheck(self, step: int) -> None:
        if self._stopping or self._reports_locked():
            return
        _LOGGER.debug("Reading %s again after an unlock (%d of %d)", self._mac, step + 1, len(self._recheck_delays()))
        await self.async_refresh()
        self._schedule_recheck(step + 1)

    @callback
    def async_on_advert(self, service_info: Any) -> None:
        """An advert Home Assistant passed on for this lock (it skips repeats of the same content)."""
        self._note_pairing(service_info)
        if self._read_when_heard and not self._stopping:
            # The startup read found no proxy able to connect; one has heard the lock now.
            self._read_when_heard = False
            self._note_request(service_info)
            self._entry.async_create_background_task(
                self.hass, self.async_one_shot_status(), f"{DOMAIN}_status_{self._mac}"
            )
            return
        if self._note_request(service_info):
            self._read_on_request()

    @callback
    def _note_pairing(self, service_info: Any = None) -> None:
        """Take from an advert, or from what the proxies hold, whether the lock still says it is paired."""
        def read(advert: Any) -> bool | None:
            return says_paired(advert, self._device_data)

        paired = None if service_info is None else read(service_info)
        if service_info is not None and paired is None:
            return
        if service_info is None or paired is not self.says_paired:
            nearest = self._nearest_says(read, self._loaded_at)
            paired = paired if nearest is None else nearest
        if paired is not None:
            self.says_paired = paired
            self.silence.async_paired(paired)

    def _note_request(self, service_info: Any) -> bool:
        """Take the request flag from an advert; True when it has just gone up (or is up when first seen)."""
        if not self._profile.get("read_on_request"):
            return False
        asking = request_flag(service_info)
        if asking is None:
            return False  # a padlock seen by a passive scanner: its flag is in the scan response, never asked for
        if asking and self._asking is not True:
            nearest = self._nearest_says(request_flag)
            if nearest is not None:
                asking = nearest
        before, self._asking = self._asking, asking
        if not asking or before is True:
            return False
        self._failed_since_asked = 0
        return True

    def _nearest_says(self, read: Callable[[Any], bool | None], after: float = float("-inf")) -> bool | None:
        """A flag as the strongest proxy that heard the lock lately, and since `after`, has it (None if none can say)."""
        try:
            devices = bluetooth.async_scanner_devices_by_address(self.hass, self._mac, connectable=False)
        except Exception:  # noqa: BLE001 - Bluetooth not set up: go by the advert alone
            return None
        now = bluetooth.MONOTONIC_TIME()
        best: tuple[int, int] | None = None
        for device in devices:
            flag = read(device.advertisement)
            if flag is None:
                continue
            heard = (getattr(device.scanner, "discovered_device_timestamps", None) or {}).get(self._mac)
            if heard is not None and (now - heard > NEAREST_FRESH_SECONDS or heard < after):
                continue
            rssi = getattr(device.advertisement, "rssi", None)
            if rssi is None:
                continue
            if best is None or rssi > best[0]:
                best = (rssi, flag)
        return None if best is None else best[1]

    @callback
    def _read_on_request(self) -> None:
        desk = getattr(self, "fingerprint_desk", None)
        now = time.monotonic()
        if (self._stopping or self._persistent_connection or self._op_lock.locked()
                or self._session.is_connected or self._request_read is not None
                or (desk is not None and desk.busy)
                or (self._request_read_at is not None and now - self._request_read_at < REQUEST_READ_GAP_SECONDS)):
            # Whatever holds the padlock logs in anyway, and a login clears the request.
            return
        self._request_read_at = now
        _LOGGER.debug("%s asks for a connection: reading it", self._mac)
        self._request_read = self._entry.async_create_background_task(
            self.hass, self._async_request_read(), f"{DOMAIN}_request_read_{self._mac}"
        )

    async def _async_request_read(self) -> None:
        try:
            self.request_reads += 1
            self._last_connect_failure = NEVER_FAILED  # it is advertising now, whatever failed before
            await self.async_refresh()
        finally:
            self._request_read = None

    async def _on_ha_stop(self, event) -> None:
        """Cancel background tasks on HA shutdown."""
        self._stopping = True
        self.cancel_recheck()
        self._persistent_connection = False
        if self._keepalive_task and not self._keepalive_task.done():
            self._keepalive_task.cancel()
        if self._idle_timer is not None:
            self._idle_timer.cancel()

    async def async_set_persistent_connection(self, enabled: bool) -> None:
        """Enable or disable persistent BLE connection."""
        self._persistent_connection = enabled
        if enabled:
            # Cancel any pending idle disconnect
            if self._idle_timer is not None:
                self._idle_timer.cancel()
                self._idle_timer = None
            # Start keepalive loop
            self._start_keepalive()
        else:
            # Stop keepalive loop
            if self._keepalive_task and not self._keepalive_task.done():
                self._keepalive_task.cancel()
                self._keepalive_task = None
            # If connected, start idle timer so it disconnects normally
            if self._session.is_connected:
                self._reset_idle_timer()

    def _start_keepalive(self) -> None:
        """Start the keepalive loop that reconnects when BLE drops."""
        if self._keepalive_task and not self._keepalive_task.done():
            return
        # Use background task so it doesn't block HA startup
        self._keepalive_task = self._entry.async_create_background_task(
            self.hass, self._keepalive_loop(),
            f"tuya_ble_lock_keepalive_{self._mac}",
        )

    async def _keepalive_loop(self) -> None:
        """Periodically check connection and reconnect if needed."""
        backoff = 60
        # Stagger startup: wait a random 10-60s before first attempt
        await asyncio.sleep(random.uniform(10, 60))
        _LOGGER.debug("Persistent connection keepalive started for %s", self._mac)
        try:
            while self._persistent_connection and not self._stopping:
                if not self._session.is_connected:
                    _LOGGER.debug("Persistent connection: reconnecting %s...", self._mac)
                    async with self._op_lock:
                        try:
                            await self._async_ensure_connected(background=True)
                            await self._fetch_status()
                            self._start_listener()
                            backoff = 60  # reset on success
                        except Exception as exc:
                            _LOGGER.debug("Persistent reconnect failed for %s: %s", self._mac, exc)
                            backoff = min(backoff * 2, 600)  # max 10min
                # Add jitter to prevent thundering herd with multiple devices
                jitter = random.uniform(0.8, 1.2)
                await asyncio.sleep(backoff * jitter)
        except asyncio.CancelledError:
            pass
        _LOGGER.debug("Persistent connection keepalive stopped for %s", self._mac)

    def _record_ack_enabled(self) -> bool:
        return bool(self._profile.get("entities", {}).get("battery_sensor", {}).get("record_ack"))

    def _record_ack_payload(self, peripheral: bytes | None = None) -> bytes | None:
        """The app's answer to data point 69 (record).

        ff ff, this lock's member slot (2), the check code set on it (8), then 00: what the
        Smart Life app sent a DL026HA on opening its page (seen in an HCI snoop),
        after which the lock reported its data points, battery among them. It is an unlock
        command's prefix with its two halves the other way round; until 0.4.14 this integration sent
        the unlock order (slot, ff ff) and the lock reported nothing. When the lock names a
        peripheral id in its own data point 69, that id takes the slot's place.
        """
        prefix, code = self._unlock_credentials()
        if (prefix, code) == (DEFAULT_UNLOCK_PREFIX, DEFAULT_CHECK_CODE):
            return None
        slot = peripheral if peripheral and len(peripheral) == 2 else prefix[:2]
        return b"\xff\xff" + slot + code + b"\x00"

    async def _send_record_ack(self, peripheral: bytes | None = None) -> bool:
        payload = self._record_ack_payload(peripheral)
        if payload is None:
            return False
        try:
            await self._session.async_send_dp_fire_and_forget(DP_RECORD, 0, payload)
            _LOGGER.debug("Answered record (DP %d) for %s", DP_RECORD, self._mac)
            return True
        except Exception as exc:  # noqa: BLE001 - a refresh must not fail for this
            _LOGGER.debug("Record answer to %s failed: %s", self._mac, exc)
            return False

    def _schedule_record_answer(self, peripheral: bytes) -> None:
        if self._record_answer_task and not self._record_answer_task.done():
            return
        self._record_answer_task = self.hass.async_create_background_task(
            self._send_record_ack(peripheral), f"tuya_ble_lock_record_{self._mac}"
        )

    async def _fetch_status(self, collect_timeout: float = 3.0) -> None:
        """Collect DP reports from the lock. Call while connected.

        CMD_DEVICE_STATUS returns 0 DPs on tested firmwares, so we rely on:
        - Battery trigger DP for devices that need it (SYD8811: DP 69 → DP 520)
        - Passive collect for auto-pushed DPs (H8 Pro pushes DP 8 after commands)
        - State restoration (RestoreEntity) for settings between restarts
        """
        battery_cfg = self._profile.get("entities", {}).get("battery_sensor")
        if battery_cfg:
            trigger_dp = battery_cfg.get("trigger_dp")
            trigger_hex = battery_cfg.get("trigger_payload")
            try:
                if trigger_dp and trigger_hex:
                    trigger_payload = bytes.fromhex(trigger_hex)
                    await self._session.async_send_dp_raw(trigger_dp, trigger_payload)
                # Collect any pushed DPs (triggered or auto-pushed after commands)
                extra = await self._session._collect(timeout=collect_timeout)
                _LOGGER.debug("Status collect: %d frames", len(extra))
                self._session._dispatch_dp_reports(extra)
            except Exception as exc:
                _LOGGER.warning("Status fetch failed: %s", exc)

    async def async_one_shot_status(self) -> None:
        """Single-attempt status fetch at startup. No retries.

        After a restart the Bluetooth proxies connect after this integration loads, so no proxy that can
        connect has heard the lock yet and the attempt failed, leaving the padlock's state unknown until the
        12-hour poll. Such a lock is read when a proxy first hears it (async_on_advert).
        """
        if bluetooth.async_ble_device_from_address(self.hass, self._mac, connectable=True) is None:
            _LOGGER.debug("One-shot status: no proxy has heard %s yet; reading it when one does", self._mac)
            self._read_when_heard = True
            return
        self._startup_read = True
        await self.async_refresh()

    async def _async_update_data(self) -> dict[str, Any]:
        """Connect to the lock and refresh all status DPs.

        Raises UpdateFailed when the lock can't be read, so that Home Assistant knows (0.4.22). Up to 0.4.21 a
        failure was logged at debug and passed off as a good read.
        """
        startup, self._startup_read = self._startup_read, False
        # A poll, a read after an unlock or on request is background; a Refresh press isn't.
        background = not self._manual_refresh
        # Skip if we recently failed — don't spam BLE on every 12h poll
        since_fail = time.monotonic() - self._last_connect_failure
        if not startup and not self._session.is_connected and since_fail < CONNECT_COOLDOWN_SECONDS:
            _LOGGER.debug(
                "Poll: skipping %s, last connect failed %ds ago (cooldown %ds)",
                self._mac, int(since_fail), CONNECT_COOLDOWN_SECONDS,
            )
            raise UpdateFailed(self._why())
        async with self._op_lock:
            try:
                if self._idle_timer is not None:
                    self._idle_timer.cancel()
                    self._idle_timer = None
                if self._session.is_connected and not startup:
                    # The DL026HA reports its data points once, right after the pair
                    # message. A refresh on a session that is already up collects
                    # nothing (seen 2026-11-10), so log in afresh.
                    await self._session.async_disconnect()
                await self._async_ensure_connected(background=background, patient=not background, once=startup)
                # Only a refresh asks for records, never a lock command: an answer the
                # lock doesn't like must not get in the way of opening a door.
                asked = self._record_ack_enabled() and await self._send_record_ack()
                await self._fetch_status(collect_timeout=6.0 if asked else 3.0)
                if self._profile.get("entities", {}).get("battery_sensor", {}).get("query_status"):
                    # The DL026HA leaves battery (DP 8) out of its login report. Ask for it.
                    try:
                        # The session hands every report to _process_dp_reports itself; taking
                        # them again here would fire a live unlock's event twice.
                        dps = await self._session.async_query_status()
                        _LOGGER.debug("Status query: %d DPs: %s", len(dps), [d["id"] for d in dps])
                    except Exception as exc:
                        _LOGGER.debug("Status query failed for %s: %s", self._mac, exc)
                self._let_go_when_quiet()
            except LockResting:
                if self._asking:
                    # It still has something to hand over, and its flag staying up is no new request, so up to 0.4.21
                    # this waited for the 12-hour poll. Read it once its rest is over.
                    self.update_interval = timedelta(seconds=self._session.login_rest_left() + 5)
                if not self.last_update_success:
                    raise
                # Nothing is known to be wrong, so nothing else changes.
            except Exception:
                await self._session.async_disconnect()  # no idle timer is running to drop the link
                raise
        return self.state

    async def async_manual_refresh(self) -> None:
        """A Refresh press (0.4.8): it always tries, and fails on screen when the lock didn't answer.

        The 10-minute pause after a failed login is for the 12-hour poll. Inside it a press did nothing
        and said nothing.
        """
        self._last_connect_failure = NEVER_FAILED
        self._manual_refresh = True
        try:
            await self.async_refresh()
        finally:
            self._manual_refresh = False
        if not self.last_update_success:
            raise HomeAssistantError(self._why())

    async def _async_ensure_connected(
        self, background: bool = False, patient: bool = False, once: bool = False, give_up_at: float | None = None
    ) -> None:
        """Log in if the link is down; UpdateFailed if the lock doesn't answer.

        0.4.9, for a lock whose profile sets login_rest. A DL101HA on firmware 2.1, 31 login attempts over
        an hour through one proxy: inside about five minutes of its last login it ignored 18 of 20, and
        after that it answered 9 of 10. One on firmware 2.8 answered every time.
        Inside that rest a background read makes one attempt, and a failure there doesn't start the 10-minute
        pause, so the reads booked after it still run. A press (patient) that isn't answered waits the
        rest out and tries once more, rather than failing while the lock still can't answer.
        The startup read makes one attempt whether or not the lock is resting (once).
        A press with a time limit (give_up_at) starts no login after it, and doesn't wait for a rest that outlasts it.
        """
        if self._session.is_connected:
            return
        self._check_time_left(give_up_at)
        resting = background and self._session.login_rest_left() > 0
        if resting or once:
            if await self._async_try_login(once=True):
                return
            if not resting:
                raise UpdateFailed(self._why())
            _LOGGER.debug(
                "%s didn't answer inside its rest after a login (%.0f s left); no pause",
                self._mac, self._session.login_rest_left(),
            )
            raise LockResting(self._why())
        if await self._async_try_login(give_up_at=give_up_at):
            return
        if patient:
            left = self._session.login_rest_left()
            if left > 0 and (give_up_at is None or time.monotonic() + left < give_up_at):
                _LOGGER.info(
                    "%s didn't answer; it can ignore a login for a while after its last one. "
                    "Trying again in %.0f s", self._device_name, left,
                )
                await self._session.async_wait_out_login_rest()
                self._check_time_left(give_up_at)
                if await self._async_try_login(give_up_at=give_up_at):
                    return
        raise UpdateFailed(self._why())

    async def _async_try_login(self, once: bool = False, give_up_at: float | None = None) -> bool:
        """Log in; False if the lock didn't answer. One that answered and then broke off fails right away."""
        try:
            return await (
                self._session.async_connect_single_attempt() if once else self._session.async_connect(give_up_at)
            )
        except (BleakError, OSError) as exc:  # a timeout and a lost connection are OSErrors
            _LOGGER.debug("Login to %s broke off: %s: %s", self._mac, type(exc).__name__, exc)
            raise UpdateFailed(self._why()) from exc

    def _unlock_credentials(self) -> tuple[bytes, bytes]:
        """(4-byte prefix, 8-byte check code) for this lock's unlock command."""
        try:
            prefix = bytes.fromhex(self._device_data.get("unlock_prefix", ""))
            code = bytes.fromhex(self._device_data.get("check_code", ""))
        except ValueError:
            prefix = code = b""
        if len(prefix) == 4 and len(code) == 8:
            return prefix, code
        if not self._warned_default_code:
            self._warned_default_code = True
            _LOGGER.warning(
                "%s has no stored check code; sending the default, which a lock "
                "that validates it will refuse", self._mac,
            )
        return DEFAULT_UNLOCK_PREFIX, DEFAULT_CHECK_CODE

    def _build_unlock_payload(self, action_unlock: bool) -> bytes:
        """Build unlock/lock DP RAW payload.

        Format (19 bytes, standard Tuya BLE lock):
          [2B]          central id, the app's member slot on this lock
          [ff ff]       peripheral id
          [8B ASCII]    check code the app set on the lock (check_code_set)
          [01/00]       action: 01=unlock, 00=lock
          [4B BE]       Unix timestamp
          [00 00]       padding

        The first twelve bytes differ per lock and come from the device record.
        """
        prefix, code = self._unlock_credentials()
        payload = prefix + code
        payload += bytes([0x01 if action_unlock else 0x00])
        payload += struct.pack(">I", int(time.time()))
        payload += b"\x00\x00"
        return payload

    def _confirm_seconds(self) -> float:
        """How long to listen for the lock's own report after a command."""
        lock_cfg = self._profile.get("entities", {}).get("lock", {})
        return float(lock_cfg.get("confirm_seconds", 3.0))

    def _get_unlock_dp(self) -> int:
        """Get the unlock DP ID from profile."""
        lock_cfg = self._profile.get("entities", {}).get("lock", {})
        return lock_cfg.get("unlock_dp", 71)

    def _bool_unlock(self) -> bool:
        """The profile's unlock is a plain Boolean data point (DL101HA padlock: DP 6 true)."""
        return self._profile.get("entities", {}).get("lock", {}).get("unlock_type") == "bool"

    async def async_lock(self) -> None:
        async with self._op_lock:
            await self._async_ensure_connected()
            unlock_dp = self._get_unlock_dp()
            payload = self._build_unlock_payload(action_unlock=False)
            _LOGGER.debug("Sending lock command (DP %d RAW, %d bytes): %s", unlock_dp, len(payload), _redact(payload))
            try:
                await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
            except Exception as exc:
                _LOGGER.warning("Lock command failed, reconnecting: %s", exc)
                self._session.is_connected = False
                await self._async_ensure_connected()
                payload = self._build_unlock_payload(action_unlock=False)
                await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
            await self._fetch_status(collect_timeout=self._confirm_seconds())
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_unlock(self, within: float | None = None) -> None:
        """Unlock. With within, no unlock command is sent more than that many seconds after this call (0.4.23)."""
        if self._bool_unlock():
            await self._async_bool_unlock(within)
            return
        if within is not None:
            raise HomeAssistantError(f"{self._device_name} can't be unlocked with a time limit")
        async with self._op_lock:
            await self._async_ensure_connected()
            if self._held_open():
                _LOGGER.debug("%s: passage mode holds it open (reported on this login); no unlock sent", self._mac)
                self._reset_idle_timer()
                return
            unlock_dp = self._get_unlock_dp()
            payload = self._build_unlock_payload(action_unlock=True)
            _LOGGER.debug("Sending unlock command (DP %d RAW, %d bytes): %s", unlock_dp, len(payload), _redact(payload))
            try:
                await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
            except Exception as exc:
                _LOGGER.warning("Unlock command failed, reconnecting: %s", exc)
                self._session.is_connected = False
                await self._async_ensure_connected()
                payload = self._build_unlock_payload(action_unlock=True)
                await self._session.async_send_dp_fire_and_forget(unlock_dp, 0, payload)
            await self._fetch_status(collect_timeout=self._confirm_seconds())
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    def _held_open(self) -> bool:
        """Is the door held open by passage mode, by the lock's own report on this login? (0.4.17)

        A DL026HA ends passage mode on any data point 71 message and locks: Unlock pressed on a door held
        open left it locked (33 went 01, 47 went 00), as a fingerprint does. So Unlock sends nothing then. Only a report from this
        login counts: passage mode ended at the door isn't heard until the next read, and an Unlock
        skipped on that stale value would leave a locked door shut.
        """
        pm_cfg = self._profile.get("entities", {}).get("passage_mode_switch")
        if not pm_cfg or self.state.get("auto_lock") is not False:
            return False
        login = getattr(self._session, "login_count", 0)
        return login > 0 and self._dp_login.get(int(pm_cfg["dp"])) == login

    def _unlock_confirmation(self) -> tuple[frozenset[int], float] | None:
        """(data points whose true reports an unlock, seconds before sending it again), if the profile asks."""
        lock_cfg = self._profile.get("entities", {}).get("lock", {})
        dps = lock_cfg.get("confirm_dps")
        if not dps:
            return None
        return frozenset(int(d) for d in dps), float(lock_cfg.get("resend_after", 15.0))

    @staticmethod
    def _check_time_left(give_up_at: float | None) -> None:
        if give_up_at is not None and time.monotonic() >= give_up_at:
            raise OutOfTime

    async def _async_connect_and_settle(self, give_up_at: float | None = None) -> None:
        """Log in if need be, then let the lock finish what it sends after a login (profile settle_seconds)."""
        fresh = not self._session.is_connected
        await self._async_ensure_connected(patient=True, give_up_at=give_up_at)
        settle = float(self._profile.get("entities", {}).get("lock", {}).get("settle_seconds", 0))
        if fresh and settle:
            await self._session.async_settle(settle, SETTLE_LONGEST_SECONDS)

    async def _async_send_bool_unlock(self, unlock_dp: int, give_up_at: float | None = None) -> None:
        self._check_time_left(give_up_at)
        _LOGGER.debug("Sending unlock command (DP %d Boolean true)", unlock_dp)
        try:
            await self._session.async_send_dp_fire_and_forget(unlock_dp, 1, b"\x01")
        except Exception as exc:
            _LOGGER.warning("Unlock command failed, reconnecting: %s", exc)
            self._session.is_connected = False
            await self._async_connect_and_settle(give_up_at)
            self._check_time_left(give_up_at)
            await self._session.async_send_dp_fire_and_forget(unlock_dp, 1, b"\x01")

    async def _async_bool_unlock(self, within: float | None = None) -> None:
        """Write true to the unlock data point. No check code: the session login is the proof.

        0.4.7, from a DL101HA: an unlock sent the moment the login ended was lost once (logged in, no
        report, the padlock stayed shut) and waited 10.6 s the next time,
        while the padlock replayed a stored event. So the unlock now waits for the padlock to go quiet,
        and if it reports no unlock in time it is sent once more, then the press fails on screen.

        0.4.23: a press can still send its command minutes later, because it waits out the lock's rest after a
        login. With a time limit (within, in seconds) neither command goes out after it, however late the login.
        """
        give_up_at = None if within is None else time.monotonic() + within  # waiting for _op_lock counts too
        unlock_dp = self._get_unlock_dp()
        confirm = self._unlock_confirmation()
        opened: bool | None = None
        commands, late = 0, False
        async with self._op_lock:
            try:
                await self._async_connect_and_settle(give_up_at)
                await self._async_send_bool_unlock(unlock_dp, give_up_at)
                commands = 1
                if confirm is None:
                    await self._fetch_status(collect_timeout=self._confirm_seconds())
                else:
                    dps, wait = confirm

                    def reports_unlock(dp: dict) -> bool:
                        # 47 (the motor) reads 01; 6 is echoed as 01 and a member byte.
                        return dp["id"] in dps and dp["raw"][:1] == b"\x01"

                    opened = await self._session.async_wait_for_report(reports_unlock, wait)
                    if not opened:
                        self._check_time_left(give_up_at)
                        _LOGGER.warning(
                            "%s reported no unlock %.0f s after the command; sending it again",
                            self._device_name, wait,
                        )
                        await self._async_connect_and_settle(give_up_at)
                        await self._async_send_bool_unlock(unlock_dp, give_up_at)
                        commands = 2
                        opened = await self._session.async_wait_for_report(reports_unlock, wait)
                        if not opened:
                            _LOGGER.warning("%s reported no unlock after a second command", self._device_name)
            except OutOfTime:
                late = True
            if late and not self._session.is_connected:
                # No login to pass on as a good read. A link whose command broke off is still open, though, and no
                # idle timer is running to drop it.
                await self._session.async_disconnect()
            else:
                self.async_set_updated_data(self.state)
                self._reset_idle_timer()
        if commands:
            self._schedule_recheck()
        if late or opened is False:
            raise HomeAssistantError(NOT_OPENED[commands].format(name=self._device_name))

    async def async_set_double_lock(self, enabled: bool) -> None:
        dl_cfg = self._profile.get("entities", {}).get("double_lock_switch")
        if not dl_cfg:
            _LOGGER.warning("Double lock not supported by this device profile")
            return
        dp = dl_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp_bool(dp, enabled)
            self.state["double_lock"] = enabled
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._reset_idle_timer()

    async def async_set_volume(self, volume: int) -> None:
        vol_cfg = self._profile.get("entities", {}).get("volume_select")
        if not vol_cfg:
            _LOGGER.warning("Volume control not supported by this device profile")
            return
        dp = vol_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp(dp, 4, bytes([volume]))  # type=4 (ENUM)
            self.state["volume"] = volume
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._let_go_when_quiet()

    async def async_set_passage_mode(self, passage_on: bool) -> None:
        """Toggle passage mode. Inverted from DP 33 (auto_lock).

        passage_on=True  → auto_lock=False → lock stays open
        passage_on=False → auto_lock=True  → lock auto-locks normally
        """
        pm_cfg = self._profile.get("entities", {}).get("passage_mode_switch")
        if not pm_cfg:
            _LOGGER.warning("Passage mode not supported by this device profile")
            return
        dp = pm_cfg["dp"]
        auto_lock_val = not passage_on
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp_bool(dp, auto_lock_val)
            self.state["auto_lock"] = auto_lock_val
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._let_go_when_quiet()

    async def async_set_auto_lock_time(self, seconds: int) -> None:
        alt_cfg = self._profile.get("entities", {}).get("auto_lock_time_number")
        if not alt_cfg:
            _LOGGER.warning("Auto-lock time not supported by this device profile")
            return
        dp = alt_cfg["dp"]
        async with self._op_lock:
            await self._async_ensure_connected()
            await self._session.async_send_dp(dp, 2, struct.pack(">I", seconds))  # type=2 (VALUE)
            self.state["auto_lock_time"] = seconds
            await self._fetch_status()
            self.async_set_updated_data(self.state)
            self._let_go_when_quiet()
