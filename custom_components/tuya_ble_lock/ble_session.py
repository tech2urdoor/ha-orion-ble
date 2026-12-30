"""BLE session management for Tuya BLE lock integration.

Adapted from lock_control.py LockSession + connect_and_setup().
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import re
import secrets
import struct
import time
from typing import Callable

from bleak import BleakClient
from bleak_retry_connector import BleakClientWithServiceCache, establish_connection
from homeassistant.components import bluetooth
from homeassistant.core import HomeAssistant
from homeassistant.util import dt as dt_util

from . import ble_protocol
from .ble_protocol import (
    parse_dp_report,
    parse_dp_report_v3,
    parse_dp_report_with_time,
    parse_frames,
    parse_v3_report,
    report_answer,
)
from .const import (
    WRITE_UUID,
    NOTIFY_UUID,
    CMD_DEVICE_INFO,
    CMD_PAIR,
    CMD_UNBIND,
    CMD_DP_WRITE_V3,
    CMD_DP_WRITE_V4,
    CMD_DEVICE_STATUS,
    CMD_TIME_V1,
    CMD_TIME_V2,
    CMD_RECV_DP,
    CMD_RECV_TIME_DP,
    CMD_RECV_SIGN_DP,
    CMD_RECV_SIGN_TIME_DP,
    CMD_DP_REPORT_V4,
    CMD_DP_REPORT_TIME_V4,
    SEC_NONE,
    SEC_AUTH_KEY,
    SEC_AUTH_SESSION,
    SEC_LOGIN_KEY,
    SEC_SESSION_KEY,
    SEC_LOGIN_KEY_V2,
    SEC_SESSION_KEY_V2,
)
from .unanswered import LoginFailure

_LOGGER = logging.getLogger(__name__)

# Data points whose payload carries a check code or a key: shown only as their outline.
_MASKED_DPS = frozenset({61, 70, 71, 73})
# A check code is 8 ASCII digits. Any run of six or more is masked in diagnostic output,
# except a 13-digit millisecond timestamp.
_DIGIT_RUN = re.compile(rb"[0-9]{6,}")


def mask_bytes(raw: bytes) -> str:
    """Hex of raw bytes with every run of ASCII digits that could be a check code blanked."""
    out, pos = [], 0
    for m in _DIGIT_RUN.finditer(raw):
        run = m.group()
        if len(run) == 13 and run[:1] == b"1":
            continue
        out.append(raw[pos : m.start()].hex())
        out.append("**" * len(run))
        pos = m.end()
    out.append(raw[pos:].hex())
    return "".join(out)


def mask_dp(dp_id: int, raw: bytes) -> str:
    """A data point's value for diagnostic output, with anything secret blanked."""
    if dp_id in _MASKED_DPS:
        if len(raw) < 12:
            return "**" * len(raw)
        return raw[:4].hex() + "**" * 8 + mask_bytes(raw[12:])
    return mask_bytes(raw)


# Protocol 3 reports, plain and with a time or sequence number.
# Device info answer, byte 4 (Tuya's SDK): 0x02 advanced encryption, 0x08 auth on connect, 0x10 beacon key.
DEVICE_INFO_BEACON_KEY = 0x10
_V3_REPORTS = frozenset({CMD_RECV_DP, CMD_RECV_TIME_DP, CMD_RECV_SIGN_DP, CMD_RECV_SIGN_TIME_DP})


def _has_device_info(frames: list[dict]) -> bool:
    return any(f["cmd"] == CMD_DEVICE_INFO and len(f["data"]) >= 12 for f in frames)


def _tz_hundredths(now) -> int:
    """The UTC offset in force at `now`, in hundredths of an hour, as a time answer carries it.

    Smart Life sent 04 1a (+10:30) in a zone on daylight saving whose standard offset is +9:30 (seen in
    an HCI snoop). Upstream's -time.timezone is the standard offset whatever the season, and the container's zone, not Home Assistant's.
    """
    offset = now.utcoffset()
    return round(offset.total_seconds() / 36) if offset is not None else 0


class DeviceAlreadyBoundError(Exception):
    """Raised when device is already bound and needs existing credentials or factory reset."""


class TuyaBLELockSession:
    """Manage a BLE connection and protocol state with a Tuya lock."""

    def __init__(
        self,
        hass: HomeAssistant,
        ble_device,
        login_key: bytes,
        virtual_id: bytes,
        device_uuid: str,
        auth_key: bytes | None = None,
        protocol_version: int = 4,
        address: str | None = None,
        v2_material: bytes | None = None,
        app_login_key: bytes | None = None,
        device_info_body: bytes | None = None,
        ack_reports: bool = False,
        frame_version: int | None = None,
        auto_push_wait: float = 5.0,
        post_info_wait: float = 3.5,
        event_answer: bytes = b"",
        event_dps: frozenset[int] = frozenset(),
        login_rest: float = 0.0,
        pair_suffix: bytes = b"",
        login_device_info_body: bytes | None = None,
        login_status_query: bool = False,
    ):
        self._hass = hass
        # Bytes after the 44 of the pair message. Smart Life ends its pair to a DL026HA with the
        # member id (00 01 for the first member, seen in an HCI snoop); upstream sends none.
        self._pair_suffix = pair_suffix
        # Smart Life asks a DL026HA for its status (0x0003) as soon as the pair is answered, before it
        # answers the lock's time request; the lock then reports, battery included (seen in an HCI snoop).
        self._login_status_query = login_status_query
        self._dp_sn = 0
        self.login_count = 0
        self._ble_device = ble_device
        # ble_device may be None when the lock isn't advertising yet.
        self._address = address or ble_device.address
        self._login_key = login_key
        self._virtual_id = virtual_id
        self._device_uuid = device_uuid
        self._auth_key = auth_key
        self._protocol_version = protocol_version
        # The version nibble in the first fragment of each message we send. It follows the
        # protocol unless the profile says otherwise: a DL101HA (firmware 2.8, protocol 3)
        # ignored every data point write framed as 3 and took them framed as 2, which is what
        # Smart Life sends the DL101HA padlocks.
        self._frame_version = frame_version or protocol_version
        # What the device-info request carries. Upstream sends the MTU (00 14); the DL101HA
        # padlock was logged in to with an empty one, as ha_tuya_ble sends.
        self._device_info_body = struct.pack(">H", 20) if device_info_body is None else device_info_body
        # A login may announce another MTU than pairing does: Smart Life logs in to a DL026HA with
        # 00 f3 (243, seen in an HCI snoop), while pairing a new one stays on the proven value.
        self._login_device_info_body = (self._device_info_body if login_device_info_body is None
                                        else login_device_info_body)
        # Answer each protocol 3 report the way ha_tuya_ble does. The padlock hands over its
        # event log as reports; an unanswered one may come again at every login.
        self._ack_reports = ack_reports
        # How long the login waits for a lock to speak first, and for more after device info. Upstream's
        # 5 s and 3.5 s suit locks that push data unasked. A DL101HA padlock never does: one sent nothing
        # in either wait at two logins, and the script first proven on the padlocks waits 1.5 s and then
        # not at all. The padlock profile says so.
        self._auto_push_wait = auto_push_wait
        self._post_info_wait = post_info_wait
        # The answer to a stored event (0x8003 carrying only event_dps). Tuya's lock code deletes a stored
        # event only on 00; an empty answer left a DL101HA sending its oldest one at every login, just as
        # the unlock went (three logins in a row). Answered 00 from 0.4.7, neither of two padlocks replayed
        # one, and the first pairing script's 00 had stopped the replay before that. plain_answers puts the empty answer back for a fingerprint add or delete, the only way
        # those were proven (the one enrolment run under 00 took every press as a wrong finger).
        self._event_answer = event_answer
        self._event_dps = event_dps
        # How long after a login the lock may ignore a new one (profile login_rest; 0.4.9). A DL101HA on
        # firmware 2.1: inside about five minutes of its last login it ignored 18 of 20 new
        # ones; after that it answered 9 of 10. Timed from the device-info answer, by this clock.
        self._login_rest = login_rest
        self._last_login: float | None = None
        self._last_heard = float("-inf")
        self.plain_answers = False
        self._client: BleakClientWithServiceCache | None = None
        self._seq = ble_protocol.SequenceCounter()
        self._keys: dict[int, bytes] = {}
        if login_key:
            self._keys[SEC_LOGIN_KEY] = hashlib.md5(login_key).digest()
        if auth_key:
            self._keys[SEC_AUTH_KEY] = auth_key
        # Which flags this lock's login and session travel under. A lock whose
        # account record carries a sec_key uses 14 and 15, keyed on
        # md5(local_key + sec_key); the older scheme is 4 and 5 on md5(local_key[:6]).
        self._v2_material = v2_material
        self._sec_login = SEC_LOGIN_KEY
        self._sec_session = SEC_SESSION_KEY
        if v2_material:
            self._sec_login = SEC_LOGIN_KEY_V2
            self._sec_session = SEC_SESSION_KEY_V2
            self._keys[SEC_LOGIN_KEY_V2] = hashlib.md5(v2_material).digest()
        # Keys the probe can try, by name. "app" is the old-style key cut from the
        # local key the phone-app API returned, when that differs from Home Assistant's.
        self._probe_keys: dict[str, bytes] = {}
        if login_key:
            self._probe_keys["ha"] = hashlib.md5(login_key).digest()
        if app_login_key and app_login_key != login_key:
            self._probe_keys["app"] = hashlib.md5(app_login_key).digest()
        if v2_material:
            self._probe_keys["sec"] = hashlib.md5(v2_material).digest()
        self._session_key: bytes | None = None
        self._notif_buf: list[bytes] = []
        # Notifications of a message whose last fragments haven't arrived yet.
        self._partial: list[bytes] = []
        # Byte 5 of the device-info answer at the last login: 1 = bound, 0 = not.
        self.bound_flag: int | None = None
        # While a diagnostic watch runs, every frame decoded is summarised here.
        self._capture: list[dict] | None = None
        self._capture_t0 = 0.0
        self.is_connected = False
        self._lock = asyncio.Lock()
        self._connect_lock = asyncio.Lock()
        self._dp_report_callback: Callable[[list[dict]], None] | None = None
        # How the last login failed; None when it worked, or before the first.
        self.login_failure: LoginFailure | None = None
        self._login_callback: Callable[[LoginFailure | None], None] | None = None
        self._write_uuid: str = WRITE_UUID
        self._notify_uuid: str = NOTIFY_UUID

    def set_ble_device(self, ble_device) -> None:
        """Update BLE device reference (called from bluetooth advertisement callback)."""
        self._ble_device = ble_device

    def _resolve_gatt_uuids(self) -> tuple[str | None, str | None]:
        """Find write and notify characteristic UUIDs from discovered services.

        Tries FD50 characteristics first, then falls back to scanning all services
        for any write-without-response + notify characteristic pair.
        Returns (write_uuid, notify_uuid) or (None, None) if not found.
        """
        if not self._client or not self._client.services:
            return None, None

        # Check if FD50 characteristics exist (get_characteristic returns None if not found)
        write_char = self._client.services.get_characteristic(WRITE_UUID)
        notify_char = self._client.services.get_characteristic(NOTIFY_UUID)
        if write_char is not None and notify_char is not None:
            self._write_uuid = WRITE_UUID
            self._notify_uuid = NOTIFY_UUID
            _LOGGER.debug("Using FD50 GATT characteristics for %s", self._address)
            return WRITE_UUID, NOTIFY_UUID

        # Service 1910's pair (H8 Pro, the DL101HA padlock), named, before any guessing.
        write_2b, notify_2b = self.PROBE_CHARS["2b"]
        if (self._client.services.get_characteristic(write_2b) is not None
                and self._client.services.get_characteristic(notify_2b) is not None):
            self._write_uuid, self._notify_uuid = write_2b, notify_2b
            _LOGGER.debug("Using 1910 GATT characteristics for %s", self._address)
            return write_2b, notify_2b

        # Fall back: scan all services for write-without-response + notify chars
        write_uuid = None
        notify_uuid = None
        for svc in self._client.services:
            for char in svc.characteristics:
                if "write-without-response" in char.properties and not write_uuid:
                    write_uuid = char.uuid
                if "notify" in char.properties and not notify_uuid:
                    notify_uuid = char.uuid
        if write_uuid and notify_uuid:
            self._write_uuid = write_uuid
            self._notify_uuid = notify_uuid
            _LOGGER.debug(
                "Using discovered GATT characteristics for %s: write=%s notify=%s",
                self._address, write_uuid, notify_uuid,
            )
            return write_uuid, notify_uuid

        return None, None

    def set_dp_report_callback(self, callback: Callable[[list[dict]], None]) -> None:
        """Set a callback for unsolicited DP reports (push-based updates)."""
        self._dp_report_callback = callback

    def set_login_callback(self, callback: Callable[[LoginFailure | None], None]) -> None:
        """Set a callback for how each login ended: None when it worked, else how it failed."""
        self._login_callback = callback

    # ---------- internal helpers ----------
    def _on_disconnect(self, client):
        _LOGGER.debug("%s: BLE disconnected", self._address)
        self.is_connected = False

    def _on_notify(self, sender, data):
        # The address on every line: two padlocks logging in at once interleave (2026-11-20).
        _LOGGER.debug("%s: BLE NOTIFY received: len=%d hex=%s", self._address, len(data), bytes(data)[:40].hex())
        self._last_heard = time.monotonic()
        self._notif_buf.append(bytes(data))

    async def _ask_device_info(self, body: bytes, wait: float) -> list[bytes]:
        """Send the device-info request and return what comes back within wait seconds.

        The wait ends when the answer is whole. Up to 0.4.22 it ended 0.3 to 0.5 s after the first fragment, and an
        answer cut short can't be decrypted. A DL101HA on firmware 2.8, 2026-12-25: its seven fragments came in two
        bursts 0.31 s apart, and the last was 47 ms from being cut off.
        """
        self._notif_buf.clear()
        await self._send_encrypted(CMD_DEVICE_INFO, body, self._sec_login)
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and self._client is not None and self._client.is_connected:
            await asyncio.sleep(0.2)
            if ble_protocol.all_arrived(self._notif_buf):
                await asyncio.sleep(0.3)  # for anything sent along with it
                break
        raw = list(self._notif_buf)
        self._notif_buf.clear()
        return raw

    def _derive_session(self, srand: bytes) -> None:
        """Derive session keys from srand.

        keys[5] = MD5(login_key + srand) — for bound device reconnect
        keys[2] = MD5(auth_key_hex + srand) — for first activation
        """
        self._dp_sn = 0  # each login numbers its data point writes from 1, as Smart Life does
        self.login_count += 1  # lets the coordinator tell a report from this login from an older one
        self._session_key = hashlib.md5((self._v2_material or self._login_key) + srand).digest()
        self._keys[self._sec_session] = self._session_key
        if self._auth_key:
            combined = self._auth_key.hex().encode("ascii") + srand
            self._keys[SEC_AUTH_SESSION] = hashlib.md5(combined).digest()

    async def _send_encrypted(
        self, cmd: int, data: bytes, sec_flag: int, ack_sn: int = 0, pad: bool = False
    ):
        """Build encrypted fragments and write via GATT.

        pad: an unencrypted frame is padded with zeros to a multiple of 16 bytes, as
        local-tuya-ble sends it; the first proven padlock pair was sent so.
        """
        key = self._keys.get(sec_flag)
        if sec_flag != SEC_NONE and not key:
            raise RuntimeError(
                f"No key available for sec_flag={sec_flag}. "
                f"Available: {list(self._keys.keys())}. Session not established?"
            )
        if sec_flag == SEC_NONE:
            # Unencrypted: manually build frame + fragment
            frame = ble_protocol.TuyaBleFrame(
                sn=self._seq.next(), ack_sn=ack_sn, code=cmd, data=data
            )
            raw = frame.to_bytes()
            if pad:
                raw += b"\x00" * (-len(raw) % 16)
            payload = bytes([SEC_NONE]) + raw
            writes = ble_protocol.fragment(payload, mtu=20, protocol_version=self._frame_version)
        else:
            frame = ble_protocol.TuyaBleFrame(
                sn=self._seq.next(), ack_sn=ack_sn, code=cmd, data=data
            )
            raw = frame.to_bytes()
            encrypted = ble_protocol.encrypt_frame(key, sec_flag, raw)
            writes = ble_protocol.fragment(encrypted, mtu=20, protocol_version=self._frame_version)
        _LOGGER.debug("%s: GATT WRITE cmd=0x%04x sec=%d frags=%d", self._address, cmd, sec_flag, len(writes))
        for i, w in enumerate(writes):
            _LOGGER.debug("  frag[%d]: len=%d hex=%s", i, len(w), w.hex())
            if self._client is None:
                raise ConnectionError("disconnected from this side")
            await self._client.write_gatt_char(self._write_uuid, w, response=False)
            await asyncio.sleep(0.05)

    async def _send_recv(self, cmd: int, data: bytes, sec_flag: int, wait: float = 8.0) -> list[dict]:
        """Send command and wait for response with proper fragment reassembly."""
        async with self._lock:
            await self._drain_unsolicited()
            await self._send_encrypted(cmd, data, sec_flag)
            # Wait for notifications to arrive
            deadline = time.monotonic() + wait
            while time.monotonic() < deadline:
                await asyncio.sleep(0.15)
                if self._notif_buf:
                    await asyncio.sleep(0.3)
                    break
                if not self._client or not self._client.is_connected:
                    _LOGGER.debug("Client disconnected while waiting for response")
                    return []
            raw = list(self._notif_buf)
            self._notif_buf.clear()
            if not raw:
                _LOGGER.debug("No BLE notifications received for cmd=0x%04x (waited %.1fs)", cmd, wait)
                return []
            _LOGGER.debug("Got %d raw notifications for cmd=0x%04x", len(raw), cmd)
            # Reassemble and decrypt all notifications at once
            frames = self._parse(raw)
            _LOGGER.debug("Parsed %d frames from %d notifications for cmd=0x%04x: %s",
                            len(frames), len(raw), cmd,
                            [(f["cmd"], f.get("data", b"")[:20].hex()) for f in frames])
            if not frames and raw:
                # We got data but couldn't decode — log reassembled payloads
                payloads = ble_protocol.reassemble(raw)
                for p in payloads:
                    _LOGGER.debug(
                        "Undecoded response: sec_flag=%d len=%d hex=%s",
                        p[0] if p else -1, len(p), p[:40].hex(),
                    )
            return frames

    def _parse(self, raw: list[bytes]) -> list[dict]:
        """Decode notifications, and note each frame when a diagnostic watch is running.

        A message whose last fragments are still on their way is kept and finished by
        the next call, rather than decoded short and lost.
        """
        complete, partial = ble_protocol.split_incomplete(self._partial + list(raw))
        # A message that never finishes must not hold up everything after it.
        self._partial = partial if len(partial) <= 64 else []
        frames = parse_frames(self._keys, complete)
        if self._capture is not None:
            self._capture.extend(self._summarise(f) for f in frames)
        return frames

    def _summarise(self, f: dict) -> dict:
        """One frame for diagnostic output: never a key, a session nonce or a check code."""
        cmd = f["cmd"]
        data = f.get("data", b"")
        entry: dict = {
            "t": round(time.monotonic() - self._capture_t0, 2),
            "dir": "in",
            "cmd": f"0x{cmd:04x}",
            "sn": f.get("sn"),
            "ack_sn": f.get("ack_sn"),
            "len": len(data),
        }
        if cmd in (CMD_DEVICE_INFO, CMD_PAIR):
            return entry  # the device-info answer carries the session nonce
        dps = self._extract_dps_from_frame(f)
        if dps:
            entry["head"] = data[:6].hex()
            if dps[0].get("time") is not None:
                entry["time"] = dps[0].get("time")
            entry["dps"] = [
                {"id": d["id"], "type": d["type"], "raw": mask_dp(d["id"], d["raw"])} for d in dps
            ]
        else:
            entry["data"] = mask_bytes(data[:96])
        return entry

    def note_sent(self, label: str) -> None:
        """Mark something this end sent, in a running diagnostic watch."""
        if self._capture is not None:
            self._capture.append(
                {"t": round(time.monotonic() - self._capture_t0, 2), "dir": "out", "sent": label}
            )

    def start_capture(self) -> None:
        self._capture = []
        self._capture_t0 = time.monotonic()

    def stop_capture(self) -> list[dict]:
        captured, self._capture = self._capture or [], None
        return captured

    async def _drain_unsolicited(self) -> None:
        """Hand on whatever arrived since the last command, before the buffer is reused.

        Called with self._lock held. Upstream cleared the buffer before every send, so a
        report the lock pushed between commands (a fingerprint used at the door, a record)
        was thrown away.
        """
        if not self._notif_buf:
            return
        raw = list(self._notif_buf)
        self._notif_buf.clear()
        frames = self._parse(raw)
        if frames:
            _LOGGER.debug("Unsolicited before send: %d frames", len(frames))
            await self._handle_time_requests(frames)
            self._dispatch_dp_reports(frames)

    async def _handle_time_requests(self, frames: list[dict]) -> None:
        """Respond to device time sync requests, and answer the reports that ask for an answer.

        Protocol 3 reports are answered when the profile asks. A protocol 4 report (0x8006, 0x8007)
        is answered when its flags lack 0x80, as Tuya's SDK expects (ble_protocol.report_answer); the
        DL026HA reports seen up to 2026-11-15 all carried 0x80, so nothing changes for them.
        """
        for f in frames:
            cmd = f["cmd"]
            if self._ack_reports and cmd in _V3_REPORTS and self._session_key:
                _, dps, answer = parse_v3_report(cmd, f.get("data", b""))
                if (cmd == CMD_RECV_TIME_DP and self._event_answer and not self.plain_answers
                        and dps and all(d["id"] in self._event_dps for d in dps)):
                    answer = self._event_answer
                await self._send_encrypted(cmd, answer, self._sec_session, ack_sn=f["sn"])
            elif (cmd in (CMD_DP_REPORT_V4, CMD_DP_REPORT_TIME_V4) and self._protocol_version >= 4
                  and self._session_key):
                answer = report_answer(f.get("data", b""))
                if answer is not None:
                    _LOGGER.debug("Answering report 0x%04x sn %d from %s", cmd, f["sn"], self._address)
                    await self._send_encrypted(cmd, answer, self._sec_session, ack_sn=f["sn"])
            elif cmd == CMD_TIME_V1:
                ts = str(int(time.time() * 1000)).encode()
                tz = struct.pack(">h", _tz_hundredths(dt_util.now()))
                await self._send_encrypted(cmd, ts + tz, self._sec_session, ack_sn=f["sn"])
            elif cmd == CMD_TIME_V2:
                t = dt_util.now()
                td = struct.pack(">BBBBBBBh", t.year % 100, t.month, t.day,
                                 t.hour, t.minute, t.second, t.weekday(), _tz_hundredths(t))
                await self._send_encrypted(cmd, td, self._sec_session, ack_sn=f["sn"])

    async def _collect(self, timeout: float = 3.0) -> list[dict]:
        """Collect unsolicited reports (DP reports, time requests).

        Does NOT clear buffer at start — processes any pending data first.
        """
        async with self._lock:
            frames: list[dict] = []
            # Process any already-buffered notifications first
            if self._notif_buf:
                raw = list(self._notif_buf)
                self._notif_buf.clear()
                parsed = self._parse(raw)
                frames.extend(parsed)
                await self._handle_time_requests(parsed)
            # Then wait for more
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline:
                await asyncio.sleep(0.2)
                if self._notif_buf:
                    await asyncio.sleep(0.3)
                    raw = list(self._notif_buf)
                    self._notif_buf.clear()
                    parsed = self._parse(raw)
                    frames.extend(parsed)
                    await self._handle_time_requests(parsed)
            return frames

    @staticmethod
    def _extract_dps_from_frame(f: dict) -> list[dict]:
        """Extract DPs from a single frame (V4 or V3 format)."""
        if f["cmd"] == CMD_DP_REPORT_V4:
            return parse_dp_report(f["data"])
        if f["cmd"] == CMD_DP_REPORT_TIME_V4:
            stamp, dps = parse_dp_report_with_time(f["data"])
            for dp in dps:
                dp["time"] = stamp
            return dps
        if f["cmd"] in _V3_REPORTS:
            stamp, dps, _ = parse_v3_report(f["cmd"], f["data"])
            if stamp is not None:
                for dp in dps:
                    dp["time"] = stamp
            return dps
        return []

    def _dispatch_dp_reports(self, frames: list[dict]) -> None:
        """Extract DP reports from frames and push to coordinator callback."""
        if not self._dp_report_callback:
            return
        all_dps = []
        for f in frames:
            dps = self._extract_dps_from_frame(f)
            if dps:
                # Lengths only: a lock's check code travels in these payloads.
                _LOGGER.debug("Extracted DPs from cmd=0x%04x: %s",
                                f["cmd"], [(d["id"], len(d["raw"])) for d in dps])
            all_dps.extend(dps)
        if all_dps:
            self._dp_report_callback(all_dps)

    # ---------- public API ----------
    def login_rest_left(self) -> float:
        """Seconds left of the lock's rest after its last login here (0 when none, or none is known)."""
        if not self._login_rest or self._last_login is None:
            return 0.0
        return max(0.0, self._login_rest - (time.monotonic() - self._last_login))

    def quiet_for(self) -> float:
        """Seconds since the lock last sent anything."""
        return time.monotonic() - self._last_heard

    def since_login(self) -> float | None:
        """Seconds since the last login that worked, None before the first."""
        return None if self._last_login is None else time.monotonic() - self._last_login

    def resume_after(self, since_login: float) -> None:
        """Take over from the session a reload ended: a lock's rest goes on whoever holds its keys."""
        self._last_login = time.monotonic() - since_login

    async def async_wait_out_login_rest(self) -> float:
        """Wait until the rest after the last login is over; the seconds it had left (0: no wait)."""
        left = self.login_rest_left()
        if left > 0:
            await asyncio.sleep(left + 2.0)
        return left

    async def async_connect_single_attempt(self) -> bool:
        """One-shot connect: single attempt, no retries. For startup battery fetch."""
        return await self._async_login(max_attempts=1)

    async def async_connect(self, give_up_at: float | None = None) -> bool:
        """Connect to the lock using stored login_key (bound device reconnect).

        Retry logic mirrors the pairing flow — device may be asleep between ads.
        No second or third attempt starts after give_up_at (time.monotonic()). One under way is never cut
        short: a connection cancelled halfway can stay open on the proxy, with the lock awake.
        """
        return await self._async_login(max_attempts=3, give_up_at=give_up_at)

    async def _async_login(self, max_attempts: int, give_up_at: float | None = None) -> bool:
        """Log in unless already in, and pass on how it went.

        Uses _connect_lock to prevent concurrent connection attempts.
        """
        async with self._connect_lock:
            if self.is_connected:
                return True
            # Inside its rest after a login a lock can ignore the next one, so a miss there is no sign that it has
            # stopped answering, and isn't passed on. Asked first: a login that breaks off has started a new rest.
            resting = self.login_rest_left() > 0
            error: Exception | None = None
            try:
                failure = await self._async_connect_inner(max_attempts, give_up_at)
            except Exception as exc:  # noqa: BLE001 - raised again below
                failure, error = LoginFailure.UNFINISHED, exc
            self.login_failure = failure
            if failure is not None:
                # Up to 0.4.21 a lock that took the connection and said nothing was left connected, with nothing to
                # drop it until the next login, up to 12 hours later.
                await self.async_disconnect()
            if self._login_callback is not None and (failure is None or not resting):
                self._login_callback(failure)
            if error is not None:
                raise error
            return failure is None

    async def _async_connect_inner(self, max_attempts: int, give_up_at: float | None = None) -> LoginFailure | None:
        """Connect and log in. None when it worked, else how far the best of its attempts got."""
        # Ask Home Assistant for the best connectable path right now, which
        # also covers a lock that wasn't advertising when the entry loaded.
        fresh = bluetooth.async_ble_device_from_address(
            self._hass, self._address, connectable=True
        )
        if fresh is not None:
            self._ble_device = fresh
        failure = LoginFailure.NO_LINK if fresh is not None else LoginFailure.NOT_HEARD
        if self._ble_device is None:
            _LOGGER.debug(
                "%s is not in range of a connectable Bluetooth adapter", self._address
            )
            return failure

        mtu_data = self._login_device_info_body
        srand = None

        for attempt in range(max_attempts):
            if attempt and give_up_at is not None and time.monotonic() >= give_up_at:
                _LOGGER.debug("Out of time for %s after %d attempt(s)", self._address, attempt)
                break
            try:
                await self.async_disconnect()
                # BLE device is kept fresh by bluetooth callback in __init__.py
                # Log which BLE adapter/source will be used
                _details = getattr(self._ble_device, 'details', None) or {}
                _source = _details.get('source') if isinstance(_details, dict) else getattr(_details, 'source', None)
                _LOGGER.debug("Reconnect attempt %d/%d for %s (source=%s, rssi=%s): connecting...",
                              attempt + 1, max_attempts, self._address,
                              _source, getattr(self._ble_device, 'rssi', '?'))
                self._client = await establish_connection(
                    client_class=BleakClientWithServiceCache,
                    device=self._ble_device,
                    name="tuya_ble_lock",
                    disconnected_callback=self._on_disconnect,
                    max_attempts=2,
                    use_services_cache=True,
                    ble_device_callback=lambda: self._ble_device,
                )
                failure = max(failure, LoginFailure.UNFINISHED)  # connected, if nothing better follows
                # Log discovered services on first successful connection
                if self._client.services:
                    for svc in self._client.services:
                        chars = [f"{c.uuid}({','.join(c.properties)})" for c in svc.characteristics]
                        _LOGGER.debug("  GATT Service %s: %s", svc.uuid, chars)
                else:
                    _LOGGER.debug("No GATT services discovered for %s", self._address)
                # Resolve write/notify UUIDs — try FD50 first, fall back to A201
                write_uuid, notify_uuid = self._resolve_gatt_uuids()
                if not write_uuid or not notify_uuid:
                    _LOGGER.error(
                        "No compatible GATT characteristics found for %s. "
                        "Services: %s",
                        self._address,
                        [s.uuid for s in self._client.services] if self._client.services else "none",
                    )
                    await asyncio.sleep(2.0)
                    continue
                # Always try stop_notify first to release any stale subscription
                try:
                    await self._client.stop_notify(notify_uuid)
                    await asyncio.sleep(0.2)
                except Exception:
                    pass
                self._notif_buf.clear()
                self._partial = []
                _LOGGER.debug("Starting notify on %s for %s", notify_uuid, self._address)
                try:
                    await self._client.start_notify(notify_uuid, self._on_notify)
                except Exception as notify_exc:
                    if "Notify acquired" in str(notify_exc):
                        # BlueZ kept stale subscription — disconnect fully and retry
                        _LOGGER.debug("Stale notify subscription, disconnecting to clear: %s", notify_exc)
                        try:
                            await self._client.disconnect()
                        except Exception:
                            pass
                        await asyncio.sleep(1.0)
                        continue
                    raise
                self.is_connected = True

                # Some devices (e.g. H8 Pro with service 1910) auto-push
                # DEVICE_INFO + PAIR + TIME + DPs after notification enable.
                # Wait for auto-push, then try explicit DEVICE_INFO if nothing arrived.
                # Note: some devices send PAIR/TIME BEFORE DEVICE_INFO, so we
                # wait the full timeout and try to parse what we have.
                deadline_auto = time.monotonic() + self._auto_push_wait
                got_data = False
                while time.monotonic() < deadline_auto:
                    await asyncio.sleep(0.2)
                    if self._notif_buf:
                        got_data = True
                        # Try parsing what we have — break if we can decode DEVICE_INFO
                        raw_peek = list(self._notif_buf)
                        peek_frames = parse_frames(self._keys, raw_peek)
                        if any(f["cmd"] == CMD_DEVICE_INFO and len(f["data"]) >= 12
                               for f in peek_frames):
                            await asyncio.sleep(0.5)  # let remaining fragments arrive
                            break

                raw = list(self._notif_buf)
                self._notif_buf.clear()

                if not got_data:
                    # No auto-push: send DEVICE_INFO explicitly (FD50 devices)
                    _LOGGER.debug("%s: no auto-push, sending device info (sec_flag=%d)",
                                  self._address, self._sec_login)
                    raw = await self._ask_device_info(mtu_data, 6.0)

                frames = self._parse(raw) if raw else []
                if not _has_device_info(frames) and self._client is not None and self._client.is_connected:
                    # 0.4.8. A DL101HA on firmware 2.1, through the same proxy where one on 2.8 answered
                    # every time: twice it took the link and the request and said nothing for 6 s,
                    # and once its answer would not decrypt. Each new link cost 2 to 35 s more, or failed
                    # to form. The first pairing script asks a second time on the same link; so does this, once.
                    _LOGGER.debug(
                        "%s: %s device info answer on attempt %d; asking again on the same link",
                        self._address, "no readable" if raw else "no", attempt + 1,
                    )
                    self._partial = []
                    more = await self._ask_device_info(mtu_data, 4.0)
                    raw = raw + more
                    frames = frames + (self._parse(more) if more else [])

                if not raw:
                    _LOGGER.debug("%s: no device info response on attempt %d", self._address, attempt + 1)
                    if self._client is not None and self._client.is_connected:
                        failure = max(failure, LoginFailure.NO_ANSWER)
                    await asyncio.sleep(2.0)
                    continue

                _LOGGER.debug(
                    "%s: got %d raw notifications for device info, sizes=%s",
                    self._address, len(raw), [len(r) for r in raw[:10]],
                )
                if not frames:
                    # Only an answer that came whole can be called unreadable. A part of one is a login that broke off.
                    if ble_protocol.reassemble(ble_protocol.split_incomplete(raw)[0]):
                        _LOGGER.debug("%s: could not decrypt device info response (attempt %d)",
                                      self._address, attempt + 1)
                        failure = max(failure, LoginFailure.UNREADABLE)
                    else:
                        _LOGGER.debug("%s: only part of a device info response came (attempt %d)",
                                      self._address, attempt + 1)
                    await asyncio.sleep(2.0)
                    continue
                # Dispatch any DP reports that arrived with device info
                self._dispatch_dp_reports(frames)

                # The last answer: a lock that answers both requests likely makes a new nonce for
                # each, and then runs the session on the latest (not checked on these locks).
                for f in reversed(frames):
                    if f["cmd"] == CMD_DEVICE_INFO and len(f["data"]) >= 12:
                        srand = f["data"][6:12]
                        self.bound_flag = f["data"][5]
                        _LOGGER.debug("%s: device info OK (bound=%s)", self._address, self.bound_flag)
                        break
                if srand:
                    break
            except Exception as exc:
                _LOGGER.debug("Reconnect attempt %d for %s failed: %s",
                              attempt + 1, self._address, exc)
                await asyncio.sleep(2.0)

        if not srand:
            _LOGGER.debug("No device info response from %s after %d reconnect attempt(s)",
                         self._address, max_attempts)
            return failure

        self._derive_session(srand)
        self._last_login = time.monotonic()
        await self._handle_time_requests(frames)

        # After deriving session key, collect remaining auto-pushed data
        # (PAIR + TIME_REQUEST + DPs arrive ~0.3s after DEVICE_INFO)
        post_di = await self._collect(timeout=self._post_info_wait)
        _LOGGER.debug("Post-DEVICE_INFO collect: %d frames: %s",
                      len(post_di), [(f["cmd"], f.get("sec_flag")) for f in post_di])
        all_frames = frames + post_di
        self._dispatch_dp_reports(post_di)

        # Check if PAIR was already auto-pushed (e.g. H8 Pro)
        pair_already = any(f["cmd"] == CMD_PAIR for f in all_frames)
        if pair_already:
            _LOGGER.debug("PAIR already received in auto-push, skipping pair command")
        else:
            # Pair/reauth: uuid(16) + login_key(6) + virtual_id(22) padded to 44
            uuid_bytes = self._device_uuid.encode()[:16]
            pair_data = uuid_bytes + self._login_key + self._virtual_id[:22]
            pair_data = (pair_data + b"\x00" * 44)[:44] + self._pair_suffix

            self._notif_buf.clear()
            await self._send_encrypted(CMD_PAIR, pair_data, self._sec_session)
            # Poll until pair response arrives instead of flat 3s wait
            deadline_pr = time.monotonic() + 3.0
            while time.monotonic() < deadline_pr:
                await asyncio.sleep(0.2)
                if self._notif_buf:
                    await asyncio.sleep(0.3)
                    break

            raw = list(self._notif_buf)
            self._notif_buf.clear()
            if raw:
                pair_frames = self._parse(raw)
                if self._login_status_query:
                    pair_frames += await self._login_query()
                await self._handle_time_requests(pair_frames)
                self._dispatch_dp_reports(pair_frames)
            else:
                _LOGGER.debug("No pair/reauth response (may be OK)")

        # Collect extra unsolicited reports (DP reports, time requests)
        extra = await self._collect(timeout=1.5)
        self._dispatch_dp_reports(extra)

        # Note: volume safety check removed — DP 71 (ble_unlock_check) works even with mute.
        # DP 46 (manual_lock) still requires volume=normal, but we no longer use it.

        _LOGGER.info("BLE session established with %s", self._address)
        return None

    async def _login_query(self) -> list[dict]:
        """The status query Smart Life sends between the pair answer and its time answer.

        HCI snoop of a DL026HA: pair answered, then 61 ms later the phone's 0x0003,
        answered 00, and the time answer only 0.5 s after the query. Whatever comes back here is
        handled with the pair answer, so the lock's time request is still answered after it.
        """
        _LOGGER.debug("%s: status query before the time answer", self._address)
        self.note_sent("0x0003 (login)")
        await self._send_encrypted(CMD_DEVICE_STATUS, b"", self._sec_session)
        frames: list[dict] = []
        deadline = time.monotonic() + 1.0
        while time.monotonic() < deadline:
            await asyncio.sleep(0.1)
            if self._notif_buf:
                await asyncio.sleep(0.3)
                break
        raw = list(self._notif_buf)
        self._notif_buf.clear()
        if raw:
            frames = self._parse(raw)
        return frames

    async def async_disconnect(self) -> None:
        if self._client:
            try:
                await self._client.stop_notify(self._notify_uuid)
            except Exception:
                pass
            try:
                await self._client.disconnect()
            except Exception:
                pass
            self._client = None
        self.is_connected = False
        self._partial = []

    # ---------- diagnostics ----------
    # (label, protocol version, request data, security flag, write with response, wait before sending)
    # (label, header version, request data, key name, security flag, characteristic pair)
    _MTU = struct.pack(">H", 20)
    PROBE_VARIANTS = (
        ("fd50, ha old key, v4, mtu", 4, _MTU, "ha", SEC_LOGIN_KEY, "fd50"),
        ("fd50, app old key, v4, mtu", 4, _MTU, "app", SEC_LOGIN_KEY, "fd50"),
        ("fd50, app old key, v4, no data", 4, b"", "app", SEC_LOGIN_KEY, "fd50"),
        ("fd50, app old key, v2 header, 00f3", 2, b"\x00\xf3", "app", SEC_LOGIN_KEY, "fd50"),
        ("fd50, sec key, v4, mtu", 4, _MTU, "sec", SEC_LOGIN_KEY_V2, "fd50"),
        ("2b11, ha old key, v4, mtu", 4, _MTU, "ha", SEC_LOGIN_KEY, "2b"),
        ("2b11, ha old key, v3, no data", 3, b"", "ha", SEC_LOGIN_KEY, "2b"),
        ("2b11, app old key, v4, mtu", 4, _MTU, "app", SEC_LOGIN_KEY, "2b"),
        ("2b11, app old key, v3, no data", 3, b"", "app", SEC_LOGIN_KEY, "2b"),
        ("2b11, sec key, v4, mtu", 4, _MTU, "sec", SEC_LOGIN_KEY_V2, "2b"),
        ("2b11, sec key, v2 header, 00f3", 2, b"\x00\xf3", "sec", SEC_LOGIN_KEY_V2, "2b"),
    )
    PROBE_CHARS = {
        "fd50": (WRITE_UUID, NOTIFY_UUID),
        "2b": ("00002b11-0000-1000-8000-00805f9b34fb", "00002b10-0000-1000-8000-00805f9b34fb"),
    }

    async def async_probe_login(self) -> list[dict]:
        """Send the device-info request in several shapes and say which get an answer.

        A device-info request moves nothing and changes nothing on the lock.
        The result holds counts, sizes and command numbers only: no payloads.
        """
        results: list[dict] = []
        async with self._connect_lock:
            for label, version, data, key_name, sec_flag, chars in self.PROBE_VARIANTS:
                with_response, wait = False, 0.5
                result: dict = {"variant": label, "connected": False}
                results.append(result)
                if key_name not in self._probe_keys:
                    result["error"] = "no key for this variant"
                    continue
                try:
                    await self.async_disconnect()
                    fresh = bluetooth.async_ble_device_from_address(
                        self._hass, self._address, connectable=True
                    )
                    if fresh is not None:
                        self._ble_device = fresh
                    if self._ble_device is None:
                        result["error"] = "not in range of a connectable adapter"
                        continue
                    details = getattr(self._ble_device, "details", None) or {}
                    result["source"] = details.get("source") if isinstance(details, dict) else None
                    self._client = await establish_connection(
                        client_class=BleakClientWithServiceCache,
                        device=self._ble_device,
                        name="tuya_ble_lock",
                        disconnected_callback=self._on_disconnect,
                        max_attempts=2,
                        use_services_cache=True,
                        ble_device_callback=lambda: self._ble_device,
                    )
                    services = self._client.services
                    if not any("gatt" in r for r in results):
                        result["gatt"] = [
                            {"service": svc.uuid[4:8], "char": ch.uuid, "props": sorted(ch.properties)}
                            for svc in services for ch in svc.characteristics
                        ]
                    write_uuid, notify_uuid = self.PROBE_CHARS[chars]
                    if (services.get_characteristic(write_uuid) is None
                            or services.get_characteristic(notify_uuid) is None):
                        result["error"] = "the lock has no such characteristics"
                        continue
                    result["connected"] = True
                    self._notif_buf.clear()
                    await self._client.start_notify(notify_uuid, self._on_notify)
                    await asyncio.sleep(wait)
                    result["unprompted"] = len(self._notif_buf)

                    raw = ble_protocol.TuyaBleFrame(
                        sn=self._seq.next(), ack_sn=0, code=CMD_DEVICE_INFO, data=data
                    ).to_bytes()
                    payload = ble_protocol.encrypt_frame(self._probe_keys[key_name], sec_flag, raw)
                    for part in ble_protocol.fragment(payload, mtu=20, protocol_version=version):
                        await self._client.write_gatt_char(write_uuid, part, response=with_response)
                        await asyncio.sleep(0.05)

                    deadline = time.monotonic() + 5.0
                    while time.monotonic() < deadline:
                        await asyncio.sleep(0.2)
                        if self._notif_buf:
                            await asyncio.sleep(0.5)
                            break
                    got = list(self._notif_buf)
                    self._notif_buf.clear()
                    result["notifications"] = len(got)
                    result["sizes"] = [len(n) for n in got[:10]]
                    result["first_header"] = got[0][:3].hex() if got else None
                    try:
                        keys = dict(self._keys)
                        keys[sec_flag] = self._probe_keys[key_name]
                        frames = parse_frames(keys, got) if got else []
                    except Exception:  # noqa: BLE001 - an undecodable answer is still an answer
                        frames = []
                    result["decoded"] = [
                        {"cmd": f["cmd"], "sec_flag": f.get("sec_flag"), "len": len(f["data"])}
                        for f in frames
                    ]
                    result["still_connected"] = bool(getattr(self._client, "is_connected", False))
                except Exception as exc:  # noqa: BLE001 - one variant failing mustn't stop the rest
                    result["error"] = f"{type(exc).__name__}: {exc}"[:200]
                finally:
                    await self.async_disconnect()
                    await asyncio.sleep(2.0)
                _LOGGER.info("Login probe %s: %s", self._address, result)
        return results

    def _build_dp_payload(self, dp_id: int, dp_type: int, value: bytes) -> tuple[int, bytes]:
        """Build DP write command + payload for the correct protocol version.

        V3 (service 1910): cmd=0x0002, KLV=[dp_id:1][type:1][len:1][val]
        V4 (service FD50): cmd=0x0027, KLV=[hdr:5][dp_id:1][type:1][len:2][val]
        """
        if self._protocol_version <= 3:
            return CMD_DP_WRITE_V3, ble_protocol.build_v3_dp(dp_id, dp_type, value)
        self._dp_sn += 1
        return CMD_DP_WRITE_V4, ble_protocol.build_v4_dp(dp_id, dp_type, value, self._dp_sn)

    async def async_send_dp_fire_and_forget(self, dp_id: int, dp_type: int, value: bytes) -> None:
        """Send a DP write without waiting for response. Used for lock/unlock."""
        cmd, payload = self._build_dp_payload(dp_id, dp_type, value)
        self.note_sent(f"dp {dp_id} {mask_dp(dp_id, value) if dp_id != 69 else mask_bytes(value)}")
        async with self._lock:
            await self._drain_unsolicited()
            await self._send_encrypted(cmd, payload, self._sec_session)
            # Brief wait to ensure BLE write completes before disconnect
            await asyncio.sleep(0.3)

    async def async_send_dp(self, dp_id: int, dp_type: int, value: bytes) -> dict | None:
        """Send a DP write and return the matching DP from the response."""
        cmd, payload = self._build_dp_payload(dp_id, dp_type, value)
        self.note_sent(f"dp {dp_id} {mask_dp(dp_id, value)}")
        frames = await self._send_recv(cmd, payload, self._sec_session)
        await self._handle_time_requests(frames)
        self._dispatch_dp_reports(frames)
        for f in frames:
            for dp in self._extract_dps_from_frame(f):
                if dp["id"] == dp_id:
                    return dp
        # Also collect follow-up reports
        extra = await self._collect(timeout=1.0)
        self._dispatch_dp_reports(extra)
        for f in extra:
            for dp in self._extract_dps_from_frame(f):
                if dp["id"] == dp_id:
                    return dp
        return None

    async def async_send_dp_bool(self, dp_id: int, value: bool) -> bool:
        val = b"\x01" if value else b"\x00"
        dp = await self.async_send_dp(dp_id, 1, val)
        return dp is not None

    async def async_send_dp_raw(self, dp_id: int, payload: bytes) -> dict | None:
        return await self.async_send_dp(dp_id, 0, payload)

    async def async_query_status(self, dp_ids: bytes = b"") -> list[dict]:
        """Send CMD_DEVICE_STATUS, collect all DP reports.

        dp_ids, when given, names the data points wanted (one byte each), which Tuya's
        older SDK passes on to the lock's own code. An empty query asks for everything.
        """
        _LOGGER.debug("Sending status query (CMD=0x%04x, sec=%d, dps=%s)",
                      CMD_DEVICE_STATUS, self._sec_session, dp_ids.hex())
        self.note_sent(f"0x0003 {dp_ids.hex()}")
        frames = await self._send_recv(CMD_DEVICE_STATUS, dp_ids, self._sec_session)
        await self._handle_time_requests(frames)
        results: list[dict] = []
        for f in frames:
            _LOGGER.debug("Status frame: cmd=0x%04x data=%s", f["cmd"], f.get("data", b"")[:40].hex())
            results.extend(self._extract_dps_from_frame(f))
        # Collect follow-up DP reports (5s like lock_control.py)
        extra = await self._collect(timeout=5.0)
        for f in extra:
            _LOGGER.debug("Extra frame: cmd=0x%04x data=%s", f["cmd"], f.get("data", b"")[:40].hex())
            results.extend(self._extract_dps_from_frame(f))
        self._dispatch_dp_reports(frames + extra)
        return results

    async def async_send_dp_raw_long(
        self,
        dp_id: int,
        payload: bytes,
        timeout: float = 60.0,
        on_report: Callable[[dict], None] | None = None,
        idle_timeout: float | None = None,
    ) -> list[dict]:
        """Send a RAW DP and collect all DP reports over an extended period.

        Used for fingerprint/card enrollment where the device sends multiple
        progress reports over 30-60 seconds. on_report sees each report of dp_id
        as it arrives, so a person at the door can be told how far along it is.
        idle_timeout ends the wait once that long passes after a report of dp_id with
        no further one: the lock has given up, and says nothing when it does.
        """
        cmd, initial_payload = self._build_dp_payload(dp_id, 0, payload)
        self.note_sent(f"dp {dp_id} {mask_bytes(payload)}")
        frames = await self._send_recv(cmd, initial_payload, self._sec_session, wait=10.0)
        await self._handle_time_requests(frames)
        results: list[dict] = []
        done = False
        last_report: float | None = None

        def take(frame_list: list[dict]) -> None:
            nonlocal done, last_report
            for f in frame_list:
                for dp in self._extract_dps_from_frame(f):
                    results.append(dp)
                    if dp["id"] == dp_id and dp["type"] == 0 and len(dp["raw"]) >= 2:
                        last_report = time.monotonic()
                        if on_report is not None:
                            on_report(dp)
                        if dp["raw"][1] in (0xFF, 0xFD, 0xFE):  # COMPLETE, FAILED, CANCELLED
                            done = True

        take(frames)
        self._dispatch_dp_reports(frames)
        # Wait for multi-step enrollment reports
        deadline = time.monotonic() + timeout
        while not done and time.monotonic() < deadline:
            # Half-second slices: _collect hands frames on only when its slice ends, and with
            # 5 s slices the screen told the person "press now" up to 5 s after the lock's own
            # light did (a DL101HA's reports landed exactly 5.1 s apart).
            extra = await self._collect(timeout=min(0.5, max(0.2, deadline - time.monotonic())))
            take(extra)
            self._dispatch_dp_reports(extra)
            if not self.is_connected:
                break
            if idle_timeout and last_report is not None and time.monotonic() - last_report > idle_timeout:
                _LOGGER.info("No report of dp %d for %.0f s: the lock has stopped waiting", dp_id, idle_timeout)
                break
        return results

    async def async_send_dp_gather(
        self, dp_id: int, value: bytes, until: Callable[[dict], bool], timeout: float = 12.0
    ) -> list[dict]:
        """Send a RAW DP and keep every report of it, until one satisfies until().

        async_send_dp keeps only the first, and a lock can answer with several in one go
        (the member list comes as packets, then a closing one).
        """
        cmd, payload = self._build_dp_payload(dp_id, 0, value)
        self.note_sent(f"dp {dp_id} {mask_dp(dp_id, value)}")
        frames = await self._send_recv(cmd, payload, self._sec_session)
        await self._handle_time_requests(frames)
        self._dispatch_dp_reports(frames)
        found = [dp for f in frames for dp in self._extract_dps_from_frame(f) if dp["id"] == dp_id]
        if any(until(dp) for dp in found):
            return found
        return found + await self.async_collect_dp(dp_id, until, timeout)

    async def async_collect_dp(
        self, dp_id: int, until: Callable[[dict], bool], timeout: float = 10.0
    ) -> list[dict]:
        """Collect reports of one data point until one satisfies until(), or time runs out."""
        found: list[dict] = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            frames = await self._collect(timeout=min(2.0, max(0.5, deadline - time.monotonic())))
            self._dispatch_dp_reports(frames)
            for f in frames:
                for dp in self._extract_dps_from_frame(f):
                    if dp["id"] == dp_id:
                        found.append(dp)
                        if until(dp):
                            return found
            if not self.is_connected:
                break
        return found

    async def async_settle(self, quiet: float, longest: float) -> None:
        """Take what the lock sends, answering it, until it has said nothing for `quiet` seconds.

        Gives up after `longest`. A padlock replays its stored events just after a login (a DL101HA: 1.2 s
        after the last status report), and a write sent into that replay waited 10.6 s or was lost. The
        script first proven on the padlocks waited 5 s before writing.
        """
        deadline = time.monotonic() + longest
        while time.monotonic() < deadline and self.is_connected:
            frames = await self._collect(timeout=min(quiet, max(0.2, deadline - time.monotonic())))
            self._dispatch_dp_reports(frames)
            if not frames:
                return

    async def async_wait_for_report(self, wanted: Callable[[dict], bool], timeout: float) -> bool:
        """Take reports until a data point satisfies wanted(), or time runs out. Every report is handed on."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and self.is_connected:
            frames = await self._collect(timeout=min(1.0, max(0.2, deadline - time.monotonic())))
            self._dispatch_dp_reports(frames)
            if any(wanted(dp) for f in frames for dp in self._extract_dps_from_frame(f)):
                return True
        return False

    async def async_watch(self, seconds: float) -> None:
        """Hold the connection and take whatever the lock sends, answering its time requests."""
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline and self.is_connected:
            frames = await self._collect(timeout=min(5.0, max(0.5, deadline - time.monotonic())))
            self._dispatch_dp_reports(frames)

    async def _wait_for(self, wanted: Callable[[dict], bool], timeout: float) -> list[dict]:
        """Frames that satisfy wanted(), stopping at the first batch with one. Answers nothing."""
        found: list[dict] = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            await asyncio.sleep(0.2)
            if not self._notif_buf:
                if not self._client or not self._client.is_connected:
                    break
                continue
            raw = list(self._notif_buf)
            self._notif_buf.clear()
            found = [f for f in self._parse(raw) if wanted(f)]
            if found:
                break
        return found

    async def async_pair_unbound(self) -> str:
        """Pair a factory-reset or new (unbound) lock with this session's own keys: no cloud, no auth key.

        For protocol 4 (the DL026HA door locks) this is the path Tuya's BLE SDK accepts before a device is
        bound, unless it uses advanced encryption: device info and the pair unencrypted, the pair checked
        only against the uuid (tuya_ble_data_handler.c, tuya_ble_handle_pair_req). Untried on a door lock.

        As proven on a DL101HA after an unbind: a device
        info request and then the pair, both unencrypted and padded, the pair carrying the
        advertised uuid (16) + the login key (6) + the device id (22). The keys are whatever this
        session was made with, so the caller invents them and stores them before calling.

        Returns the lock's answer: "ok" (00), "already_bound" (02), "refused:<hex>", or
        "no_answer". The answer can be lost on a weak link, so the caller then logs in afresh
        under the new key (async_connect) and reads bound_flag to know whether it took.
        """
        fresh = bluetooth.async_ble_device_from_address(self._hass, self._address, connectable=True)
        if fresh is not None:
            self._ble_device = fresh
        if self._ble_device is None:
            raise ConnectionError(f"{self._address} is not in range of a connectable Bluetooth adapter")
        async with self._connect_lock:
            await self.async_disconnect()
            self._client = await establish_connection(
                client_class=BleakClientWithServiceCache,
                device=self._ble_device,
                name="tuya_ble_lock",
                disconnected_callback=self._on_disconnect,
                max_attempts=3,
                use_services_cache=True,
                ble_device_callback=lambda: self._ble_device,
            )
            try:
                write_uuid, notify_uuid = self._resolve_gatt_uuids()
                if not write_uuid or not notify_uuid:
                    raise ConnectionError("no Tuya write and notify characteristics on this device")
                self._notif_buf.clear()
                self._partial = []
                await self._client.start_notify(notify_uuid, self._on_notify)
                self.is_connected = True
                await asyncio.sleep(1.0)
                self._notif_buf.clear()
                self.note_sent("0x0000 unencrypted")
                await self._send_encrypted(CMD_DEVICE_INFO, self._device_info_body, SEC_NONE, pad=True)
                info = await self._wait_for(lambda f: f["cmd"] == CMD_DEVICE_INFO, 3.0)
                flags = 0
                if info and len(info[0]["data"]) > 5:
                    self.bound_flag = info[0]["data"][5]
                    flags = info[0]["data"][4]
                pair_data = self._device_uuid.encode()[:16] + self._login_key + self._virtual_id[:22]
                pair_data = (pair_data + b"\x00" * 44)[:44]
                if self._protocol_version >= 4 and flags & DEVICE_INFO_BEACON_KEY:
                    # Tuya's SDK (tuya_ble_handle_pair_req) refuses a pair shorter than 61 bytes from a
                    # device that uses a beacon key: [16] then the key, which only its beacon adverts use.
                    pair_data += bytes([16]) + secrets.token_bytes(16)
                self.note_sent("0x0001 unencrypted")
                await self._send_encrypted(CMD_PAIR, pair_data, SEC_NONE, pad=True)
                answers = await self._wait_for(lambda f: f["cmd"] == CMD_PAIR, 5.0)
            finally:
                await self.async_disconnect()
        if not answers:
            return "no_answer"
        data = answers[0].get("data", b"")
        if data[:1] == b"\x00":
            return "ok"
        if data[:1] == b"\x02":
            return "already_bound"
        return f"refused:{data[:4].hex()}"

    async def async_unbind(self) -> str:
        """Tuya's unbind (0x0005) under the session key, on a session already logged in.

        On a DL101HA it wiped every fingerprint; the padlock then advertised
        NOT BOUND and opened to any finger until it was paired again. Returns "ok" (answer
        00), "refused:<hex>" or "no_answer".
        """
        frames = await self._send_recv(CMD_UNBIND, b"", self._sec_session, wait=6.0)
        await self._handle_time_requests(frames)
        self._dispatch_dp_reports(frames)
        answer = next((f for f in frames if f["cmd"] == CMD_UNBIND), None)
        if answer is None:
            extra = await self._collect(timeout=4.0)
            self._dispatch_dp_reports(extra)
            answer = next((f for f in extra if f["cmd"] == CMD_UNBIND), None)
        if answer is None:
            return "no_answer"
        data = answer.get("data", b"")
        return "ok" if data[:1] == b"\x00" else f"refused:{data[:4].hex()}"

    async def async_pair_first_activation(self, auth_key_hex: str) -> tuple[bytes, bytes]:
        """Perform first-time pairing with the lock.

        Closely follows lock_control.py connect_and_setup() first-activation path.
        Returns (login_key, virtual_id) bytes on success.
        """
        auth_key_bytes = bytes.fromhex(auth_key_hex) if auth_key_hex else b""

        # Step 1: Device info with sec_flag=0 (unencrypted), with MTU
        # Retry with fresh BLE connection each attempt (device sleeps between ads)
        mtu_data = struct.pack(">H", 20)
        srand = None
        for attempt in range(5):
            _LOGGER.info("Pair attempt %d/5: connecting...", attempt + 1)
            try:
                await self.async_disconnect()
                self._client = await establish_connection(
                    client_class=BleakClientWithServiceCache,
                    device=self._ble_device,
                    name="tuya_ble_lock",
                    disconnected_callback=self._on_disconnect,
                    max_attempts=2,
                    use_services_cache=True,
                    ble_device_callback=lambda: self._ble_device,
                )
                # Log discovered services
                if self._client.services:
                    for svc in self._client.services:
                        chars = [f"{c.uuid}({','.join(c.properties)})" for c in svc.characteristics]
                        _LOGGER.info("  Service %s: %s", svc.uuid, chars)
                write_uuid, notify_uuid = self._resolve_gatt_uuids()
                if not write_uuid or not notify_uuid:
                    _LOGGER.error(
                        "No compatible GATT characteristics for %s",
                        self._address,
                    )
                    await asyncio.sleep(2.0)
                    continue
                try:
                    await self._client.stop_notify(notify_uuid)
                    await asyncio.sleep(0.2)
                except Exception:
                    pass
                await self._client.start_notify(notify_uuid, self._on_notify)
                self.is_connected = True

                # Send device info unencrypted — matches lock_control.py exactly
                _LOGGER.info("Connected, sending device info (sec_flag=0)")
                self._notif_buf.clear()
                await self._send_encrypted(CMD_DEVICE_INFO, mtu_data, SEC_NONE)
                await asyncio.sleep(4.0)  # flat 4s wait like lock_control.py

                raw = list(self._notif_buf)
                self._notif_buf.clear()
                if not raw:
                    _LOGGER.debug("No device info response on attempt %d", attempt + 1)
                    await asyncio.sleep(2.0)
                    continue

                _LOGGER.info("Got %d raw notifications for device info", len(raw))
                frames = parse_frames(self._keys, raw)
                if not frames:
                    # Try parsing as unencrypted manually
                    payloads = ble_protocol.reassemble(raw)
                    for p in payloads:
                        if p and p[0] == 0:
                            try:
                                f = ble_protocol.TuyaBleFrame.from_bytes(p[1:])
                                frames = [{"cmd": f.code, "sn": f.sn, "ack_sn": f.ack_sn,
                                           "data": f.data, "sec_flag": 0}]
                            except Exception:
                                pass

                for f in frames:
                    if f["cmd"] == CMD_DEVICE_INFO and len(f["data"]) >= 12:
                        srand = f["data"][6:12]
                        bound = f["data"][5]
                        _LOGGER.info("Device bound=%s, srand=%s", "YES" if bound else "NO", srand.hex())
                        break
                if srand:
                    break
            except Exception as exc:
                _LOGGER.warning("Attempt %d failed: %s", attempt + 1, exc)
            await asyncio.sleep(2.0)

        if not srand:
            raise DeviceAlreadyBoundError(
                "No device info response after 5 attempts — "
                "device may be already bound or not in pairing mode."
            )

        # Derive session keys
        if auth_key_bytes:
            self._auth_key = auth_key_bytes
            self._keys[SEC_AUTH_KEY] = auth_key_bytes
        self._derive_session(srand)

        # Step 2: Generate new login_key and virtual_id
        new_login_key = secrets.token_bytes(6)
        new_virtual_id = secrets.token_bytes(22)
        uuid_bytes = self._device_uuid.encode()[:16]
        pair_data = uuid_bytes + new_login_key + new_virtual_id
        pair_data = (pair_data + b"\x00" * 44)[:44]

        _LOGGER.info("Pair data: uuid=%s login_key=%s virtual_id=%s",
                      uuid_bytes.hex(), new_login_key.hex(), new_virtual_id.hex())

        # Build full trial key set (matches lock_control.py trial_keys)
        new_session_key = hashlib.md5(new_login_key + srand).digest()
        new_key4 = hashlib.md5(new_login_key).digest()
        self._keys[SEC_SESSION_KEY] = new_session_key
        self._keys[SEC_LOGIN_KEY] = new_key4
        # key 0 placeholder for unencrypted-response parsing (not used for AES)

        # Step 3: Try pairing — SEC_NONE first (correct for unbound/reset devices),
        # then encrypted variants as fallback
        pair_success = False
        for try_flag in [SEC_NONE, SEC_AUTH_SESSION, SEC_AUTH_KEY]:
            if try_flag != SEC_NONE and not self._keys.get(try_flag):
                _LOGGER.debug("Skipping sec_flag=%d (no key)", try_flag)
                continue

            # Reconnect if connection was lost during a previous attempt
            if not self._client or not self._client.is_connected:
                _LOGGER.info("Reconnecting before sec_flag=%d attempt...", try_flag)
                try:
                    await self.async_disconnect()
                    self._client = await establish_connection(
                        client_class=BleakClient,
                        device=self._ble_device,
                        name="tuya_ble_lock",
                        disconnected_callback=self._on_disconnect,
                        max_attempts=2,
                    )
                    write_uuid, notify_uuid = self._resolve_gatt_uuids()
                    if not write_uuid or not notify_uuid:
                        _LOGGER.warning("No compatible GATT characteristics after reconnect")
                        continue
                    try:
                        await self._client.stop_notify(notify_uuid)
                        await asyncio.sleep(0.2)
                    except Exception:
                        pass
                    await self._client.start_notify(notify_uuid, self._on_notify)
                    self.is_connected = True
                except Exception as exc:
                    _LOGGER.warning("Reconnect failed: %s", exc)
                    continue

            _LOGGER.info("Trying CMD_PAIR with sec_flag=%d", try_flag)

            if try_flag == SEC_NONE:
                # Unencrypted pair — manual send + long wait (matches lock_control.py)
                try:
                    self._notif_buf.clear()
                    await self._send_encrypted(CMD_PAIR, pair_data, SEC_NONE)
                    await asyncio.sleep(5.0)  # flat 5s wait like lock_control.py
                    raw_resp = list(self._notif_buf)
                    self._notif_buf.clear()
                except Exception as exc:
                    _LOGGER.warning("SEC_NONE pair send failed: %s", exc)
                    continue

                if not raw_resp:
                    _LOGGER.info("No response for sec_flag=0 pair")
                    continue

                _LOGGER.info("Got %d notifications for sec_flag=0 pair", len(raw_resp))
                p_msgs = ble_protocol.reassemble(raw_resp)
                _LOGGER.info("Reassembled %d messages", len(p_msgs))

                # Device may respond encrypted with new session key (sec_flag=5)
                # or unencrypted (sec_flag=0). Try all keys like lock_control.py.
                trial_keys = dict(self._keys)
                for mi, p0 in enumerate(p_msgs):
                    sec_byte = p0[0] if p0 else -1
                    _LOGGER.info("  msg[%d]: sec_flag=%d len=%d hex=%s",
                                 mi, sec_byte, len(p0), p0[:40].hex())
                    if sec_byte == 0:
                        # Unencrypted response
                        try:
                            f = ble_protocol.TuyaBleFrame.from_bytes(p0[1:])
                            _LOGGER.info("    cmd=0x%04X data=%s", f.code, f.data.hex())
                            if f.code == CMD_PAIR and f.data and f.data[0] == 0x00:
                                pair_success = True
                        except Exception as exc:
                            _LOGGER.debug("    Unencrypted parse failed: %s", exc)
                    else:
                        key = trial_keys.get(sec_byte)
                        if key:
                            try:
                                raw_dec = ble_protocol.decrypt_frame(key, p0)
                                f = ble_protocol.TuyaBleFrame.from_bytes(raw_dec)
                                _LOGGER.info("    Decrypted: cmd=0x%04X data=%s",
                                             f.code, f.data.hex() if f.data else "")
                                if f.code == CMD_PAIR and f.data and f.data[0] == 0x00:
                                    pair_success = True
                            except Exception as exc:
                                _LOGGER.debug("    Decrypt failed with key %d: %s", sec_byte, exc)
                        else:
                            _LOGGER.info("    No key for sec_flag=%d", sec_byte)
                if pair_success:
                    break
            else:
                # Encrypted pair attempt
                try:
                    pair_frames = await self._send_recv(CMD_PAIR, pair_data, try_flag, wait=8.0)
                except Exception as exc:
                    _LOGGER.warning("Pair with sec_flag=%d failed: %s", try_flag, exc)
                    continue
                if pair_frames:
                    for pf in pair_frames:
                        status = pf["data"][0] if pf.get("data") else -1
                        _LOGGER.info("  Pair response: cmd=0x%04X status=%d", pf["cmd"], status)
                        if pf["cmd"] == CMD_PAIR and status == 0x00:
                            pair_success = True
                            break
                    if pair_success:
                        await self._handle_time_requests(pair_frames)
                        break
                else:
                    _LOGGER.info("  No response for sec_flag=%d", try_flag)

        if not pair_success:
            raise Exception("Pairing failed — no successful response from device")

        _LOGGER.info("Pair SUCCESS! login_key=%s", new_login_key.hex())

        # Update keys for the new credentials
        self._login_key = new_login_key
        self._virtual_id = new_virtual_id
        self._keys[SEC_LOGIN_KEY] = hashlib.md5(new_login_key).digest()
        self._derive_session(srand)

        # Collect any extra notifications
        extra = await self._collect(timeout=2.0)
        await self._handle_time_requests(extra)
        await self.async_disconnect()

        return new_login_key, new_virtual_id
