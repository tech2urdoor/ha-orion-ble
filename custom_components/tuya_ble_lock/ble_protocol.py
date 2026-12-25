"""Tuya BLE CommRod protocol — framing, encryption & fragmentation.

Adapted from protocol.py and lock_control.py in the PoC.
"""

from __future__ import annotations

import logging
import struct
from dataclasses import dataclass

from .ble_crypto import aes_cbc_decrypt, aes_cbc_encrypt, crc16_modbus_bytes

_LOGGER = logging.getLogger(__name__)

# Frame constants
FRAG_TYPE_DATA = 4  # version nibble value for V4 (0x40)


def encode_varint(value: int) -> bytes:
    result = bytearray()
    while True:
        byte = value & 0x7F
        value >>= 7
        if value > 0:
            byte |= 0x80
        result.append(byte)
        if value == 0:
            break
    return bytes(result)


def decode_varint(data: bytes, offset: int = 0) -> tuple[int, int]:
    """Decode a varint at offset. Returns (value, new_offset)."""
    value = 0
    shift = 0
    pos = offset
    while pos < len(data):
        b = data[pos]
        value |= (b & 0x7F) << shift
        pos += 1
        shift += 7
        if not (b & 0x80):
            break
    return value, pos


@dataclass
class TuyaBleFrame:
    sn: int = 0
    ack_sn: int = 0
    code: int = 0
    data: bytes = b""

    def to_bytes(self) -> bytes:
        header = struct.pack(">IIHH", self.sn, self.ack_sn, self.code, len(self.data))
        frame = header + self.data
        return frame + crc16_modbus_bytes(frame)

    @classmethod
    def from_bytes(cls, raw: bytes) -> "TuyaBleFrame":
        if len(raw) < 14:
            raise ValueError(f"Frame too short: {len(raw)} bytes")
        sn, ack_sn, code, data_len = struct.unpack(">IIHH", raw[:12])
        data = raw[12 : 12 + data_len]
        crc_received = raw[12 + data_len : 12 + data_len + 2]
        crc_expected = crc16_modbus_bytes(raw[: 12 + data_len])
        if crc_received != crc_expected:
            raise ValueError(
                f"CRC mismatch: got {crc_received.hex()}, expected {crc_expected.hex()}"
            )
        return cls(sn=sn, ack_sn=ack_sn, code=code, data=data)


def encrypt_frame(key: bytes, security_flag: int, plaintext: bytes) -> bytes:
    if security_flag == 0:
        return bytes([security_flag]) + plaintext
    iv, ct = aes_cbc_encrypt(key, plaintext)
    return bytes([security_flag]) + iv + ct


def decrypt_frame(key: bytes, encrypted: bytes) -> bytes:
    sec_flag = encrypted[0]
    if sec_flag == 0:
        return encrypted[1:]
    iv = encrypted[1:17]
    ct = encrypted[17:]
    return aes_cbc_decrypt(key, iv, ct)


def fragment(encrypted_payload: bytes, mtu: int = 20, protocol_version: int = 4) -> list[bytes]:
    total_len = len(encrypted_payload)
    fragments: list[bytes] = []
    offset = 0
    frag_idx = 0
    ver_byte = protocol_version << 4  # 0x30 for V3, 0x40 for V4

    while offset < total_len:
        header = encode_varint(frag_idx)
        if frag_idx == 0:
            header += encode_varint(total_len)
            header += bytes([ver_byte])
        payload_size = mtu - len(header)
        chunk = encrypted_payload[offset : offset + payload_size]
        fragments.append(header + chunk)
        offset += len(chunk)
        frag_idx += 1
    return fragments


def reassemble(raw_notifications: list[bytes]) -> list[bytes]:
    """Reassemble raw BLE notifications into complete message payloads.

    Handles interleaved fragment streams — some devices (e.g. H8 Pro on service
    1910) send fragments from multiple messages concurrently on the same
    characteristic.  Each stream starts with a seq=0 fragment containing the
    total payload length.  Continuation fragments (seq > 0) are routed to the
    correct stream by matching expected sequence numbers and remaining capacity.
    """
    if not raw_notifications:
        return []

    # Each stream: [expected_next_seq, total_len, buf]
    streams: list[list] = []  # [[expected_seq, total_len, bytearray], ...]

    for notif in raw_notifications:
        if not notif:
            continue
        seq, pos = decode_varint(notif, 0)
        if seq == 0:
            # Start of a new message stream
            total_len, pos = decode_varint(notif, pos)
            pos += 1  # skip version/type byte
            buf = bytearray(notif[pos:])
            streams.append([1, total_len, buf])
        else:
            # Continuation fragment — find the right stream
            _, data_pos = decode_varint(notif, 0)
            frag_data = notif[data_pos:]
            assigned = False
            for stream in streams:
                exp_seq, total_len, buf = stream
                if exp_seq == seq:
                    remaining = total_len - len(buf)
                    if remaining >= len(frag_data):
                        buf.extend(frag_data)
                        stream[0] = seq + 1  # advance expected_seq
                        assigned = True
                        break
            if not assigned:
                # Fallback: assign to first stream expecting this seq (ignore capacity)
                for stream in streams:
                    if stream[0] == seq:
                        stream[2].extend(frag_data)
                        stream[0] = seq + 1
                        assigned = True
                        break
            if not assigned:
                _LOGGER.debug(
                    "Orphan fragment seq=%d len=%d — no matching stream",
                    seq, len(frag_data),
                )

    results = []
    for _, total_len, buf in streams:
        results.append(bytes(buf[:total_len]) if total_len else bytes(buf))
    return results


def split_incomplete(raw_notifications: list[bytes]) -> tuple[list[bytes], list[bytes]]:
    """(notifications of finished messages, notifications of a message still arriving).

    reassemble() hands on a message cut short as if it were whole, and it then fails to
    decrypt. A DL101HA's answer to a delete was still arriving in fragments 6 seconds
    after the write, so a caller keeps the unfinished part and adds the next
    notifications to it.
    """
    streams: list[dict] = []
    for notif in raw_notifications:
        if not notif:
            continue
        seq, pos = decode_varint(notif, 0)
        if seq == 0:
            total, pos = decode_varint(notif, pos)
            streams.append({"next": 1, "total": total, "have": len(notif) - pos - 1, "raw": [notif]})
            continue
        for stream in streams:
            if stream["next"] == seq and stream["have"] < stream["total"]:
                stream["next"] += 1
                stream["have"] += len(notif) - pos
                stream["raw"].append(notif)
                break
        else:
            # An orphan: reassemble() drops it too.
            streams.append({"next": seq + 1, "total": 0, "have": 0, "raw": [notif]})
    done, waiting = [], []
    for stream in streams:
        (done if stream["have"] >= stream["total"] else waiting).extend(stream["raw"])
    return done, waiting


def all_arrived(raw_notifications: list[bytes]) -> bool:
    """True once a message has come whole and none is still arriving. Fragments without their first one don't count."""
    done, waiting = split_incomplete(raw_notifications)
    return bool(reassemble(done)) and not waiting


class SequenceCounter:
    def __init__(self):
        self._value = 0

    def next(self) -> int:
        self._value += 1
        return self._value


def build_command(
    code: int,
    data: bytes,
    security_flag: int,
    key: bytes | None,
    seq: SequenceCounter,
    mtu: int = 20,
) -> list[bytes]:
    frame = TuyaBleFrame(sn=seq.next(), ack_sn=0, code=code, data=data)
    raw = frame.to_bytes()
    if security_flag == 0 or key is None:
        encrypted = encrypt_frame(b"", 0, raw)
    else:
        encrypted = encrypt_frame(key, security_flag, raw)
    return fragment(encrypted, mtu)


def parse_frames(keys: dict[int, bytes], raw_notifications: list[bytes]) -> list[dict]:
    """Reassemble raw BLE notifications, decrypt, and return parsed frames.

    Args:
        keys: Dict mapping security flag -> AES key.
        raw_notifications: Raw BLE notification payloads.

    Returns:
        List of dicts with keys: cmd, sn, ack_sn, data, sec_flag.
    """
    payloads = reassemble(raw_notifications)
    _LOGGER.debug(
        "parse_frames: %d notifications → %d payloads, sizes=%s",
        len(raw_notifications), len(payloads),
        [len(p) for p in payloads],
    )
    frames = []
    for payload in payloads:
        sec_flag = payload[0]
        if sec_flag == 0:
            raw = payload[1:]
        else:
            key = keys.get(sec_flag)
            if not key:
                _LOGGER.warning(
                    "Skipping frame with sec_flag=%d (no key). Available keys: %s. Payload[0:32]=%s",
                    sec_flag, list(keys.keys()), payload[:32].hex(),
                )
                continue
            try:
                raw = decrypt_frame(key, payload)
            except Exception as exc:
                _LOGGER.debug("Decrypt failed (sec_flag=%d): %s", sec_flag, exc)
                continue
        try:
            f = TuyaBleFrame.from_bytes(raw)
            frames.append({
                "cmd": f.code,
                "sn": f.sn,
                "ack_sn": f.ack_sn,
                "data": f.data,
                "sec_flag": sec_flag,
            })
        except Exception as exc:
            _LOGGER.debug("Frame parse failed (sec_flag=%d): %s", sec_flag, exc)
            continue
    return frames


# Tuya's BLE SDK (v4, tuya_ble_dp_data_send) starts a 0x8006 or 0x8007 report with
# [version 1][sn 4][flags 1][mode 1]. flags 0x80 = no answer wanted; mode 0 = for the app's panel and the
# cloud, 1 = the cloud only, 2 = the panel only, 3 = neither.
REPORT_HEAD = 7
REPORT_NO_ANSWER = 0x80


def _parse_v4_klv1_exact(klv: bytes) -> list[dict] | None:
    """Tuya SDK data points [id 1][type 1][len 2][value], or None unless they fill klv exactly."""
    dps: list[dict] = []
    pos = 0
    while pos < len(klv):
        if pos + 4 > len(klv):
            return None
        dp_id, dp_type = klv[pos], klv[pos + 1]
        dp_len = struct.unpack(">H", klv[pos + 2 : pos + 4])[0]
        if dp_type > 5 or pos + 4 + dp_len > len(klv):
            return None
        dps.append({"id": dp_id, "type": dp_type, "len": dp_len, "raw": klv[pos + 4 : pos + 4 + dp_len]})
        pos += 4 + dp_len
    return dps or None


def parse_dp_report(data: bytes) -> list[dict]:
    """Parse a V4 DP report (0x8006).

    Read as Tuya's SDK lays it out (REPORT_HEAD above, then [id 1][type 1][len 2][value] per data
    point), with the report's mode kept on each data point. Up to 0.4.5 this integration read a 2-byte id
    from byte 6, which folds the mode byte into the id: right for mode 0 with one data point a frame
    (every DL026HA report seen up to 2026-11-15), wrong otherwise: DP 8 (battery) sent for the cloud
    only (mode 1) read as 264 and was dropped, and upstream's SYD8811 "DP 520" battery is DP 8 with
    mode 2. A frame the SDK reading doesn't fill exactly is read the old way.
    """
    if len(data) > REPORT_HEAD:
        dps = _parse_v4_klv1_exact(data[REPORT_HEAD:])
        if dps is not None:
            for dp in dps:
                dp["mode"] = data[REPORT_HEAD - 1]
            return dps
    if len(data) < 6:
        return []
    klv = data[6:]
    dps = []
    pos = 0
    while pos + 5 <= len(klv):
        dp_id = struct.unpack(">H", klv[pos : pos + 2])[0]
        dp_type = klv[pos + 2]
        dp_len = struct.unpack(">H", klv[pos + 3 : pos + 5])[0]
        if pos + 5 + dp_len > len(klv):
            break
        val = klv[pos + 5 : pos + 5 + dp_len]
        dps.append({"id": dp_id, "type": dp_type, "len": dp_len, "raw": val})
        pos += 5 + dp_len
    return dps


def report_answer(data: bytes) -> bytes | None:
    """The answer a 0x8006 or 0x8007 report asks for, or None if it asks for none.

    Tuya's SDK (tuya_ble_handle_dp_data_send_response) takes exactly 8 bytes, under the same command:
    the report's version, sn, flags and mode, then status 00. Any other length is thrown away. Its lock
    reference firmware sends the next cached record only once the last one is answered.
    """
    if len(data) < REPORT_HEAD or data[5] & REPORT_NO_ANSWER:
        return None
    return bytes(data[:REPORT_HEAD]) + b"\x00"


def _parse_v4_klv_exact(klv: bytes) -> list[dict] | None:
    """V4 data points [id 2][type 1][len 2][value], or None unless they fill klv exactly."""
    dps: list[dict] = []
    pos = 0
    while pos < len(klv):
        if pos + 5 > len(klv):
            return None
        dp_id = struct.unpack(">H", klv[pos : pos + 2])[0]
        dp_type = klv[pos + 2]
        dp_len = struct.unpack(">H", klv[pos + 3 : pos + 5])[0]
        if dp_type > 5 or pos + 5 + dp_len > len(klv):
            return None
        dps.append({"id": dp_id, "type": dp_type, "len": dp_len, "raw": klv[pos + 5 : pos + 5 + dp_len]})
        pos += 5 + dp_len
    return dps or None


# 2020-01-01 to 2040-01-01: a decoded time outside this is a wrong guess at the layout.
_PLAUSIBLE_TIME = (1577836800, 2208988800)


def _decode_report_time(raw: bytes) -> int | None:
    if len(raw) == 13:
        if not raw.isdigit():
            return None
        value = int(raw) // 1000
    else:
        value = int.from_bytes(raw, "big")
    return value if _PLAUSIBLE_TIME[0] <= value <= _PLAUSIBLE_TIME[1] else None


def parse_dp_report_with_time(data: bytes) -> tuple[int | None, list[dict]]:
    """V4 report with a timestamp (0x8007): records a lock cached while nobody was connected.

    No DL026HA has sent one yet, so the layout is taken loosely, from Tuya's SDK: the
    sequence number and flag bytes as in 0x8006, a time-type byte, the time as 13 ASCII
    digits of milliseconds (type 0) or a 4-byte Unix time (type 1), then the same data
    points as 0x8006. Each plausible header is tried; the first whose time is plausible
    and whose data points fill the rest exactly wins. Returns (unix time, data points).

    Tuya's SDK layout (tuya_ble_dp_data_with_time_send) is tried first: REPORT_HEAD, a time-type
    byte, the time, then [id 1][type 1][len 2][value] data points.
    """
    pos = REPORT_HEAD
    if len(data) > pos and data[pos] in (0, 1):
        size = 13 if data[pos] == 0 else 4
        stamp = _decode_report_time(data[pos + 1 : pos + 1 + size]) if len(data) >= pos + 1 + size else None
        dps = _parse_v4_klv1_exact(data[pos + 1 + size :]) if stamp is not None else None
        if dps:
            for dp in dps:
                dp["mode"] = data[REPORT_HEAD - 1]
            return stamp, dps
    for head in (6, 5, 4):
        for with_type in (True, False):
            pos = head
            if with_type:
                if pos >= len(data) or data[pos] not in (0, 1):
                    continue
                sizes: tuple[int, ...] = (13,) if data[pos] == 0 else (4,)
                pos += 1
            else:
                sizes = (13, 4)
            for size in sizes:
                if pos + size > len(data):
                    continue
                stamp = _decode_report_time(data[pos : pos + size])
                if stamp is None:
                    continue
                dps = _parse_v4_klv_exact(data[pos + size :])
                if dps:
                    return stamp, dps
    return None, []


def parse_dp_report_v3(data: bytes) -> list[dict]:
    """Parse V3 DP report (RECV_DP 0x8001): [dp_id(1)][type(1)][len(1)][val]..."""
    dps = []
    pos = 0
    while pos + 3 <= len(data):
        dp_id = data[pos]
        dp_type = data[pos + 1]
        dp_len = data[pos + 2]
        if pos + 3 + dp_len > len(data):
            break
        val = data[pos + 3 : pos + 3 + dp_len]
        dps.append({"id": dp_id, "type": dp_type, "len": dp_len, "raw": val})
        pos += 3 + dp_len
    return dps


def _v3_time(data: bytes, pos: int) -> tuple[int | None, int]:
    """A protocol 3 time field at pos: [type][time], type 0 = 13 ASCII digits of ms, 1 = 4-byte Unix time.

    Returns (unix time or None, position after the field). Layout from ha_tuya_ble's _parse_timestamp.
    """
    if pos >= len(data):
        return None, pos
    size = {0: 13, 1: 4}.get(data[pos])
    if size is None or pos + 1 + size > len(data):
        return None, pos
    return _decode_report_time(data[pos + 1 : pos + 1 + size]), pos + 1 + size


def parse_v3_report(code: int, data: bytes) -> tuple[int | None, list[dict], bytes]:
    """A protocol 3 report: (unix time or None, data points, the answer the device expects).

    0x8001 plain:            [klv...]                      answer: empty
    0x8003 with time:        [time][klv...]                answer: empty
    0x8004 signed:           [dp sn 2][flags][klv...]      answer: [dp sn 2][flags][00]
    0x8005 signed with time: [dp sn 2][flags][time][klv...] answer: as 0x8004
    The DL101HA padlock sends 0x8001 and 0x8003 (seen 2026-11-14; 0x8003 with a type 1 time).
    """
    if code == 0x8001:
        return None, parse_dp_report_v3(data), b""
    if code == 0x8003:
        stamp, pos = _v3_time(data, 0)
        if stamp is None:
            return None, [], b""
        return stamp, parse_dp_report_v3(data[pos:]), b""
    if code in (0x8004, 0x8005) and len(data) >= 3:
        answer = data[:3] + b"\x00"
        if code == 0x8004:
            return None, parse_dp_report_v3(data[3:]), answer
        stamp, pos = _v3_time(data, 3)
        if stamp is None:
            return None, [], answer
        return stamp, parse_dp_report_v3(data[pos:]), answer
    return None, [], b""


def build_v4_dp(dp_id: int, dp_type: int, value: bytes, sn: int = 0) -> bytes:
    """Build V4 DP write payload: [version(1)][sn(4)][dp_id(1)][type(1)][len(2)][value].

    Upstream left the four bytes zero as "reserved". They are the write's number: Smart Life counts
    1, 2, 3 through a session with a DL026HA, and the lock echoes it in its answer (00 00000001 00,
    seen in an HCI snoop).
    """
    header = b"\x00" + struct.pack(">I", sn & 0xFFFFFFFF)
    return header + struct.pack(">BBH", dp_id & 0xFF, dp_type, len(value)) + value


def build_v3_dp(dp_id: int, dp_type: int, value: bytes) -> bytes:
    """Build V3 KLV payload: [dp_id(1)][type(1)][len(1)][value]."""
    return struct.pack(">BBB", dp_id & 0xFF, dp_type, len(value)) + value
