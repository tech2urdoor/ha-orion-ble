"""High-level DP payload builders and parsers for Tuya BLE locks."""

import struct
from typing import Any

from .const import (
    CRED_PASSWORD,
    CRED_CARD,
    CRED_FINGERPRINT,
    CRED_FACE,
    STAGE_START,
    STAGE_NAMES,
)

CRED_TYPE_NAMES = {
    CRED_PASSWORD: "password",
    CRED_CARD: "card",
    CRED_FINGERPRINT: "fingerprint",
    CRED_FACE: "face",
}

# DP 54 sync marker — required before biometric enrollment
SYNC_MARKER = b"\x03\x01\x02"


def build_validity_permanent() -> bytes:
    """17-byte validity block for permanent access.

    Permanent access: 2000-01-01 to 2030-12-31, no recurrence.
    """
    return (
        struct.pack(">I", 0x386CD300)   # start: 2000-01-01 00:00:00 UTC
        + struct.pack(">I", 0x72BC9B7F) # end:   2030-12-31 23:59:59 UTC
        + b"\x00"                        # pattern: no recurrence
        + b"\x00\x00\x00\x00"           # recurring bits: none
        + b"\x00\x00"                    # period start: 00:00
        + b"\x17\x3b"                    # period end: 23:59
    )


def build_enroll_payload(
    cred_type: int,
    member_id: int,
    admin: bool = False,
    password_digits: list[int] | None = None,
    unique_id: int | None = None,
) -> bytes:
    """Build DP 1 (unlock_method_create) RAW payload.

    Format: type, stage, admin, member, hw_id, validity, times, pwd_len, pwd_data,
    and, when given, the 2-byte "unique ID in cloud" that Tuya's current reference
    ends the message with. Upstream never sent it; whether a DL026HA wants it is
    not known yet.
    """
    pwd = bytes(password_digits) if password_digits else b""
    payload = bytes([
        cred_type,
        STAGE_START,
        0x01 if admin else 0x00,
        member_id & 0xFF,
        0xFF,  # hardware ID: auto-assign
    ])
    payload += build_validity_permanent()
    payload += bytes([
        0x00,  # times: permanent
        len(pwd),
    ])
    payload += pwd
    if unique_id is not None:
        payload += struct.pack(">H", unique_id & 0xFFFF)
    return payload


def build_cancel_enroll_payload(cred_type: int, member_id: int, admin: bool = False) -> bytes:
    """DP 1 with stage FE: stop an enrolment the lock is waiting on."""
    return bytes([cred_type, 0xFE, 0x01 if admin else 0x00, member_id & 0xFF, 0xFF])


DELETE_RESULTS = {0x00: "failed", 0x01: "not_found", 0xFF: "ok"}


def parse_delete_response(raw: bytes) -> dict:
    """DP 2 answer: type, stage, admin, member, hw id, method, result (Tuya's reference)."""
    if len(raw) < 7:
        return {"raw": raw.hex()}
    return {
        "type": CRED_TYPE_NAMES.get(raw[0], f"0x{raw[0]:02x}"),
        "member_id": raw[3],
        "hw_id": raw[4],
        "method": raw[5],
        "result": DELETE_RESULTS.get(raw[6], f"0x{raw[6]:02x}"),
    }


def parse_sync_records(data: bytes) -> list[dict] | None:
    """The methods in a DP 54 answer, or None when the data doesn't fit the layout.

    Tuya's reference gives no layout. Read off three DL026HAs on 2026-11-13: 4 bytes per
    method, [hardware number][type][member slot][01]. The hardware numbers ran 0, 1, 2, 3,
    and two members held two fingerprints each. What the last byte means is not known.
    """
    if not data or len(data) % 4:
        return None
    records = []
    for i in range(0, len(data), 4):
        hw_id, cred_type, member_id, flag = data[i : i + 4]
        records.append({
            "hw_id": hw_id,
            "type": CRED_TYPE_NAMES.get(cred_type, f"unknown_{cred_type}"),
            "cred_type": cred_type,
            "member_id": member_id,
            "flag": flag,
        })
    return records


def parse_sync_packets(raws: list[bytes]) -> dict:
    """DP 54 answers: stage 00 packets [00][seq][data], then [01][total].

    The raw packets are kept as hex; `methods` is the decoded list when it fits.
    """
    packets, total, done = [], None, False
    for raw in raws:
        if not raw:
            continue
        if raw[0] == 0x00 and len(raw) >= 2:
            packets.append({"seq": raw[1], "data": raw[2:].hex()})
        elif raw[0] == 0x01:
            done = True
            total = raw[1] if len(raw) >= 2 else None
        else:
            packets.append({"stage": raw[0], "data": raw[1:].hex()})
    answer = {"packets": packets, "finished": done, "total": total}
    in_order = sorted((p for p in packets if "seq" in p), key=lambda p: p["seq"])
    methods = parse_sync_records(b"".join(bytes.fromhex(p["data"]) for p in in_order))
    if methods is not None:
        answer["methods"] = methods
    return answer


def build_delete_payload(cred_type: int, member_id: int, hw_id: int, admin: bool = False) -> bytes:
    """Build DP 2 (unlock_method_delete) RAW payload.

    Adapted from lock_control.py do_delete_method (lines 826-835). Always method 01,
    one named method: method 00 would delete every method the member holds.
    """
    return bytes([
        cred_type,
        0x00,              # stage
        0x01 if admin else 0x00,
        member_id & 0xFF,
        hw_id & 0xFF,
        0x01,              # deletion method: single
    ])


def build_temp_password_payload(
    password_digits: list[int],
    name: str,
    effective_ts: int,
    expiry_ts: int,
    schedule: bytes | None = None,
) -> bytes:
    """Build DP 51 temporary password creation payload."""
    pwd = bytes(password_digits)
    name_bytes = name.encode("utf-8")[:32]
    payload = bytes([len(pwd)]) + pwd
    payload += struct.pack(">I", effective_ts)
    payload += struct.pack(">I", expiry_ts)
    payload += bytes([len(name_bytes)]) + name_bytes
    if schedule:
        payload += schedule
    return payload


def parse_enroll_response(raw: bytes) -> dict:
    """Parse DP 1 enrollment response from device.

    Format: [type:1][stage:1][admin:1][member:1][hw_id:1][count:1][result:1]
    Stages: 0x00=START, 0xFC=PROGRESS, 0xFF=DONE
    """
    if len(raw) < 7:
        return {"raw": raw.hex()}
    return {
        "type": CRED_TYPE_NAMES.get(raw[0], f"0x{raw[0]:02x}"),
        "stage": STAGE_NAMES.get(raw[1], f"0x{raw[1]:02x}"),
        "admin": bool(raw[2]),
        "member_id": raw[3],
        "hw_id": raw[4],
        "count": raw[5],
        "result": "OK" if raw[6] == 0x00 else f"err=0x{raw[6]:02x}",
    }


def parse_dp_value(dp_id: int, dp_type: int, raw: bytes) -> Any:
    """Interpret raw DP value based on known IDs/types."""
    if dp_type == 1:  # BOOL
        return bool(raw[0])
    if dp_type == 2:  # VALUE (4 bytes big-endian)
        if len(raw) >= 4:
            return int.from_bytes(raw[:4], "big")
    if dp_type == 4:  # ENUM
        return raw[0]
    return raw
