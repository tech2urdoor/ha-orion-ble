"""Read what a Tuya Bluetooth lock says in its advertisement.

Until 0.4.11 this module also read each lock's keys, check code and battery out of
Home Assistant's own Tuya integration, which holds what Tuya's cloud knows. 0.4.12
took that out, so that the cloud is not involved at all. A lock's keys now come only from the add screen: made by Home Assistant when
it pairs a lock, or typed in. What is left here is local: the uuid a lock encrypts
into its advert, whether it is a Tuya advert at all, and Tuya's "request connection"
flag. Nothing here makes a network request.
"""

from __future__ import annotations

import hashlib
from typing import Any

FD50_PREFIX = "0000fd50-"
A201_PREFIX = "0000a201-"
MANUFACTURER_ID = 0x07D0

# Tuya's "request connection" flag (tuya_ble_adv_data_connecting_request_set): a device raises it when it
# wants a client to log in, and a login clears it. Protocol 4 (FD50 service data, the DL026HA door locks):
# bit 0x02 of the first byte, by Tuya's BLE SDK (tuya_ble_main.c); 0x49 bound and resting, 0x4B asking.
# Protocol 3 (0x07D0 manufacturer data, the DL101HA padlocks): bit 0x01 of its first byte (0x80 bound,
# 0x81 asking; seen 2026-11-15).
FD50_REQUEST_FLAG = 0x02
A201_REQUEST_FLAG = 0x01


def request_flag(advert: Any) -> bool | None:
    """Whether an advert (a service info or a scanner's copy) raises the request flag; None if it can't say.

    FD50 service data is in the advertisement itself, so a passive scanner's copy carries it. The
    padlocks' 0x07D0 data is in the scan response, which a passive scanner never asks for.
    """
    for suuid, data in (getattr(advert, "service_data", None) or {}).items():
        if str(suuid).lower().startswith(FD50_PREFIX) and data:
            return bool(data[0] & FD50_REQUEST_FLAG)
    data = (getattr(advert, "manufacturer_data", None) or {}).get(MANUFACTURER_ID)
    if data:
        return bool(data[0] & A201_REQUEST_FLAG)
    return None


def decrypt_advert_uuid(service_data: bytes, manufacturer_data: bytes) -> str | None:
    """Recover the device uuid from an FD50 advertisement.

    The key and IV are md5(service data); the ciphertext is bytes 4 to 20 of
    the manufacturer data.
    """
    if not service_data or not manufacturer_data or len(manufacturer_data) < 20:
        return None
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = hashlib.md5(bytes(service_data)).digest()
    decryptor = Cipher(algorithms.AES(key), modes.CBC(key)).decryptor()
    plain = decryptor.update(bytes(manufacturer_data[4:20])) + decryptor.finalize()
    try:
        uuid = plain.decode("ascii").rstrip("\x00")
    except UnicodeDecodeError:
        return None
    return uuid if uuid and uuid.isalnum() else None


def decrypt_a201_uuid(service_data: bytes, manufacturer_data: bytes) -> str | None:
    """Recover the device uuid from an A201 advertisement (the DL101HA padlocks).

    The key and IV are md5 of the service data after its leading 00; the
    ciphertext is bytes 6 to 22 of the manufacturer data. Checked against both
    padlocks' real adverts on 2026-11-14.
    """
    if len(service_data) < 2 or service_data[0] != 0 or len(manufacturer_data) < 22:
        return None
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = hashlib.md5(bytes(service_data[1:])).digest()
    decryptor = Cipher(algorithms.AES(key), modes.CBC(key)).decryptor()
    plain = decryptor.update(bytes(manufacturer_data[6:22])) + decryptor.finalize()
    try:
        uuid = plain.decode("ascii").rstrip("\x00")
    except UnicodeDecodeError:
        return None
    return uuid if uuid and uuid.isalnum() else None


def any_advert_uuid(service_info: Any) -> str | None:
    """Device uuid from an FD50 or an A201 advertisement, or None.

    The add-by-keys step uses this to check typed keys against the lock chosen.
    """
    uuid = advert_uuid(service_info)
    if uuid:
        return uuid
    service_data = None
    for suuid, data in (getattr(service_info, "service_data", None) or {}).items():
        if str(suuid).lower().startswith(A201_PREFIX):
            service_data = data
            break
    manufacturer = (getattr(service_info, "manufacturer_data", None) or {}).get(
        MANUFACTURER_ID
    )
    if service_data is None or manufacturer is None:
        return None
    try:
        return decrypt_a201_uuid(bytes(service_data), bytes(manufacturer))
    except Exception:  # noqa: BLE001 - a malformed advert is just not a match
        return None


def is_tuya_advert(service_info: Any) -> bool:
    """FD50 or A201 service data, or Tuya's manufacturer id: worth offering."""
    for suuid in (getattr(service_info, "service_data", None) or {}):
        if str(suuid).lower().startswith((FD50_PREFIX, A201_PREFIX)):
            return True
    return MANUFACTURER_ID in (getattr(service_info, "manufacturer_data", None) or {})


def advert_uuid(service_info: Any) -> str | None:
    """Device uuid from a Bluetooth service info, or None if it isn't FD50."""
    service_data = None
    for suuid, data in (getattr(service_info, "service_data", None) or {}).items():
        if str(suuid).lower().startswith(FD50_PREFIX):
            service_data = data
            break
    manufacturer = (getattr(service_info, "manufacturer_data", None) or {}).get(
        MANUFACTURER_ID
    )
    if service_data is None or manufacturer is None:
        return None
    try:
        return decrypt_advert_uuid(bytes(service_data), bytes(manufacturer))
    except Exception:  # noqa: BLE001 - a malformed advert is just not a match
        return None
