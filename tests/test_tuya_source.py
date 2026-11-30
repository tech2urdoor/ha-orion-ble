"""What a lock says in its advert. Until 0.4.11 tuya_source also read keys out of the Tuya integration."""

from __future__ import annotations

from custom_components.tuya_ble_lock import tuya_source
from custom_components.tuya_ble_lock.tuya_source import advert_uuid

from .conftest import LOCK_A, LOCK_B, advert


def test_advert_uuid_decodes():
    assert advert_uuid(advert(LOCK_A)) == LOCK_A["uuid"]
    assert advert_uuid(advert(LOCK_B)) == LOCK_B["uuid"]


def test_advert_uuid_rejects_other_adverts():
    info = advert(LOCK_A)
    info.service_data = {"0000a201-0000-1000-8000-00805f9b34fb": b"\x00" * 10}
    assert advert_uuid(info) is None
    info = advert(LOCK_A)
    info.manufacturer_data = {0x07D0: b"\x00" * 8}
    assert advert_uuid(info) is None
    info = advert(LOCK_A)
    info.manufacturer_data = {0x004C: b"\x00" * 24}
    assert advert_uuid(info) is None


def test_nothing_reads_the_tuya_integration_any_more():
    # 0.4.12: nothing is read from the Tuya cloud.
    for gone in ("build_record", "find_device_by_uuid", "cloud_battery", "tuya_loaded", "parse_check_code"):
        assert not hasattr(tuya_source, gone), gone
