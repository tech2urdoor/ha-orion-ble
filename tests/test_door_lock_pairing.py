"""Pairing a new or reset DL026HA door lock from the add screen, with no app and no cloud (0.4.6, 2026-11-15).

The simulated lock follows Tuya's BLE SDK (tuya_ble_data_handler.c) rather than a real lock, since no door
lock had been paired this way when these were written: unbound, its FD50 advert carries
frame control 0x41 and its product id in plain text; it answers an unencrypted device info whose body is the
2-byte MTU, and an unencrypted pair checked only against its uuid, 44 bytes, or at least 61 with a beacon key
when its device info says it uses one (flag 0x10). It then logs in under md5(login key). It holds the check
code written as data point 70 and opens only for an unlock carrying it.
"""

from __future__ import annotations

import hashlib
import struct
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from homeassistant.config_entries import SOURCE_USER
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import entity_registry as er

from custom_components.tuya_ble_lock import ble_protocol, ble_session, manage
from custom_components.tuya_ble_lock.const import DOMAIN, STORAGE_KEY_DEVICES

from .conftest import FD50
from .test_simulated_lock import SRAND, SimulatedLock, clock  # noqa: F401 - clock is a fixture

DISCOVERED = "custom_components.tuya_ble_lock.manage.bluetooth.async_discovered_service_info"

# Made up, like every lock in these tests.
NEW_LOCK = {
    "address": "AA:BB:CC:00:00:26",
    "uuid": "eeee5555ffff6666",
    "local_key": "unboundxxxxxxxxx",
    "central": 1,
    "code": b"00000000",
}


def door_advert(bound: bool, product: bytes = b"yjzyyfqc", uuid: str = NEW_LOCK["uuid"]) -> SimpleNamespace:
    """The FD50 advert Tuya's SDK builds: unbound, [0x41][00][00][08] and the product id in plain text."""
    if bound:
        service_data = bytes([0x49, 0x00, 0x00, 0x08]) + bytes(8)  # a bound lock's product id is encrypted
    else:
        service_data = bytes([0x41, 0x00, 0x00, len(product)]) + product
    key = hashlib.md5(service_data).digest()
    enc = Cipher(algorithms.AES(key), modes.CBC(key)).encryptor()
    cipher = enc.update(uuid.encode()) + enc.finalize()
    return SimpleNamespace(
        name="TY",
        address=NEW_LOCK["address"],
        rssi=-60,
        service_data={FD50: service_data},
        manufacturer_data={0x07D0: bytes.fromhex("00000302") + cipher},
        service_uuids=[FD50],
    )


class FactoryDoorLock(SimulatedLock):
    """A DL026HA fresh from its box, set up by Home Assistant."""

    def __init__(self, beacon_key: bool = False) -> None:
        super().__init__(dict(NEW_LOCK))
        self.bound = False
        self.keys = {}
        self.beacon_key = beacon_key
        self.info_requests: list[bytes] = []
        self.pair_frames: list[bytes] = []
        self.paired_with: tuple[str, bytes, str] | None = None
        self.check_code_set: bytes | None = None

    @property
    def advert(self):
        return door_advert(self.bound)

    def _send0(self, code: int, data: bytes, ack_sn: int) -> None:
        raw = ble_protocol.TuyaBleFrame(sn=self.seq.next(), ack_sn=ack_sn, code=code, data=data).to_bytes()
        for part in ble_protocol.fragment(b"\x00" + raw, mtu=20, protocol_version=4):
            self.notify(None, part)

    def _handle(self, frame: dict) -> None:
        cmd, data, flag = frame["cmd"], frame["data"], frame["sec_flag"]
        if flag == 0:
            if self.bound:
                return  # the SDK drops an unencrypted frame once bound
            if cmd == 0x0000:
                self.info_requests.append(data)
                flags = 0x10 if self.beacon_key else 0x00
                self._send0(0x0000, bytes([0, 1, 4, 4, flags, 0]) + SRAND + bytes(20), frame["sn"])
            elif cmd == 0x0001:
                self.pair_frames.append(data)
                if len(data) < (61 if self.beacon_key else 44) or data[:16].decode() != NEW_LOCK["uuid"]:
                    self._send0(0x0001, b"\x01", frame["sn"])
                    return
                uuid, key, dev_id = data[:16].decode(), data[16:22], data[22:44].decode()
                self.paired_with = (uuid, key, dev_id)
                self.bound = True
                self.material = self.login_key = key
                self.keys = {self.f_login: hashlib.md5(key).digest()}
                self._send0(0x0001, b"\x00", frame["sn"])
            return
        if cmd == 0x0000 and flag == self.f_login:
            self.keys[self.f_session] = hashlib.md5(self.material + SRAND).digest()
            self._send(0x0000, bytes(5) + b"\x01" + SRAND + bytes(20), self.f_login, ack_sn=frame["sn"])
            return
        if cmd == 0x0027 and flag == self.f_session:
            dp_id, dp_type, length = struct.unpack(">BBH", data[5:9])
            value = data[9 : 9 + length]
            if dp_id == 70:
                self.dp_writes.append((dp_id, dp_type, value))
                self.check_code_set = value
                self._report(70, 0, value)
                return
            if dp_id == 71 and self.check_code_set:
                # It opens only for the code it was given.
                self.lock["central"] = int.from_bytes(self.check_code_set[:2], "big")
                self.lock["code"] = self.check_code_set[4:12]
        super()._handle(frame)


@pytest.fixture(autouse=True)
def no_settle():
    with patch.object(manage, "SETTLE_SECONDS", 0), patch.object(manage, "VERIFY_GAP_SECONDS", 0):
        yield


def _door_lock(sim):
    async def connect(**kwargs):
        sim.is_connected = True
        sim.pending.clear()
        return sim

    def heard(hass, connectable=True):
        return [sim.advert]

    return (
        patch.object(ble_session.bluetooth, "async_ble_device_from_address",
                     return_value=SimpleNamespace(address=NEW_LOCK["address"], details={})),
        patch.object(ble_session, "establish_connection", side_effect=connect),
        patch(DISCOVERED, side_effect=heard),
    )


@pytest.fixture
def door_lock(clock, proxies):  # noqa: F811 - the clock fixture
    sim = FactoryDoorLock()
    a, b, c = _door_lock(sim)
    with a, b, c:
        yield sim


@pytest.fixture
def beacon_door_lock(clock, proxies):  # noqa: F811 - the clock fixture
    sim = FactoryDoorLock(beacon_key=True)
    a, b, c = _door_lock(sim)
    with a, b, c:
        yield sim


async def _pair_form(hass):
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    return await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "pair"})


async def _pair(hass, name="Bench Lock"):
    result = await _pair_form(hass)
    assert result["type"] is FlowResultType.FORM, result
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"address": NEW_LOCK["address"], "name": name}
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS, result
    await hass.async_block_till_done()
    result = await hass.config_entries.flow.async_configure(result["flow_id"])
    await hass.async_block_till_done()
    return result


def test_an_unbound_door_lock_advert_gives_its_product_and_uuid():
    assert manage.fd50_advert(door_advert(False)) == {
        "uuid": NEW_LOCK["uuid"], "bound": False, "protocol": 4, "product_id": "yjzyyfqc",
    }
    bound = manage.fd50_advert(door_advert(True))
    assert bound["bound"] is True and bound["product_id"] is None and bound["uuid"] == NEW_LOCK["uuid"]
    assert manage.fd50_advert(SimpleNamespace(service_data={}, manufacturer_data={})) is None


def test_a_check_code_payload_is_laid_out_like_the_locks_report_theirs():
    record = {"unlock_prefix": "0001ffff", "check_code": b"12345678".hex()}
    assert manage.check_code_payload(record) == bytes.fromhex("0001ffff") + b"12345678" + bytes.fromhex("00ffff00")
    assert manage.check_code_payload({}) is None
    code = manage.new_check_code()
    assert len(code) == 8 and code.isdigit()


async def test_a_new_door_lock_is_offered_on_the_pair_screen(hass, door_lock):
    result = await _pair_form(hass)
    assert result["type"] is FlowResultType.FORM, result
    labels = result["data_schema"].schema["address"].container
    assert list(labels) == [NEW_LOCK["address"]]
    assert "door lock, not bound" in labels[NEW_LOCK["address"]]


async def test_another_tuya_product_is_not_offered(hass, door_lock):
    with patch(DISCOVERED, side_effect=lambda hass, connectable=True: [door_advert(False, product=b"abcdefgh")]):
        result = await _pair_form(hass)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_unbound_padlocks"


async def test_a_new_door_lock_is_paired_given_a_check_code_and_opens(hass, hass_storage, door_lock):
    result = await _pair(hass)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result

    record = hass_storage[STORAGE_KEY_DEVICES]["data"]["devices"][NEW_LOCK["address"]]
    assert record["product_id"] == "yjzyyfqc"
    assert record["key_source"] == "local_pair"
    assert record["unlock_prefix"] == "0001ffff"
    assert len(bytes.fromhex(record["check_code"])) == 8 and bytes.fromhex(record["check_code"]).isdigit()
    assert record["check_code_written"] == "written and echoed"

    # The SDK's rules: device info is the 2-byte MTU; the pair is uuid + login key + device id, 44 bytes.
    assert door_lock.info_requests == [struct.pack(">H", 20)]
    assert len(door_lock.pair_frames[0]) == 44
    uuid, key, dev_id = door_lock.paired_with
    assert key == bytes.fromhex(record["login_key"]) and dev_id == bytes.fromhex(record["virtual_id"]).decode()
    assert door_lock.check_code_set == manage.check_code_payload(record)

    # An unlock from Home Assistant carries the code the lock was given.
    entity_id = er.async_get(hass).async_get_entity_id("lock", DOMAIN, f"{NEW_LOCK['address']}_lock")
    await hass.services.async_call("lock", "unlock", {"entity_id": entity_id}, blocking=True)
    assert door_lock.unlocked
    unlock = next(value for dp, _, value in door_lock.dp_writes if dp == 71)
    assert unlock[:12] == bytes.fromhex("0001ffff") + bytes.fromhex(record["check_code"])


async def test_a_door_lock_with_a_beacon_key_gets_the_longer_pair(hass, hass_storage, beacon_door_lock):
    result = await _pair(hass)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    pair = beacon_door_lock.pair_frames[0]
    assert len(pair) == 61 and pair[44] == 16


async def test_a_new_door_lock_asleep_is_paired_once_a_touch_wakes_it(hass, hass_storage, door_lock, proxies):
    # 2026-11-20: an unbound DL026HA went quiet about 30 s after its batteries went in,
    # and the pair connected blind and timed out three times. 0.4.11 waits to hear it afresh after a touch.
    import asyncio

    proxies.awake = False
    result = await _pair_form(hass)
    flow_id = result["flow_id"]
    result = await hass.config_entries.flow.async_configure(flow_id, {"address": NEW_LOCK["address"], "name": "Asleep"})
    assert result["type"] is FlowResultType.SHOW_PROGRESS, result
    assert result["progress_action"] == "pair_wake"
    loop = asyncio.get_running_loop()
    end = loop.time() + 2
    while proxies.polls <= 20:
        assert loop.time() < end, "timed out"
        await asyncio.sleep(0.005)
    assert door_lock.info_requests == [] and door_lock.pair_frames == [], "nothing goes to a lock no proxy hears"

    proxies.awake = True  # the touch
    await hass.async_block_till_done()
    result = await hass.config_entries.flow.async_configure(flow_id)
    if result["type"] is FlowResultType.SHOW_PROGRESS:
        await hass.async_block_till_done()
        result = await hass.config_entries.flow.async_configure(flow_id)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    assert door_lock.bound
    assert hass_storage[STORAGE_KEY_DEVICES]["data"]["devices"][NEW_LOCK["address"]]["key_source"] == "local_pair"


async def test_a_padlock_pair_is_unchanged_by_the_door_lock_path(hass, door_lock):
    # A padlock's record gets no check code, and a padlock is never sent data point 70.
    assert await manage.async_write_check_code(hass, NEW_LOCK["address"], {}, {"protocol_version": 3}) == {}
