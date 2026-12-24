"""Setting a padlock up with no Tuya at all, and managing its fingerprints, from Home Assistant (0.4.0).

The simulated padlock follows what a DL101HA on firmware 2.8 did from a computer on 2026-11-14:
unbound, it answers an unencrypted device info and an unencrypted pair carrying uuid + login key +
device id, then answers to that key alone; enrol (data point 1) reports STARTED, IN_PROGRESS a press
and COMPLETE with hardware number 60; delete (2) answers 7 bytes ending FF; the list (54) comes as
00 00 [hw][03][member][01]... and a closing 01 [count]; unbind (0x0005) wipes it. It ignores a data point
write whose frame version is not 2, as that padlock did. The touch on the pad a real one needs before an
enrol or delete can't be simulated; the test checks the link is fresh instead.
"""

from __future__ import annotations

import asyncio
import hashlib
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from homeassistant.config_entries import SOURCE_USER
from homeassistant.core import callback
from homeassistant.data_entry_flow import FlowResultType
from homeassistant.helpers import device_registry as dr

from custom_components.tuya_ble_lock import ble_protocol, ble_session, manage
from custom_components.tuya_ble_lock.const import (
    CRED_FINGERPRINT, DOMAIN, STORAGE_KEY_DEVICES, STORAGE_KEY_SILENT,
)
from custom_components.tuya_ble_lock.unanswered import LoginFailure

from .conftest import background_done, tuya_device
from .test_keys_flow import PADLOCK, padlock_advert
from .test_padlock import LOG, SimulatedPadlock
from .test_simulated_lock import SRAND, clock  # noqa: F401 - clock is a fixture

DISCOVERED = "custom_components.tuya_ble_lock.manage.bluetooth.async_discovered_service_info"


def advert(bound: bool):
    info = padlock_advert(PADLOCK)
    maker = bytearray(info.manufacturer_data[0x07D0])
    maker[0] = (maker[0] | 0x80) if bound else (maker[0] & 0x7F)
    info.manufacturer_data = {0x07D0: bytes(maker)}
    return info


class FactoryPadlock(SimulatedPadlock):
    """A padlock that starts unbound and is set up by Home Assistant."""

    def __init__(self) -> None:
        super().__init__({"local_key": "unboundxxxxxxxxx", "address": PADLOCK["address"]})
        self.bound = False
        self.keys = {}
        self.paired_with: tuple[str, bytes, str] | None = None
        self.answer_pair = True
        self.fingerprints: dict[int, int] = {}  # hardware number -> member
        self.write_versions: list[int] = []
        self._version = 0
        self.connects = 0
        self.ignored_writes = 0
        # A DL101HA on firmware 2.8 (2026-11-14) never answered an unbind: it dropped the link, and its
        # adverts went on saying bound for a minute or so before they said not bound.
        self.answer_unbind = True
        self.hear_unbind = True
        self.stale_adverts = 0

    @property
    def advert(self):
        if self.stale_adverts > 0:
            self.stale_adverts -= 1
            return advert(True)
        return advert(self.bound)

    async def write_gatt_char(self, uuid, data, response=False):
        data = bytes(data)
        seq, pos = ble_protocol.decode_varint(data, 0)
        if seq == 0:
            _total, pos = ble_protocol.decode_varint(data, pos)
            self._version = data[pos] >> 4
        await super().write_gatt_char(uuid, data, response)

    def _send0(self, code: int, data: bytes, ack_sn: int) -> None:
        raw = ble_protocol.TuyaBleFrame(sn=self.seq.next(), ack_sn=ack_sn, code=code, data=data).to_bytes()
        for part in ble_protocol.fragment(b"\x00" + raw, mtu=20, protocol_version=3):
            self.notify(None, part)

    def _handle(self, frame: dict) -> None:
        cmd, data, flag = frame["cmd"], frame["data"], frame["sec_flag"]
        if flag == 0:
            if cmd == 0x0000:
                self._send0(0x0000, bytes(5) + bytes([self.bound]) + SRAND + bytes(20), frame["sn"])
            elif cmd == 0x0001 and self.bound:
                self._send0(0x0001, b"\x02", frame["sn"])
            elif cmd == 0x0001:
                uuid, key, dev_id = data[:16].decode(), data[16:22], data[22:44].decode()
                assert uuid == PADLOCK["uuid"], "the pair must carry the advertised uuid"
                self.paired_with = (uuid, key, dev_id)
                self.bound = True
                self.material = self.login_key = key
                self.keys = {self.f_login: hashlib.md5(key).digest()}
                if self.answer_pair:
                    self._send0(0x0001, b"\x00", frame["sn"])
            return
        if cmd == 0x0000 and flag == self.f_login and self.bound and not data:
            self.keys[self.f_session] = hashlib.md5(self.material + SRAND).digest()
            self._send(0x0000, bytes(5) + b"\x01" + SRAND + bytes(20), self.f_login, ack_sn=frame["sn"])
            return
        if cmd == 0x0002 and flag == self.f_session:
            self.write_versions.append(self._version)
            if self._version != 2:
                self.ignored_writes += 1  # a DL101HA on firmware 2.8 acknowledged nothing at version 3
                return
            dp_id, length = data[0], data[2]
            value = data[3 : 3 + length]
            if dp_id in (1, 2, 54):
                self.dp_writes.append((dp_id, data[1], value))
                self._send(0x0002, b"\x00", self.f_session, ack_sn=frame["sn"])
                self._fingerprint_dp(dp_id, value)
                return
        if cmd == 0x0005 and flag == self.f_session:
            if not self.hear_unbind:
                return
            if self.answer_unbind:
                self._send(0x0005, b"\x00", self.f_session, ack_sn=frame["sn"])
            else:
                self.is_connected = False
            self.fingerprints.clear()
            self.bound = False
            self.keys.pop(self.f_login, None)
            return
        super()._handle(frame)

    def _fingerprint_dp(self, dp_id: int, value: bytes) -> None:
        if dp_id == 1 and value[1] == 0x00:  # enrol, stage start
            admin, member = value[2], value[3]
            hw = 60
            while hw in self.fingerprints:
                hw += 1
            self._report(1, 0, bytes([3, 0x00, admin, member, 0, 5, 0]))
            for press in range(1, 5):
                self._report(1, 0, bytes([3, 0xFC, admin, member, 0, press, 0]))
            self.fingerprints[hw] = member
            self._report(1, 0, bytes([3, 0xFF, admin, member, hw, 0, 0]))
        elif dp_id == 2:
            hw = value[4]
            found = self.fingerprints.get(hw) == value[3]
            if found:
                del self.fingerprints[hw]
            self._report(2, 0, value[:6] + (b"\xff" if found else b"\x01"))
        elif dp_id == 54 and value == bytes.fromhex("030102"):
            records = b"".join(bytes([hw, 3, member, 1]) for hw, member in sorted(self.fingerprints.items()))
            if records:
                self._report(54, 0, b"\x00\x00" + records)
            self._report(54, 0, bytes([1, len(self.fingerprints)]))


@pytest.fixture(autouse=True)
def no_settle():
    with (
        patch.object(manage, "SETTLE_SECONDS", 0),
        patch.object(manage, "VERIFY_GAP_SECONDS", 0),
        patch.object(manage, "UNBIND_POLL_SECONDS", 0.001),
    ):
        yield


@pytest.fixture
def padlock(clock):  # noqa: F811 - the clock fixture
    sim = FactoryPadlock()

    async def connect(**kwargs):
        sim.connects += 1
        sim.is_connected = True
        sim.pending.clear()
        return sim

    def heard(hass, connectable=True):
        return [sim.advert]

    with (
        patch.object(ble_session.bluetooth, "async_ble_device_from_address",
                     return_value=SimpleNamespace(address=PADLOCK["address"], details={})),
        patch.object(ble_session, "establish_connection", side_effect=connect),
        patch(DISCOVERED, side_effect=heard),
    ):
        yield sim


def _store(hass_storage) -> dict:
    return hass_storage[STORAGE_KEY_DEVICES]["data"]


async def _pair(hass, name="Test Padlock A"):
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    assert result["type"] is FlowResultType.MENU
    assert result["menu_options"] == ["pair", "keys"]
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "pair"})
    assert result["type"] is FlowResultType.FORM, result
    assert result["step_id"] == "pair"
    result = await hass.config_entries.flow.async_configure(
        result["flow_id"], {"address": PADLOCK["address"], "name": name}
    )
    assert result["type"] is FlowResultType.SHOW_PROGRESS, result
    await hass.async_block_till_done()
    result = await hass.config_entries.flow.async_configure(result["flow_id"])
    await hass.async_block_till_done()
    return result


async def test_a_reset_padlock_is_paired_with_keys_home_assistant_made(hass, hass_storage, padlock):
    result = await _pair(hass)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result

    data = _store(hass_storage)
    record = data["devices"][PADLOCK["address"]]
    assert data.get("pending") == {}
    assert record["key_source"] == "local_pair"
    assert record["product_id"] == "etn50s9o"
    assert record["name"] == "Test Padlock A"
    assert "verified" in record
    # The padlock holds exactly the keys stored, and its uuid came from its own advert.
    uuid, key, dev_id = padlock.paired_with
    assert key == bytes.fromhex(record["login_key"]) == record["local_key"][:6].encode()
    assert dev_id == bytes.fromhex(record["virtual_id"]).decode()
    assert uuid == record["uuid"] == PADLOCK["uuid"]
    assert len(record["local_key"]) == 16 and record["local_key"].isalnum()
    assert padlock.bound

    entry = hass.config_entries.async_entries(DOMAIN)[0]
    assert PADLOCK["address"] in entry.runtime_data.coordinators


async def test_a_lost_pair_answer_is_proven_by_logging_in(hass, hass_storage, padlock):
    padlock.answer_pair = False
    result = await _pair(hass)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    assert PADLOCK["address"] in _store(hass_storage)["devices"]


async def test_a_failed_pair_keeps_its_keys_and_the_next_try_reuses_them(hass, hass_storage, padlock):
    real_handle = padlock._handle

    def deaf(frame):  # hears nothing: no answer, no pair
        return None

    padlock._handle = deaf
    result = await _pair(hass)
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "pair_failed"
    kept = _store(hass_storage)["pending"][PADLOCK["address"]]
    assert PADLOCK["address"] not in _store(hass_storage)["devices"]

    padlock._handle = real_handle
    result = await _pair(hass, name="Second try")
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    record = _store(hass_storage)["devices"][PADLOCK["address"]]
    assert record["local_key"] == kept["local_key"]
    assert record["virtual_id"] == kept["virtual_id"]
    assert record["name"] == "Second try"


async def test_a_padlock_bound_to_someone_else_is_not_offered(hass, padlock):
    padlock.bound = True
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "pair"})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_unbound_padlocks"


SCANNER_DEVICES = "custom_components.tuya_ble_lock.manage.bluetooth.async_scanner_devices_by_address"


def _without_maker_data(info):
    return SimpleNamespace(name=info.name, address=info.address, rssi=-78, service_data=info.service_data,
                           manufacturer_data={}, service_uuids=info.service_uuids)


def _copy_heard_by(info, heard_at: float, rssi: int):
    return SimpleNamespace(
        scanner=SimpleNamespace(discovered_device_timestamps={PADLOCK["address"]: heard_at}),
        advertisement=SimpleNamespace(local_name=info.name, rssi=rssi, service_data=info.service_data,
                                      manufacturer_data=info.manufacturer_data, service_uuids=info.service_uuids),
    )


async def test_a_reset_padlock_is_offered_when_the_kept_advert_lacks_its_maker_data(hass, hass_storage, padlock):
    # A reset DL101HA, 2026-11-20: Home Assistant kept the copies from two proxies, which carried the A201
    # service data but no 0x07D0 data, so Pair offered nothing. A third proxy had it all.
    # The freshest full copy counts, not the strongest: a stale one from before the reset still says bound.
    copies = [_copy_heard_by(advert(True), heard_at=100.0, rssi=-50),
              _copy_heard_by(advert(False), heard_at=500.0, rssi=-79)]
    with (
        patch(DISCOVERED, side_effect=lambda hass, connectable=True: [_without_maker_data(padlock.advert)]),
        patch(SCANNER_DEVICES, return_value=copies),
    ):
        result = await _pair(hass, name="Padlock")
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    record = _store(hass_storage)["devices"][PADLOCK["address"]]
    assert record["key_source"] == "local_pair"
    assert record["uuid"] == PADLOCK["uuid"]
    assert padlock.bound


async def test_a_padlock_no_proxy_has_maker_data_for_is_not_offered(hass, padlock):
    with (
        patch(DISCOVERED, side_effect=lambda hass, connectable=True: [_without_maker_data(padlock.advert)]),
        patch(SCANNER_DEVICES, return_value=[]),
    ):
        result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
        result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "pair"})
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "no_unbound_padlocks"


async def test_a_paired_padlock_ignores_the_tuya_integration(hass, hass_storage, padlock, tuya_entry):
    # Tuya's cloud still holds the padlock under its uuid, with the keys it had before the reset.
    old = dict(PADLOCK, local_key="tuyaOLDkeyXXXXXX", central=1, code=b"00000000")
    tuya_entry.runtime_data.manager.device_map[old["id"]] = tuya_device(
        old, product_id="etn50s9o", category="ms", status={"residual_electricity": 1}
    )
    result = await _pair(hass)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    before = dict(_store(hass_storage)["devices"][PADLOCK["address"]])
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    await hass.config_entries.async_reload(entry.entry_id)
    await hass.async_block_till_done()
    assert _store(hass_storage)["devices"][PADLOCK["address"]] == before


# ---- Configure: fingerprints and unbinding ----


async def _open_lock_menu(hass):
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    result = await hass.config_entries.options.async_init(entry.entry_id)
    assert result["type"] is FlowResultType.FORM, result
    assert result["step_id"] == "init"
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"lock": PADLOCK["address"]})
    assert result["type"] is FlowResultType.MENU, result
    return result


async def _through_progress(hass, result):
    assert result["type"] is FlowResultType.SHOW_PROGRESS, result
    await hass.async_block_till_done()
    return await hass.config_entries.options.async_configure(result["flow_id"])


async def _choose(hass, result, step):
    return await hass.config_entries.options.async_configure(result["flow_id"], {"next_step_id": step})


async def test_configure_lists_adds_and_deletes_fingerprints(hass, hass_storage, padlock):
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    result = await _open_lock_menu(hass)
    assert result["menu_options"] == [
        "list_fingerprints", "add_fingerprint", "delete_fingerprint", "unbind", "finish",
    ]

    # Add: the padlock enrols, and Home Assistant names the new fingerprint.
    result = await _choose(hass, result, "add_fingerprint")
    assert result["step_id"] == "add_fingerprint"
    connects = padlock.connects
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"member_id": "1", "label": "Right thumb"}
    )
    # First the screen asks for a touch to wake the padlock; it then says not to press until the lock is ready.
    assert result["progress_action"] == "enrol_wake", result
    result = await _through_progress(hass, result)
    assert result["step_id"] == "result", result
    assert "fingerprint 60, member 1" in result["description_placeholders"]["message"]
    assert padlock.fingerprints == {60: 1}
    assert padlock.connects == connects + 1  # a fresh link, made after the touch
    assert padlock.ignored_writes == 0 and set(padlock.write_versions) == {2}
    store = hass.data[DOMAIN]["credential_store"]
    [cred] = store.get_credentials_for_lock(PADLOCK["address"])
    assert (cred.hw_id, cred.member_id, cred.name) == (60, 1, "Right thumb")

    # List, read from the padlock itself, carries the name given here.
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.MENU
    result = await _through_progress(hass, await _choose(hass, result, "list_fingerprints"))
    assert "Fingerprint 60 (member 1), Right thumb" in result["description_placeholders"]["message"]

    # Delete: pick it from the padlock's own list, then what is left is read on the same link.
    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    result = await _through_progress(hass, await _choose(hass, result, "delete_fingerprint"))
    assert result["step_id"] == "delete_pick", result
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"fingerprint": "60"})
    result = await _through_progress(hass, result)
    message = result["description_placeholders"]["message"]
    assert message.startswith("Deleted: fingerprint 60"), message
    assert "No fingerprints." in message
    assert padlock.fingerprints == {}
    assert store.get_credentials_for_lock(PADLOCK["address"]) == []

    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    result = await _choose(hass, result, "finish")
    assert result["type"] is FlowResultType.CREATE_ENTRY


async def test_stored_events_are_answered_00_except_while_a_fingerprint_is_added(hass, hass_storage, padlock):
    # A DL101HA on firmware 2.8, 2026-11-20: answered empty, a stored event came back at every login, just as an
    # unlock went, which may have lost one. 0.4.7 answers 00 so the padlock drops it,
    # but keeps empty answers during an add or delete, the path proven on 2026-11-14 (one enrolment run
    # under 00 answers from a computer took every press as a wrong finger).
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    # The startup read logs in too, in the background; it answers 00 as it should, so let it finish first.
    await background_done(hass)
    padlock.log = [LOG[1]]
    padlock.acks.clear()
    result = await _choose(hass, await _open_lock_menu(hass), "add_fingerprint")
    result = await hass.config_entries.options.async_configure(
        result["flow_id"], {"member_id": "1", "label": "Right thumb"}
    )
    result = await _through_progress(hass, result)
    assert padlock.fingerprints == {60: 1}
    during = [data for cmd, _, data in padlock.acks if cmd == 0x8003]
    assert during and set(during) == {b""}
    assert padlock.log == [LOG[1]]

    padlock.acks.clear()
    coordinator = hass.config_entries.async_entries(DOMAIN)[0].runtime_data.coordinators[PADLOCK["address"]]
    assert coordinator._session.plain_answers is False
    await coordinator.async_refresh()
    await hass.async_block_till_done()
    assert {data for cmd, _, data in padlock.acks if cmd == 0x8003} == {b"\x00"}
    assert padlock.log == []


async def test_the_add_screen_says_press_now_only_once_the_lock_is_ready(hass, hass_storage, padlock):
    # A DL101HA on firmware 2.8, 2026-11-14: presses made straight after Submit counted as wrong fingers
    # until the lock started the enrolment, so the screen says to wait for the lock.
    # A DL101HA on firmware 2.1, the same day: the add timed out just as the padlock woke, so 0.4.3 first asks
    # for a touch and says so until a proxy hears it (enrol_wake), then says not to press (enrol_wait).
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    result = await _choose(hass, await _open_lock_menu(hass), "add_fingerprint")
    wake, woken = asyncio.Event(), asyncio.Event()
    ready, started = asyncio.Event(), asyncio.Event()
    finish = asyncio.Event()

    async def enrol(coordinator, member_id, on_report=None, on_awake=None, **kwargs):
        await wake.wait()
        on_awake()
        woken.set()
        await ready.wait()
        on_report({"stage": "STARTED", "count": 5})
        started.set()
        await finish.wait()
        on_report({"stage": "IN_PROGRESS"})
        final = {"stage": "COMPLETE", "hw_id": 61, "result": 0xFF}
        on_report(final)
        return [{"stage": "STARTED", "count": 5}, {"stage": "IN_PROGRESS"}, final]

    changed = []
    hass.bus.async_listen("data_entry_flow_progressed", callback(lambda event: changed.append(event.data)))
    with patch.object(manage, "async_enrol_fingerprint", enrol), patch.object(manage, "enrolment_finished", lambda f: f and f.get("stage") == "COMPLETE"):
        flow_id = result["flow_id"]
        result = await hass.config_entries.options.async_configure(flow_id, {"member_id": "1"})
        assert result["progress_action"] == "enrol_wake"
        before = len(changed)
        wake.set()
        await woken.wait()
        assert len(changed) > before, "the frontend must be told the padlock is awake"
        result = await hass.config_entries.options.async_configure(flow_id)
        assert result["progress_action"] == "enrol_wait"
        ready.set()
        await started.wait()
        # (No async_block_till_done here: the enrolment is still waiting for presses.)
        # The frontend is told to fetch the flow again, and a fetch shows the new text.
        assert any(e.get("flow_id") == flow_id and e.get("refresh") for e in changed), changed
        result = await hass.config_entries.options.async_configure(flow_id)
        assert result["type"] is FlowResultType.SHOW_PROGRESS
        assert result["progress_action"] == "enrol_press"
        finish.set()
        result = await _through_progress(hass, result)
    assert result["step_id"] == "result", result
    assert "fingerprint 61, member 1" in result["description_placeholders"]["message"]


async def test_the_press_now_screen_counts_each_press_the_lock_takes(hass, hass_storage, padlock):
    # As in the Smart Life app, each press shows as it registers, with the lock's light.
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    result = await _choose(hass, await _open_lock_menu(hass), "add_fingerprint")
    ready, pressed = asyncio.Event(), asyncio.Event()
    go_on, finish = asyncio.Event(), asyncio.Event()

    async def enrol(coordinator, member_id, on_report=None, **kwargs):
        await asyncio.sleep(0)
        on_report({"stage": "STARTED", "count": 5, "result": "OK"})
        ready.set()
        await go_on.wait()
        on_report({"stage": "IN_PROGRESS", "count": 2, "result": "OK"})
        pressed.set()
        await finish.wait()
        final = {"stage": "COMPLETE", "hw_id": 60, "result": "OK"}
        on_report(final)
        return [final]

    changed = []
    hass.bus.async_listen("data_entry_flow_progressed", callback(lambda event: changed.append(event.data)))
    with patch.object(manage, "async_enrol_fingerprint", enrol), patch.object(manage, "enrolment_finished", lambda f: f and f.get("stage") == "COMPLETE"):
        flow_id = result["flow_id"]
        result = await hass.config_entries.options.async_configure(flow_id, {"member_id": "1"})
        await ready.wait()
        result = await hass.config_entries.options.async_configure(flow_id)
        assert result["progress_action"] == "enrol_press"
        assert result["description_placeholders"]["presses"] == "Presses taken: none yet."
        before = len(changed)
        go_on.set()
        await pressed.wait()
        assert len(changed) > before, "the frontend must be told to fetch the new count"
        result = await hass.config_entries.options.async_configure(flow_id)
        assert result["description_placeholders"]["presses"] == "Presses taken: 2 of 5."
        finish.set()
        result = await _through_progress(hass, result)
    assert "fingerprint 60, member 1" in result["description_placeholders"]["message"], result


async def test_the_member_field_lists_members_and_takes_a_typed_number(hass, hass_storage, padlock):
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    store = hass.data[DOMAIN]["credential_store"]
    await store.async_add_member("Alex", member_id=1)
    await store.async_add_member("Support worker", member_id=2)
    result = await _choose(hass, await _open_lock_menu(hass), "add_fingerprint")
    [field] = [f for f in result["data_schema"].schema if str(f) == "member_id"]
    config = result["data_schema"].schema[field].config
    assert [(o["value"], o["label"]) for o in config["options"]] == [
        ("1", "Alex (member 1)"), ("2", "Support worker (member 2)"),
    ]
    assert config["custom_value"] is True
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"member_id": "abc"})
    assert result["type"] is FlowResultType.FORM and result["errors"] == {"member_id": "bad_member"}
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"member_id": "101"})
    assert result["errors"] == {"member_id": "bad_member"}
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_configure_unbinds_a_padlock_and_takes_it_out(hass, hass_storage, padlock):
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    padlock.fingerprints = {60: 1}
    result = await _choose(hass, await _open_lock_menu(hass), "unbind")
    assert result["step_id"] == "unbind"

    # Not ticked: nothing is sent.
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"confirm": False})
    assert result["type"] is FlowResultType.MENU
    assert padlock.bound

    result = await _choose(hass, result, "unbind")
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"confirm": True})
    result = await _through_progress(hass, result)
    assert result["step_id"] == "result_end", result
    assert not padlock.bound and padlock.fingerprints == {}
    await hass.async_block_till_done()

    assert PADLOCK["address"] not in _store(hass_storage)["devices"]
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    devices = dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
    assert not [d for d in devices if (DOMAIN, PADLOCK["address"]) in d.identifiers]
    assert PADLOCK["address"] not in entry.runtime_data.coordinators

    result = await hass.config_entries.options.async_configure(result["flow_id"], {})
    assert result["type"] is FlowResultType.CREATE_ENTRY

    # It is offered for pairing again, as not bound.
    result = await _pair(hass, name="Again")
    assert result["type"] is FlowResultType.ABORT and result["reason"] == "device_added", result
    assert _store(hass_storage)["devices"][PADLOCK["address"]]["name"] == "Again"


async def _unbind(hass):
    result = await _choose(hass, await _open_lock_menu(hass), "unbind")
    result = await hass.config_entries.options.async_configure(result["flow_id"], {"confirm": True})
    return await _through_progress(hass, result)


async def test_an_unbind_with_no_answer_counts_once_the_padlock_says_not_bound(hass, hass_storage, padlock):
    # A DL101HA on firmware 2.8, unbound from Home Assistant on 2026-11-14: no answer, then NOT BOUND about
    # 90 s later.
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    store = hass.data[DOMAIN]["credential_store"]
    await store.async_add_credential(1, PADLOCK["address"], CRED_FINGERPRINT, 60, "Right thumb")
    padlock.answer_unbind = False
    padlock.stale_adverts = 5
    result = await _unbind(hass)
    assert result["step_id"] == "result_end", result
    assert "is unbound" in result["description_placeholders"]["message"]
    assert padlock.stale_adverts == 0  # it went on listening past the stale adverts
    await hass.async_block_till_done()
    assert PADLOCK["address"] not in _store(hass_storage)["devices"]
    assert store.get_credentials_for_lock(PADLOCK["address"]) == []


async def test_an_unbound_padlock_leaves_no_record_of_its_silence(hass, hass_storage, padlock):
    # 0.4.22. A read that fails while the padlock is resetting starts a count of its silence, which would still be
    # there when it is paired again.
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    coordinator = hass.config_entries.async_entries(DOMAIN)[0].runtime_data.coordinators[PADLOCK["address"]]
    padlock.answer_unbind = False
    wait_unbound = manage.async_wait_unbound

    async def read_fails_meanwhile(*args):
        coordinator._login_ended(LoginFailure.NO_ANSWER)
        await hass.async_block_till_done()
        assert PADLOCK["address"] in hass_storage[STORAGE_KEY_SILENT]["data"]
        return await wait_unbound(*args)

    with patch.object(manage, "async_wait_unbound", read_fails_meanwhile):
        result = await _unbind(hass)
    assert "is unbound" in result["description_placeholders"]["message"]
    await hass.async_block_till_done()
    assert hass_storage[STORAGE_KEY_SILENT]["data"] == {}


async def test_an_unbind_with_no_answer_while_still_bound_removes_nothing(hass, hass_storage, padlock):
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    padlock.answer_unbind = padlock.hear_unbind = False
    padlock.fingerprints = {60: 1}
    with patch.object(manage, "UNBIND_WAIT_SECONDS", 0.01):
        result = await _unbind(hass)
    assert result["step_id"] == "result", result
    message = result["description_placeholders"]["message"]
    assert "didn't answer the unbind" in message and "Nothing was removed" in message
    assert padlock.bound and padlock.fingerprints == {60: 1}
    assert PADLOCK["address"] in _store(hass_storage)["devices"]
    hass.config_entries.options.async_abort(result["flow_id"])


async def test_a_failed_login_after_the_pair_is_tried_again(hass, hass_storage, padlock):
    # A DL101HA on firmware 2.8, the same day: the pair took, the login that followed failed, the same login passed later.
    real = manage.async_verify_keys
    calls = []

    async def flaky(*args, **kwargs):
        calls.append(1)
        if len(calls) == 1:
            raise TimeoutError("no answer to the login")
        return await real(*args, **kwargs)

    with patch.object(manage, "async_verify_keys", flaky):
        result = await _pair(hass)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    assert len(calls) == 2
    assert _store(hass_storage)["devices"][PADLOCK["address"]]["key_source"] == "local_pair"


async def _until(predicate, limit=2.0):
    loop = asyncio.get_running_loop()
    end = loop.time() + limit
    while not predicate():
        assert loop.time() < end, "timed out"
        await asyncio.sleep(0.005)


async def test_a_sleeping_padlock_is_paired_once_a_touch_wakes_it(hass, hass_storage, padlock, proxies):
    # A DL101HA on firmware 2.1, 2026-11-14: the pair connected blind to a padlock that had gone quiet, timed
    # out after a minute, and it woke just after. 0.4.3 asks for a touch and waits to hear it.
    proxies.awake = False
    result = await hass.config_entries.flow.async_init(DOMAIN, context={"source": SOURCE_USER})
    result = await hass.config_entries.flow.async_configure(result["flow_id"], {"next_step_id": "pair"})
    flow_id = result["flow_id"]
    result = await hass.config_entries.flow.async_configure(flow_id, {"address": PADLOCK["address"], "name": "Asleep"})
    assert result["type"] is FlowResultType.SHOW_PROGRESS, result
    assert result["progress_action"] == "pair_wake"
    await _until(lambda: proxies.polls > 20)
    assert padlock.connects == 0, "nothing may be sent to a padlock no proxy hears"
    assert not padlock.bound

    # The pair is held until the screen has been read. Home Assistant moves the flow on by itself when a pair ends,
    # and a read at that very moment finished the flow twice.
    held, read = asyncio.Event(), asyncio.Event()
    pair = manage.async_pair_padlock

    async def pair_once_read(*args, **kwargs):
        held.set()
        await read.wait()
        return await pair(*args, **kwargs)

    with patch.object(manage, "async_pair_padlock", pair_once_read):
        proxies.awake = True  # the touch
        try:
            await _until(held.is_set)
            screen = await hass.config_entries.flow.async_configure(flow_id)
        finally:
            read.set()  # or a failure here would leave the pair waiting, and the test's teardown with it
        await hass.async_block_till_done()
    assert screen["type"] is FlowResultType.SHOW_PROGRESS, screen
    assert screen["progress_action"] == "pairing"
    result = await hass.config_entries.flow.async_configure(flow_id)
    assert result["type"] is FlowResultType.CREATE_ENTRY, result
    assert padlock.bound
    assert _store(hass_storage)["devices"][PADLOCK["address"]]["key_source"] == "local_pair"


async def test_a_padlock_that_never_wakes_is_left_alone_and_the_screen_says_so(hass, hass_storage, padlock, proxies):
    proxies.awake = False
    with patch.object(manage, "WAKE_WAIT_SECONDS", 0.05):
        result = await _pair(hass, name="Asleep")
    assert result["type"] is FlowResultType.ABORT
    assert result["reason"] == "pair_failed"
    answer = result["description_placeholders"]["answer"]
    assert answer.startswith("Asleep didn't wake") and "Touch its pad" in answer, answer
    assert padlock.connects == 0 and not padlock.bound
    assert PADLOCK["address"] in _store(hass_storage)["pending"]  # its keys are kept for the next try


async def test_the_add_waits_for_the_padlock_to_wake_before_it_connects(hass, hass_storage, padlock, proxies):
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    result = await _choose(hass, await _open_lock_menu(hass), "add_fingerprint")
    connects = padlock.connects
    proxies.awake = False
    flow_id = result["flow_id"]
    result = await hass.config_entries.options.async_configure(flow_id, {"member_id": "1", "label": "Thumb"})
    assert result["progress_action"] == "enrol_wake", result
    polls = proxies.polls
    await _until(lambda: proxies.polls > polls + 20)
    assert padlock.connects == connects and padlock.fingerprints == {}
    result = await hass.config_entries.options.async_configure(flow_id)
    assert result["progress_action"] == "enrol_wake"

    proxies.awake = True
    result = await _through_progress(hass, result)
    assert "fingerprint 60, member 1" in result["description_placeholders"]["message"], result
    assert padlock.fingerprints == {60: 1}
    assert padlock.connects == connects + 1


async def test_reading_the_list_of_a_padlock_that_never_wakes_says_so(hass, hass_storage, padlock, proxies):
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    result = await _open_lock_menu(hass)
    padlock.is_connected = False
    coordinator = hass.config_entries.async_entries(DOMAIN)[0].runtime_data.coordinators[PADLOCK["address"]]
    await coordinator._session.async_disconnect()
    proxies.awake = False
    with patch.object(manage, "WAKE_WAIT_SECONDS", 0.05):
        result = await _through_progress(hass, await _choose(hass, result, "list_fingerprints"))
    message = result["description_placeholders"]["message"]
    assert message.startswith("Couldn't read the list:") and "didn't wake" in message, message


async def test_a_door_lock_heard_lately_is_connected_to_straight_away(hass, proxies):
    # The three door locks in use are heard every second: no touch is asked for, and nothing waits.
    awake = []
    proxies.awake = False  # heard just now, and not again
    await manage.async_wake(hass, "AA:BB:CC:00:00:01", {"product_id": "yjzyyfqc"}, "Test Door A", lambda: awake.append(1))
    assert awake == [1] and proxies.polls == 1  # one look at when it was last heard
    assert not manage.needs_wake(hass, "AA:BB:CC:00:00:01", {"product_id": "yjzyyfqc"})


async def test_a_door_lock_no_proxy_has_heard_is_not_waited_for(hass, proxies):
    # Connecting then fails with its own error, as before 0.4.11.
    awake = []
    proxies.never_heard = True
    await manage.async_wake(hass, "AA:BB:CC:00:00:01", {"product_id": "yjzyyfqc"}, "Test Door A", lambda: awake.append(1))
    assert awake == [1]


async def test_a_door_lock_gone_quiet_waits_for_a_touch(hass, proxies):
    # A DL026HA, 2026-11-20: straight after its pair no proxy heard it for 40 to 85 s.
    from homeassistant.components import bluetooth

    awake = []
    proxies.awake = False
    proxies.heard = bluetooth.MONOTONIC_TIME() - (manage.QUIET_SECONDS + 30)
    assert manage.quiet(hass, "AA:BB:CC:00:00:01")
    wake = asyncio.ensure_future(manage.async_wake(
        hass, "AA:BB:CC:00:00:01", {"product_id": "yjzyyfqc"}, "Test Door A", lambda: awake.append(1)
    ))
    await _until(lambda: proxies.polls > 20)
    assert awake == [] and not wake.done()

    proxies.awake = True  # the touch
    await wake
    assert awake == [1]
    assert not manage.quiet(hass, "AA:BB:CC:00:00:01")


async def test_a_quiet_door_lock_that_never_wakes_says_so(hass, proxies):
    from homeassistant.components import bluetooth
    from homeassistant.exceptions import HomeAssistantError

    proxies.awake = False
    proxies.heard = bluetooth.MONOTONIC_TIME() - 60
    with patch.object(manage, "WAKE_WAIT_SECONDS", 0.05), pytest.raises(HomeAssistantError) as err:
        await manage.async_wake(hass, "AA:BB:CC:00:00:01", {"product_id": "yjzyyfqc"}, "Test Door B")
    assert str(err.value).startswith("Test Door B didn't wake") and "pad or keypad" in str(err.value)


async def test_the_page_asks_for_a_keypad_touch_only_when_a_door_lock_is_quiet(hass, proxies):
    from homeassistant.components import bluetooth

    from custom_components.tuya_ble_lock import fingerprints

    door = SimpleNamespace(profile={"product_id": "yjzyyfqc"}, mac="AA:BB:CC:00:00:01", device_name="Test Door A")
    desk = fingerprints.Desk(hass, None, door)
    desk._begin()
    assert desk.status == "Connecting"
    desk.busy = False
    proxies.awake = False
    proxies.heard = bluetooth.MONOTONIC_TIME() - 60
    desk._begin()
    assert desk.status == "Touch the keypad to wake it"


async def test_deleting_a_lock_forgets_the_fingerprints_recorded_for_it(hass, hass_storage, padlock):
    from custom_components.tuya_ble_lock import async_remove_config_entry_device

    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    store = hass.data[DOMAIN]["credential_store"]
    await store.async_add_credential(1, PADLOCK["address"], CRED_FINGERPRINT, 61, "Left thumb")
    await store.async_add_credential(1, "AA:BB:CC:DD:EE:FF", CRED_FINGERPRINT, 0, "Another lock's")
    entry = hass.config_entries.async_entries(DOMAIN)[0]
    [device] = [
        d for d in dr.async_entries_for_config_entry(dr.async_get(hass), entry.entry_id)
        if (DOMAIN, PADLOCK["address"]) in d.identifiers
    ]
    assert await async_remove_config_entry_device(hass, entry, device)
    await hass.async_block_till_done()
    assert store.get_credentials_for_lock(PADLOCK["address"]) == []
    assert [c.name for c in store.get_credentials_for_lock("AA:BB:CC:DD:EE:FF")] == ["Another lock's"]
    assert PADLOCK["address"] not in _store(hass_storage)["devices"]


async def test_enrolment_reports_are_passed_on_within_half_a_second(hass, hass_storage, padlock):
    # A DL101HA on firmware 2.8, 2026-11-14: with 5 s slices the reports landed 5.1 s apart, and the screen said
    # Press now up to 5 s after the padlock's own light.
    # Here the reports come one slice apart, as a real padlock's do, and each is passed on as it comes.
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    session = hass.config_entries.async_entries(DOMAIN)[0].runtime_data.coordinators[PADLOCK["address"]]._session
    started, done = {"id": 1, "type": 0, "raw": bytes([3, 0x00])}, {"id": 1, "type": 0, "raw": bytes([3, 0xFF])}
    arriving = iter([[], [started], [], [], [done]])
    slices, seen = [], []

    async def collect(timeout=3.0):
        slices.append(timeout)
        return next(arriving)

    async def send_recv(*args, **kwargs):
        return []  # the write's own answer carries no report

    with (
        patch.object(session, "_send_recv", send_recv),
        patch.object(session, "_collect", collect),
        patch.object(session, "_extract_dps_from_frame", lambda frame: [frame]),
        patch.object(session, "_dispatch_dp_reports", lambda frames: None),
        patch.object(session, "is_connected", True),
    ):
        await session.async_send_dp_raw_long(1, bytes([3, 0, 0, 1]), timeout=60.0, on_report=seen.append)
    assert seen == [started, done]
    assert len(slices) == 5 and max(slices) <= 0.5, slices


async def test_an_enrolment_the_lock_gave_up_on_ends_soon_after_its_last_report(hass, hass_storage, padlock, clock):  # noqa: F811
    # Seen 2026-11-14: the lock allows about 10 seconds for every press together, then
    # stops quietly; the padlock's add had sat on Press now until its 120 s ran out.
    assert (await _pair(hass))["type"] is FlowResultType.CREATE_ENTRY
    session = hass.config_entries.async_entries(DOMAIN)[0].runtime_data.coordinators[PADLOCK["address"]]._session
    started = {"id": 1, "type": 0, "raw": bytes([3, 0x00])}
    pressed = {"id": 1, "type": 0, "raw": bytes([3, 0xFC])}
    arriving = iter([[started], [], [pressed]])

    async def collect(timeout=3.0):
        clock.now += timeout
        return next(arriving, [])

    async def send_recv(*args, **kwargs):
        return []

    with (
        patch.object(session, "_send_recv", send_recv),
        patch.object(session, "_collect", collect),
        patch.object(session, "_extract_dps_from_frame", lambda frame: [frame]),
        patch.object(session, "_dispatch_dp_reports", lambda frames: None),
        patch.object(session, "is_connected", True),
    ):
        t0 = clock.now
        reports = await session.async_send_dp_raw_long(1, bytes([3, 0, 0, 1]), timeout=120.0, idle_timeout=15.0)
    assert reports == [started, pressed]
    assert clock.now - t0 < 18, clock.now - t0

    # The screen then says what happened, in place of "it ended as IN_PROGRESS".
    async def enrol(coordinator, member_id, on_report=None, **kwargs):
        await asyncio.sleep(0)
        got = [{"stage": "STARTED", "count": 5, "result": "OK"}, {"stage": "IN_PROGRESS", "count": 2, "result": "OK"}]
        for report in got:
            on_report(report)
        return got

    result = await _choose(hass, await _open_lock_menu(hass), "add_fingerprint")
    with patch.object(manage, "async_enrol_fingerprint", enrol):
        result = await hass.config_entries.options.async_configure(result["flow_id"], {"member_id": "1"})
        result = await _through_progress(hass, result)
    message = result["description_placeholders"]["message"]
    assert "stopped waiting after 2 of 5 presses" in message and "10 seconds" in message, message


def test_split_incomplete_holds_back_a_message_still_arriving():
    first = ble_protocol.fragment(b"\x05" + bytes(40), mtu=20, protocol_version=3)
    second = ble_protocol.fragment(b"\x05" + bytes(10), mtu=20, protocol_version=3)
    assert len(first) == 3 and len(second) == 1
    done, waiting = ble_protocol.split_incomplete(second + first[:2])
    assert done == second
    assert waiting == first[:2]
    done, waiting = ble_protocol.split_incomplete(waiting + first[2:])
    assert done == first and waiting == []
