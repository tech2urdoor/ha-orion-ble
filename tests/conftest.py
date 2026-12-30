"""Shared fixtures for the tuya_ble_lock tests. Run with run.sh in this folder."""

from __future__ import annotations

import asyncio
import base64
import hashlib
from datetime import timedelta
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from homeassistant.util import dt as dt_util
from pytest_homeassistant_custom_component.common import MockConfigEntry, async_fire_time_changed

FD50 = "0000fd50-0000-1000-8000-00805f9b34fb"

# Made-up values. No real lock's key or check code belongs in this folder.
LOCK_A = {
    "address": "AA:BB:CC:00:00:01",
    "uuid": "aaaa1111bbbb2222",
    "id": "bf00000000000000000a",
    "local_key": "k3yAAAAAAAAAAAAA",
    "name": "Test Door A",
    "central": 1,
    "code": b"13572468",
}
LOCK_B = {
    "address": "AA:BB:CC:00:00:02",
    "uuid": "cccc3333dddd4444",
    "id": "bf00000000000000000b",
    "local_key": "k3yBBBBBBBBBBBBB",
    "name": "Test Door B",
    "central": 2,
    "code": b"24681357",
}


@pytest.fixture(autouse=True)
def auto_enable_custom_integrations(enable_custom_integrations):
    yield


@pytest.fixture(autouse=True)
def mock_bluetooth(enable_bluetooth):
    """Home Assistant's Bluetooth stack with no real adapter behind it."""
    yield


class Proxies:
    """What Home Assistant's proxies last heard of a lock: awake, it is heard again at every poll.

    Times are on Home Assistant's Bluetooth clock, and a lock starts out heard just now. 0.4.11 waits for a door
    lock that has gone quiet, so a test makes one quiet with proxies.heard = bluetooth.MONOTONIC_TIME() - 60, or
    never heard with proxies.never_heard = True.
    """

    def __init__(self) -> None:
        from homeassistant.components import bluetooth

        self._now = bluetooth.MONOTONIC_TIME
        self.awake = True
        self.never_heard = False
        self.heard = self._now()
        self.polls = 0

    def last_service_info(self, hass, address, connectable=True):
        self.polls += 1
        if self.never_heard:
            return None
        if self.awake:
            self.heard = max(self.heard + 0.001, self._now())
        return SimpleNamespace(address=address, time=self.heard)


@pytest.fixture(autouse=True)
def proxies():
    """Every lock is awake unless a test puts it to sleep (proxies.awake = False). 0.4.3 waits for a
    padlock to be heard before connecting. 0.4.11 waits for a door lock only while it is unbound (a pair) or
    when no proxy has heard it for manage.QUIET_SECONDS."""
    from unittest.mock import patch

    from custom_components.tuya_ble_lock import manage

    heard = Proxies()
    with (
        patch.object(manage.bluetooth, "async_last_service_info", side_effect=heard.last_service_info),
        patch.object(manage, "WAKE_POLL_SECONDS", 0.001),
    ):
        yield heard


@pytest.fixture
def expected_lingering_tasks() -> bool:
    return True


@pytest.fixture
def expected_lingering_timers() -> bool:
    return True


def check_code_set(lock: dict) -> str:
    raw = lock["central"].to_bytes(2, "big") + b"\xff\xff" + lock["code"] + bytes.fromhex("00ffff00")
    return base64.b64encode(raw).decode()


# Fields "Enter the lock's keys" is given for a test lock beyond lock_keys()'s defaults, by address. test_padlock.py
# sets LOCK_B's here to add it as a padlock.
KEY_OVERRIDES: dict[str, dict] = {}


def lock_keys(lock: dict, **extra) -> dict:
    """What "Enter the lock's keys" on the add screen takes for a test door lock.

    Since 0.4.12 that, or a pair, is the only way a lock is added: nothing is read from the Tuya integration.
    """
    data = {
        "address": lock["address"],
        "name": lock["name"],
        "product_id": "yjzyyfqc",
        "device_id": lock["id"],
        "uuid": lock["uuid"],
        "local_key": lock["local_key"],
        "login_scheme": "old",
        "check_code": lock["code"].decode(),
        "member_slot": lock["central"],
    }
    if lock.get("sec_key"):
        data.update(login_scheme="sec", sec_key=lock["sec_key"])
    data.update(KEY_OVERRIDES.get(lock["address"], {}))
    data.update(extra)
    return data


def tuya_device(lock: dict, **overrides) -> SimpleNamespace:
    """What tuya_sharing.CustomerDevice looks like for a DL026HA.

    Since 0.4.12 the integration reads nothing from the Tuya integration; tests load one only to show it is ignored.
    """
    fields = {
        "id": lock["id"],
        "uuid": lock["uuid"],
        "local_key": lock["local_key"],
        "name": lock["name"],
        "category": "jtmspro",
        "product_id": "yjzyyfqc",
        "status": {
            "check_code_set": check_code_set(lock),
            "lock_motor_state": True,
            "automatic_lock": False,
        },
    }
    fields.update(overrides)
    return SimpleNamespace(**fields)


def advert(lock: dict, uuid: str | None = None) -> SimpleNamespace:
    """An FD50 advertisement that encrypts the lock's uuid the way a real one does."""
    service_data = bytes.fromhex("4100") + lock["address"].encode()[:8]
    key = hashlib.md5(service_data).digest()
    enc = Cipher(algorithms.AES(key), modes.CBC(key)).encryptor()
    cipher = enc.update((uuid or lock["uuid"]).encode()) + enc.finalize()
    return SimpleNamespace(
        name="TY",
        address=lock["address"],
        rssi=-70,
        service_data={FD50: service_data},
        manufacturer_data={0x07D0: bytes.fromhex("00000302") + cipher},
        service_uuids=[FD50],
    )


@pytest.fixture
def tuya_entry(hass):
    """A loaded Tuya config entry holding both test locks, which the integration must ignore (0.4.12)."""
    entry = MockConfigEntry(domain="tuya", title="Tuya")
    entry.add_to_hass(hass)
    devices = {lock["id"]: tuya_device(lock) for lock in (LOCK_A, LOCK_B)}
    entry.runtime_data = SimpleNamespace(manager=SimpleNamespace(device_map=devices))
    return entry


def _is_listener(task: asyncio.Future) -> bool:
    """The notification listener. (An executor job is in the same set as a plain future, which has no name.)"""
    return isinstance(task, asyncio.Task) and task.get_name().startswith("tuya_ble_lock_listener_")


async def background_done(hass, limit: float = 30.0) -> None:
    """Wait for all background work and for the idle timer to drop the link, without sitting out its minute.

    The notification listener is a background task that runs for as long as the BLE link is up, so
    hass.async_block_till_done(wait_background_tasks=True) waited coordinator.IDLE_DISCONNECT_SECONDS for real.
    Here the reads, status fetches and fingerprint jobs finish first. Once only listeners are left, Home
    Assistant's clock is put past the idle time, so the integration's own timer drops the link and the listener
    ends. A test goes on from where the real minute left it: link down, nothing running.
    """
    from custom_components.tuya_ble_lock.const import DOMAIN
    from custom_components.tuya_ble_lock.coordinator import IDLE_DISCONNECT_SECONDS

    loop = asyncio.get_running_loop()
    end = loop.time() + limit
    while True:
        await hass.async_block_till_done()
        running = [task for task in hass._background_tasks if not task.done()]
        if not running:
            return
        assert loop.time() < end, f"still running: {running}"
        working = [task for task in running if not _is_listener(task)]
        if working:
            await asyncio.wait(working, timeout=limit)
        else:
            for entry in hass.config_entries.async_loaded_entries(DOMAIN):
                for lock in entry.runtime_data.coordinators.values():
                    lock._session._last_heard = float("-inf")  # nothing was heard in that minute
            async_fire_time_changed(hass, dt_util.utcnow() + timedelta(seconds=IDLE_DISCONNECT_SECONDS))
