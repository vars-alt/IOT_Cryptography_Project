"""
tests/test_key_exchange.py

Unit tests for protocol/key_exchange.py (Section 5.2 / Fig. 4). Uses the
in-memory fakes from tests/fakes.py so no Ganache instance is required.
"""

import sys
import time
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).resolve().parent.parent))

from devices.iot_device import IoTDevice  # noqa: E402
from registration_authority.ra import RegistrationAuthority  # noqa: E402
from protocol.key_exchange import (  # noqa: E402
    KeyExchangeError,
    perform_key_exchange,
    initiate_key_exchange,
    respond_to_key_exchange,
    finalize_key_exchange,
)
from tests.fakes import FakeWeb3, FakeDeviceRegistry  # noqa: E402


def _make_registered_device(name: str, ra: RegistrationAuthority) -> IoTDevice:
    device = IoTDevice(name=name)
    device.generate_x25519_keys()
    device.generate_ed25519_keys()
    result = ra.register_device(device.x25519_public_bytes, device.ed25519_public_bytes)
    device.device_id = result.device_id
    return device


def _make_ra():
    web3 = FakeWeb3()
    contract = FakeDeviceRegistry(owner=web3.eth.accounts[0])
    ra = RegistrationAuthority(web3=web3, contract=contract, ra_account=web3.eth.accounts[0])
    return web3, contract, ra


def test_happy_path_produces_matching_session_key():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)

    session_key = perform_key_exchange(device_a, device_b, contract)

    assert len(session_key) == 32
    # Sanity check: it really is the X25519 ECDH output both sides agree on.
    assert session_key == device_a.compute_shared_secret(device_b.x25519_public_bytes)


def test_different_device_pairs_get_different_session_keys():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)
    device_c = _make_registered_device("C", ra)

    key_ab = perform_key_exchange(device_a, device_b, contract)
    key_ac = perform_key_exchange(device_a, device_c, contract)

    assert key_ab != key_ac


def test_unknown_target_device_is_rejected():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)

    with pytest.raises(Exception):
        perform_key_exchange(device_a, type("X", (), {"device_id": b"\x00" * 8})(), contract)


def test_revoked_device_cannot_complete_exchange():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)

    ra.revoke_device(device_b.device_id)

    try:
        perform_key_exchange(device_a, device_b, contract)
        assert False, "Expected KeyExchangeError for revoked device"
    except KeyExchangeError as exc:
        assert "revoked" in str(exc).lower()
