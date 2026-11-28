"""
tests/test_key_update_and_revocation.py

Unit tests for protocol/key_update.py (Section 5.3 / Fig. 5) and
protocol/revocation.py (Section 5.4 / Algorithm 6). Uses the in-memory
fakes from tests/fakes.py so no Ganache instance is required.
"""

import sys
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).resolve().parent.parent))

from devices.iot_device import IoTDevice  # noqa: E402
from registration_authority.ra import RegistrationAuthority, RegistrationAuthorityError  # noqa: E402
from protocol.key_exchange import perform_key_exchange  # noqa: E402
from protocol.key_update import perform_key_update, build_key_update_request  # noqa: E402
from protocol.revocation import revoke_and_forget, reregister_device  # noqa: E402
from tests.fakes import FakeWeb3, FakeDeviceRegistry, ContractLogicError  # noqa: E402


def _make_ra():
    web3 = FakeWeb3()
    contract = FakeDeviceRegistry(owner=web3.eth.accounts[0])
    ra = RegistrationAuthority(web3=web3, contract=contract, ra_account=web3.eth.accounts[0])
    return web3, contract, ra


def _make_registered_device(name: str, ra: RegistrationAuthority) -> IoTDevice:
    device = IoTDevice(name=name)
    device.generate_x25519_keys()
    device.generate_ed25519_keys()
    result = ra.register_device(device.x25519_public_bytes, device.ed25519_public_bytes)
    device.device_id = result.device_id
    return device


# ---------------------------------------------------------------------
# Section 5.3: key update
# ---------------------------------------------------------------------

def test_key_update_rotates_the_device_key_and_chain_stays_in_sync():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    old_public_key = device_a.x25519_public_bytes

    perform_key_update(device_a, ra)

    assert device_a.x25519_public_bytes != old_public_key
    x_on_chain, _ = ra.get_public_keys(device_a.device_id)
    assert x_on_chain == device_a.x25519_public_bytes


def test_key_update_produces_new_shared_secret_for_future_exchanges():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)

    key_before = perform_key_exchange(device_a, device_b, contract)
    perform_key_update(device_a, ra)
    key_after = perform_key_exchange(device_a, device_b, contract)

    assert key_before != key_after


def test_key_update_rejects_forged_signature():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    request, _new_priv = build_key_update_request(device_a)

    tampered_key = bytes([request.new_x25519_public_key[0] ^ 0xFF]) + request.new_x25519_public_key[1:]

    with pytest.raises(RegistrationAuthorityError):
        ra.update_device_key(
            device_id=request.device_id,
            new_x25519_public_key=tampered_key,  # doesn't match what was signed
            timestamp=request.timestamp,
            signature=request.signature,
        )


def test_key_update_rejects_stale_timestamp():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    request, _new_priv = build_key_update_request(device_a)

    with pytest.raises(RegistrationAuthorityError):
        ra.update_device_key(
            device_id=request.device_id,
            new_x25519_public_key=request.new_x25519_public_key,
            timestamp=request.timestamp - 1000,  # far in the past
            signature=request.signature,
        )


# ---------------------------------------------------------------------
# Section 5.4: revocation + re-registration
# ---------------------------------------------------------------------

def test_revoked_device_is_flagged_on_chain():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)

    assert ra.get_revocation_status(device_a.device_id) is False
    revoke_and_forget(ra, device_a.device_id)
    assert ra.get_revocation_status(device_a.device_id) is True


def test_key_update_rejected_after_revocation():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    revoke_and_forget(ra, device_a.device_id)

    with pytest.raises(RegistrationAuthorityError):
        perform_key_update(device_a, ra)


def test_double_revocation_reverts():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    revoke_and_forget(ra, device_a.device_id)

    with pytest.raises(ContractLogicError):
        revoke_and_forget(ra, device_a.device_id)


def test_reregistration_issues_a_fresh_device_id_and_keys():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    old_id = device_a.device_id
    old_x_pub = device_a.x25519_public_bytes
    old_ed_pub = device_a.ed25519_public_bytes

    revoke_and_forget(ra, old_id)
    result = reregister_device(device_a, ra)

    assert result.old_device_id == old_id
    assert result.new_device_id != old_id
    assert device_a.device_id == result.new_device_id
    assert device_a.x25519_public_bytes != old_x_pub
    assert device_a.ed25519_public_bytes != old_ed_pub

    # The new identity is active and can complete an ordinary key exchange.
    assert ra.get_revocation_status(device_a.device_id) is False
