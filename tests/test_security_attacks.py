"""
tests/test_security_attacks.py

Software-level reproductions of the four attacks the paper simulates
against real ESP32 hardware in Section 7.2.4 ("BEdX25519 protocol
security testing"): replay, modification (tampering), impersonation, and
eavesdropping (confirming no secret material ever appears "on the wire").

These don't use Kali/Wireshark/Bettercap like the paper's hardware
testbed -- instead they directly manipulate the `InitiationMessage`/
`ResponseMessage`/`KeyUpdateRequest` objects that would otherwise be
sent over the network, which is the software-simulation equivalent of
an attacker capturing and altering packets on the wire.
"""

import dataclasses
import sys
import time
from pathlib import Path

import pytest

sys.path.append(str(Path(__file__).resolve().parent.parent))

from devices.iot_device import IoTDevice  # noqa: E402
from registration_authority.ra import RegistrationAuthority  # noqa: E402
from protocol.key_exchange import (  # noqa: E402
    KeyExchangeError,
    initiate_key_exchange,
    respond_to_key_exchange,
    finalize_key_exchange,
)
from tests.fakes import FakeWeb3, FakeDeviceRegistry  # noqa: E402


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
# (i) Eavesdropping: confirm nothing secret is ever transmitted
# ---------------------------------------------------------------------

def test_eavesdropping_initiation_message_leaks_no_secret_material():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)

    message, k1 = initiate_key_exchange(device_a, device_b.device_id, contract)

    # Fig. 16 in the paper: the captured packet contains only ID, a
    # timestamp, and an HMAC -- never a private key or the shared secret.
    wire_fields = dataclasses.asdict(message)
    assert k1 not in wire_fields.values()
    for value in wire_fields.values():
        if isinstance(value, (bytes, bytearray)):
            assert value != k1


# ---------------------------------------------------------------------
# (ii) Modification attack: tamper with the message content
# ---------------------------------------------------------------------

def test_modification_attack_on_hmac_is_detected():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)

    message, _k1 = initiate_key_exchange(device_a, device_b.device_id, contract)

    # Attacker flips a bit in the HMAC before it reaches Device B.
    tampered = dataclasses.replace(message, h1=bytes([message.h1[0] ^ 0x01]) + message.h1[1:])

    with pytest.raises(KeyExchangeError, match="tamper|HMAC"):
        respond_to_key_exchange(device_b, tampered, contract)


def test_modification_attack_on_response_is_detected():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)

    message, k1 = initiate_key_exchange(device_a, device_b.device_id, contract)
    response, _k2 = respond_to_key_exchange(device_b, message, contract)

    # Attacker flips a bit in Device B's response HMAC on the way back.
    tampered_response = dataclasses.replace(
        response, h2=bytes([response.h2[0] ^ 0x01]) + response.h2[1:]
    )

    with pytest.raises(KeyExchangeError, match="HMAC"):
        finalize_key_exchange(k1, tampered_response)


# ---------------------------------------------------------------------
# (iii) Replay attack: resend a previously captured, now-stale message
# ---------------------------------------------------------------------

def test_replay_attack_with_stale_timestamp_is_rejected():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)

    message, _k1 = initiate_key_exchange(device_a, device_b.device_id, contract)

    # Simulate the attacker capturing the message and replaying it well
    # after the acceptable delay window (Delta_T) has elapsed.
    stale_message = dataclasses.replace(message, t1=message.t1 - 3600)

    with pytest.raises(KeyExchangeError, match="delay window|replay"):
        respond_to_key_exchange(device_a, stale_message, contract, max_delay_seconds=5)


def test_replay_of_a_valid_response_after_window_closes_is_rejected():
    web3, contract, ra = _make_ra()
    device_a = _make_registered_device("A", ra)
    device_b = _make_registered_device("B", ra)

    message, k1 = initiate_key_exchange(device_a, device_b.device_id, contract)
    response, _k2 = respond_to_key_exchange(device_b, message, contract)

    stale_response = dataclasses.replace(response, t2=response.t2 - 3600)

    with pytest.raises(KeyExchangeError, match="delay window"):
        finalize_key_exchange(k1, stale_response, max_delay_seconds=5)


# ---------------------------------------------------------------------
# (iv) Impersonation attack: claim a device ID without its private key
# ---------------------------------------------------------------------

def test_impersonation_without_private_key_fails_hmac_check():
    web3, contract, ra = _make_ra()
    victim = _make_registered_device("Victim", ra)
    responder = _make_registered_device("Responder", ra)
    attacker = IoTDevice(name="Attacker")
    attacker.generate_x25519_keys()  # attacker has ITS OWN key pair, not the victim's
    attacker.device_id = b"\xaa" * 8  # attacker's own (unregistered) label, not on-chain

    # Attacker crafts a message claiming to be `victim` (correct ID) but
    # can only compute an HMAC using its own private key, since it does
    # not possess the victim's private key.
    message, _attacker_k = initiate_key_exchange(attacker, responder.device_id, contract)
    forged_message = dataclasses.replace(message, initiator_id=victim.device_id)

    with pytest.raises(KeyExchangeError, match="tamper|HMAC|impersonation"):
        respond_to_key_exchange(responder, forged_message, contract)


def test_impersonation_of_revoked_device_id_is_also_rejected():
    web3, contract, ra = _make_ra()
    victim = _make_registered_device("Victim", ra)
    responder = _make_registered_device("Responder", ra)
    ra.revoke_device(victim.device_id)

    attacker = IoTDevice(name="Attacker")
    attacker.generate_x25519_keys()
    attacker.device_id = b"\xaa" * 8

    message, _attacker_k = initiate_key_exchange(attacker, responder.device_id, contract)
    forged_message = dataclasses.replace(message, initiator_id=victim.device_id)

    with pytest.raises(KeyExchangeError, match="revoked|tamper|HMAC"):
        respond_to_key_exchange(responder, forged_message, contract)
