"""
scripts/main_demo.py

End-to-end demonstration of the full BEdX25519 simulation, Stages 1-10:

    1. Create Devices A, B, C.
    2. Generate X25519 keys for all three.
    3. Generate Ed25519 keys for all three.
    4. Demonstrate X25519 shared-secret generation between A and B.
    5. Demonstrate Ed25519 signing and verification (+ tamper detection).
    6. Connect to Ganache.
    7. Load the deployed DeviceRegistry contract.
    8. Create the Registration Authority.
    9. Register Devices A, B, C on-chain (Section 5.1).
    10. Retrieve each device's public keys from the smart contract and
        verify they match what was generated locally.
    11. Authenticated D2D key exchange between A and B, and A and C
        (Section 5.2 / Fig. 4), including a live replay-attack and a
        live modification-attack simulation (Section 7.2.4).
    12. X25519 key update for Device A (Section 5.3 / Fig. 5), followed
        by a fresh key exchange proving the session key changed.
    13. Revoke Device C (Section 5.4 / Algorithm 6) and show that A can
        no longer complete a key exchange with it.
    14. Re-register (former) Device C under a brand-new identity and
        show it can exchange keys again.

Run this AFTER `python scripts/compile_and_deploy.py`.
"""

from __future__ import annotations

import dataclasses
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from devices.iot_device import IoTDevice  # noqa: E402
from blockchain.connection import get_web3, get_device_registry_contract, print_connection_info  # noqa: E402
from registration_authority.ra import RegistrationAuthority, RegistrationAuthorityError  # noqa: E402
from protocol.key_exchange import (  # noqa: E402
    KeyExchangeError,
    perform_key_exchange,
    initiate_key_exchange,
    respond_to_key_exchange,
)
from protocol.key_update import perform_key_update  # noqa: E402
from protocol.revocation import revoke_and_forget, reregister_device  # noqa: E402


def main() -> None:
    print("=" * 41)
    print("BEdX25519 Simulation")
    print("=" * 41)

    # ------------------------------------------------------------------
    # [1] Create IoT devices
    # ------------------------------------------------------------------
    print("\n[1] Creating IoT devices...")
    device_a = IoTDevice(name="Device A")
    device_b = IoTDevice(name="Device B")
    device_c = IoTDevice(name="Device C")
    print("Device A created")
    print("Device B created")
    print("Device C created")

    # ------------------------------------------------------------------
    # [2] Generate X25519 keys
    # ------------------------------------------------------------------
    print("\n[2] Generating X25519 keys...")
    for device in (device_a, device_b, device_c):
        device.generate_x25519_keys()
    print("X25519 keys generated successfully")

    # ------------------------------------------------------------------
    # [3] Generate Ed25519 keys
    # ------------------------------------------------------------------
    print("\n[3] Generating Ed25519 keys...")
    for device in (device_a, device_b, device_c):
        device.generate_ed25519_keys()
    print("Ed25519 keys generated successfully")

    # ------------------------------------------------------------------
    # [4] X25519 shared-secret demonstration (A <-> B)
    # ------------------------------------------------------------------
    print("\n[4] Testing X25519...")
    shared_secret_a = device_a.compute_shared_secret(device_b.x25519_public_bytes)
    shared_secret_b = device_b.compute_shared_secret(device_a.x25519_public_bytes)
    assert shared_secret_a == shared_secret_b
    print("Shared secret A == Shared secret B")
    print("SUCCESS")

    # ------------------------------------------------------------------
    # [5] Ed25519 signing + verification demonstration
    # ------------------------------------------------------------------
    print("\n[5] Testing Ed25519...")
    message = b"BEdX25519 demo message from Device A"
    signature = device_a.sign(message)
    valid = device_a.verify(message, signature)
    print(f"Signature verification: {'SUCCESS' if valid else 'FAILED'}")

    tampered_valid = device_a.verify(message + b"!", signature)
    print(f"Modified message verification: {'SUCCESS' if tampered_valid else 'FAILED as expected'}")

    # ------------------------------------------------------------------
    # [6] Connect to Ganache
    # ------------------------------------------------------------------
    print("\n[6] Connecting to Ganache...")
    web3 = get_web3()
    print_connection_info(web3)

    # ------------------------------------------------------------------
    # [7] Load the deployed DeviceRegistry contract
    # ------------------------------------------------------------------
    contract = get_device_registry_contract(web3)

    # ------------------------------------------------------------------
    # [8] Create the Registration Authority
    # ------------------------------------------------------------------
    ra_account = web3.eth.accounts[0]  # must match the deployer account
    ra = RegistrationAuthority(web3=web3, contract=contract, ra_account=ra_account)

    # ------------------------------------------------------------------
    # [9] Register devices
    # ------------------------------------------------------------------
    print("\n[7] Registering devices...")
    results = {}
    for name, device in (("A", device_a), ("B", device_b), ("C", device_c)):
        result = ra.register_device(device.x25519_public_bytes, device.ed25519_public_bytes)
        device.device_id = result.device_id
        results[name] = result
        print(f"Device {name} registered (tx: {result.tx_hash})")

    print("\nDevice IDs:")
    print(f"Device A ID: {device_a.device_id.hex()}")
    print(f"Device B ID: {device_b.device_id.hex()}")
    print(f"Device C ID: {device_c.device_id.hex()}")

    # ------------------------------------------------------------------
    # [10] Verify on-chain public keys match the originals
    # ------------------------------------------------------------------
    print("\n[8] Verifying blockchain data...")
    for name, device in (("A", device_a), ("B", device_b), ("C", device_c)):
        x_pub_chain, ed_pub_chain = ra.get_public_keys(device.device_id)
        match = (
            x_pub_chain == device.x25519_public_bytes
            and ed_pub_chain == device.ed25519_public_bytes
        )
        print(f"Device {name} public key: {'MATCH' if match else 'MISMATCH'}")
        assert match, f"Device {name} public key mismatch!"

    # ------------------------------------------------------------------
    # [11] Authenticated D2D key exchange (Section 5.2 / Fig. 4)
    # ------------------------------------------------------------------
    print("\n[9] Authenticated key exchange (Section 5.2)...")
    session_key_ab = perform_key_exchange(device_a, device_b, contract)
    session_key_ac = perform_key_exchange(device_a, device_c, contract)
    print(f"A<->B session key: {session_key_ab.hex()}")
    print(f"A<->C session key: {session_key_ac.hex()}")
    assert session_key_ab != session_key_ac
    print("Distinct session keys per device pair: SUCCESS")

    print("\n[9b] Live replay-attack simulation...")
    message, _k1 = initiate_key_exchange(device_a, device_b.device_id, contract)
    stale_message = dataclasses.replace(message, t1=message.t1 - 3600)
    try:
        respond_to_key_exchange(device_b, stale_message, contract)
        print("Replay attack: NOT DETECTED (unexpected)")
    except KeyExchangeError as exc:
        print(f"Replay attack correctly rejected: {exc}")

    print("\n[9c] Live modification-attack simulation...")
    tampered = dataclasses.replace(message, h1=bytes([message.h1[0] ^ 0x01]) + message.h1[1:])
    try:
        respond_to_key_exchange(device_b, tampered, contract)
        print("Modification attack: NOT DETECTED (unexpected)")
    except KeyExchangeError as exc:
        print(f"Modification attack correctly rejected: {exc}")

    # ------------------------------------------------------------------
    # [12] X25519 key update (Section 5.3 / Fig. 5)
    # ------------------------------------------------------------------
    print("\n[10] X25519 key update (Section 5.3)...")
    old_x_pub = device_a.x25519_public_bytes
    tx_hash = perform_key_update(device_a, ra)
    print(f"Device A key updated (tx: {tx_hash})")
    print(f"Old X25519 public key: {old_x_pub.hex()}")
    print(f"New X25519 public key: {device_a.x25519_public_bytes.hex()}")
    assert device_a.x25519_public_bytes != old_x_pub

    new_session_key_ab = perform_key_exchange(device_a, device_b, contract)
    assert new_session_key_ab != session_key_ab
    print("Post-update A<->B session key differs from pre-update key: SUCCESS")

    # ------------------------------------------------------------------
    # [13] Device revocation (Section 5.4 / Algorithm 6)
    # ------------------------------------------------------------------
    print("\n[11] Device revocation (Section 5.4)...")
    revoked_id = device_c.device_id
    revoke_tx = revoke_and_forget(ra, revoked_id)
    print(f"Device C revoked (tx: {revoke_tx})")

    try:
        perform_key_exchange(device_a, device_c, contract)
        print("Key exchange with revoked device: SUCCEEDED (unexpected!)")
    except KeyExchangeError as exc:
        print(f"Key exchange with revoked device correctly rejected: {exc}")

    # ------------------------------------------------------------------
    # [14] Re-registration under a fresh identity (Section 5.4)
    # ------------------------------------------------------------------
    print("\n[12] Re-registering (former) Device C under a new identity...")
    rereg = reregister_device(device_c, ra)
    print(f"Old (revoked) device ID: {rereg.old_device_id.hex()}")
    print(f"New device ID:           {rereg.new_device_id.hex()}")
    assert rereg.new_device_id != revoked_id

    restored_session_key = perform_key_exchange(device_a, device_c, contract)
    print(f"A<->(new)C session key: {restored_session_key.hex()}")
    print("Re-registered device can exchange keys again: SUCCESS")

    print("\n" + "=" * 41)
    print("Full BEdX25519 simulation completed (Stages 1-14)")
    print("=" * 41)


if __name__ == "__main__":
    main()
