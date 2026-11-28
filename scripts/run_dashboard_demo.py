"""
scripts/run_dashboard_demo.py

Runs the exact same Stage 1-16 BEdX25519 simulation as
`scripts/main_demo.py`, calling into the same `devices/`,
`blockchain/`, `registration_authority/` and `protocol/` modules --
but reports every step, and every meaningful *sub*-step, to
`dashboard/reporter.py`, which a small Flask app (`dashboard/server.py`)
streams to a live browser dashboard over Server-Sent Events.

What makes this version more than a progress log:

  1. Real on-chain detail. After every transaction (registerDevice,
     updateX25519PublicKey, revokeDevice) this script fetches the real
     transaction receipt from Ganache and reports the actual block
     number and gas used. It also reports every contract *read* call
     (getX25519PublicKey, getEd25519PublicKey, isRevoked) the protocol
     layer is documented to make at each step.

  2. Algorithm-level detail. Device-ID generation (Algorithm 1: SHA-256
     of the two public keys + a timestamp, folded to 64 bits by XOR-ing
     four 64-bit chunks) is reproduced step-by-step and reported before
     each registration. The authenticated key exchange (Fig. 4) is run
     as its individual 1-15 protocol steps, not the one-shot convenience
     wrapper, so the dashboard can show the real ephemeral values (t1,
     h1, K1, t2, h2) as they're produced on each side of the handshake.

  3. A playback gate (`reporter.gate(...)`) before/after each step and
     substep. In auto-play this paces the run to the dashboard's speed
     slider; if the person clicks Pause, the simulation thread genuinely
     blocks until they click Step or Play -- the dashboard drives a real,
     paused Python thread, not replayed data.

Usage:
    1. Start Ganache (see README.md section 2.3).
    2. python scripts/compile_and_deploy.py
    3. python scripts/run_dashboard_demo.py
    4. Your browser opens automatically at http://127.0.0.1:5050
"""

from __future__ import annotations

import dataclasses
import hashlib
import sys
import time
import webbrowser
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from devices.iot_device import IoTDevice  # noqa: E402
from blockchain.connection import get_web3, get_device_registry_contract  # noqa: E402
from registration_authority.ra import RegistrationAuthority, RegistrationAuthorityError  # noqa: E402
from protocol.key_exchange import (  # noqa: E402
    KeyExchangeError,
    initiate_key_exchange,
    respond_to_key_exchange,
    finalize_key_exchange,
)
from protocol.key_update import build_key_update_request, apply_key_update  # noqa: E402
from protocol.revocation import revoke_and_forget, reregister_device  # noqa: E402

from dashboard.reporter import reporter, RUNNING, SUCCESS, FAILED, BLOCKED  # noqa: E402
from dashboard.server import run_server  # noqa: E402

ACTORS_SETUP = ["device"]
ACTORS_CHAIN = ["chain"]
ACTORS_REG = ["device", "ra", "contract", "chain"]
ACTORS_EXCHANGE = ["device", "contract", "chain"]
ACTORS_ATTACK = ["device"]
ACTORS_UPDATE = ["device", "ra", "contract", "chain"]
ACTORS_REVOKE = ["ra", "contract", "chain"]


def h(b: bytes) -> str:
    return b.hex()


def receipt_info(web3, tx_hash: str) -> dict:
    """Fetch the REAL block number + gas used for a transaction that
    already happened, straight from Ganache -- not estimated."""
    try:
        receipt = web3.eth.get_transaction_receipt(tx_hash)
        return {"block_number": str(receipt.blockNumber), "gas_used": str(receipt.gasUsed)}
    except Exception:
        return {}


def explain_device_id(x_pub: bytes, ed_pub: bytes) -> dict:
    """Reproduces registration_authority.ra.generate_device_id's exact
    steps (Algorithm 1) for display purposes: a fresh timestamp is
    captured here, immediately before the RA independently performs the
    same computation inside register_device(). The two will agree
    unless a wall-clock second ticks over between this call and that
    one -- in that rare case the two device IDs shown will legitimately
    differ by the timestamp second, which is itself an accurate
    illustration of why the algorithm is timestamp-salted."""
    timestamp = int(time.time())
    encoded = x_pub + ed_pub + timestamp.to_bytes(8, "big")
    digest = hashlib.sha256(encoded).digest()
    h1, h2, h3, h4 = digest[0:8], digest[8:16], digest[16:24], digest[24:32]
    xor = bytes(a ^ b ^ c ^ d for a, b, c, d in zip(h1, h2, h3, h4))
    return {
        "timestamp": timestamp,
        "encoded_input": h(encoded),
        "sha256_digest": h(digest),
        "h1": h(h1), "h2": h(h2), "h3": h(h3), "h4": h(h4),
        "device_id (h1^h2^h3^h4)": h(xor),
    }


def run_demo() -> None:
    reporter.start_run()
    reporter.log("BEdX25519 simulation starting\u2026")

    try:
        # ------------------------------------------------------------
        # [1] Create IoT devices
        # ------------------------------------------------------------
        reporter.emit(1, "Create IoT devices", RUNNING, "Instantiating Device A, B, C\u2026", group="setup", actors=ACTORS_SETUP)
        reporter.gate(1, "Create IoT devices")
        device_a = IoTDevice(name="Device A")
        device_b = IoTDevice(name="Device B")
        device_c = IoTDevice(name="Device C")
        reporter.emit(
            1, "Create IoT devices", SUCCESS,
            "Devices A, B and C created (plain Python objects, no hardware).",
            detail={"devices": "A, B, C"}, group="setup", actors=ACTORS_SETUP,
        )

        # ------------------------------------------------------------
        # [2] Generate X25519 keys
        # ------------------------------------------------------------
        reporter.emit(2, "Generate X25519 keys", RUNNING, "Deriving Curve25519 key pairs (RFC 7748)\u2026", group="setup", actors=ACTORS_SETUP)
        reporter.gate(2, "Generate X25519 keys")
        for name, device in (("A", device_a), ("B", device_b), ("C", device_c)):
            device.generate_x25519_keys()
            reporter.substep(
                2, f"Device {name}: 32 random bytes \u2192 clamped scalar \u2192 scalar\u00d7basepoint(9)",
                {"device": name, "x25519_public_key": h(device.x25519_public_bytes)},
            )
            reporter.gate(2, f"X25519 key for {name}")
        reporter.emit(
            2, "Generate X25519 keys", SUCCESS, "X25519 key pairs generated for all three devices.",
            detail={
                "A.x25519_pub": h(device_a.x25519_public_bytes),
                "B.x25519_pub": h(device_b.x25519_public_bytes),
                "C.x25519_pub": h(device_c.x25519_public_bytes),
            },
            group="setup", actors=ACTORS_SETUP,
        )

        # ------------------------------------------------------------
        # [3] Generate Ed25519 keys
        # ------------------------------------------------------------
        reporter.emit(3, "Generate Ed25519 keys", RUNNING, "Deriving EdDSA signing key pairs (RFC 8032)\u2026", group="setup", actors=ACTORS_SETUP)
        reporter.gate(3, "Generate Ed25519 keys")
        for name, device in (("A", device_a), ("B", device_b), ("C", device_c)):
            device.generate_ed25519_keys()
            reporter.substep(
                3, f"Device {name}: seed \u2192 SHA-512 \u2192 clamped scalar \u2192 scalar\u00d7B",
                {"device": name, "ed25519_public_key": h(device.ed25519_public_bytes)},
            )
            reporter.gate(3, f"Ed25519 key for {name}")
        reporter.emit(
            3, "Generate Ed25519 keys", SUCCESS, "Ed25519 key pairs generated for all three devices.",
            detail={
                "A.ed25519_pub": h(device_a.ed25519_public_bytes),
                "B.ed25519_pub": h(device_b.ed25519_public_bytes),
                "C.ed25519_pub": h(device_c.ed25519_public_bytes),
            },
            group="setup", actors=ACTORS_SETUP,
        )

        # ------------------------------------------------------------
        # [4] X25519 shared-secret demonstration (A <-> B)
        # ------------------------------------------------------------
        reporter.emit(4, "X25519 shared-secret test", RUNNING, "Computing ECDH shared secret A\u2194B\u2026", group="setup", actors=ACTORS_SETUP)
        reporter.gate(4, "X25519 shared-secret test")
        shared_secret_a = device_a.compute_shared_secret(device_b.x25519_public_bytes)
        reporter.substep(4, "A computes DH(skA, pkB)", {"result": h(shared_secret_a)})
        shared_secret_b = device_b.compute_shared_secret(device_a.x25519_public_bytes)
        reporter.substep(4, "B computes DH(skB, pkA)", {"result": h(shared_secret_b)})
        assert shared_secret_a == shared_secret_b
        reporter.emit(
            4, "X25519 shared-secret test", SUCCESS, "Shared secret computed independently by A and B: MATCH (Diffie-Hellman symmetry).",
            detail={"shared_secret": h(shared_secret_a)}, group="setup", actors=ACTORS_SETUP,
        )

        # ------------------------------------------------------------
        # [5] Ed25519 signing + verification demonstration
        # ------------------------------------------------------------
        reporter.emit(5, "Ed25519 sign / verify test", RUNNING, "Signing a test message and verifying it\u2026", group="setup", actors=ACTORS_SETUP)
        reporter.gate(5, "Ed25519 sign / verify test")
        message = b"BEdX25519 demo message from Device A"
        signature = device_a.sign(message)
        reporter.substep(5, "A signs message with its Ed25519 private key", {"message": message.decode(), "signature": h(signature)})
        valid = device_a.verify(message, signature)
        tampered_valid = device_a.verify(message + b"!", signature)
        reporter.substep(5, "Verify original vs. a 1-byte-tampered copy", {"original_valid": str(valid), "tampered_valid": str(tampered_valid)})
        reporter.emit(
            5, "Ed25519 sign / verify test", SUCCESS if (valid and not tampered_valid) else FAILED,
            f"Signature verification: {'SUCCESS' if valid else 'FAILED'}; "
            f"tampered-message verification: {'FAILED as expected' if not tampered_valid else 'UNEXPECTEDLY SUCCEEDED'}.",
            detail={"signature": h(signature), "original_valid": str(valid), "tampered_valid": str(tampered_valid)},
            group="setup", actors=ACTORS_SETUP,
        )

        # ------------------------------------------------------------
        # [6] Connect to Ganache
        # ------------------------------------------------------------
        reporter.emit(6, "Connect to Ganache", RUNNING, "Opening Web3 HTTP connection to the local chain\u2026", group="chain", actors=ACTORS_CHAIN)
        reporter.gate(6, "Connect to Ganache")
        web3 = get_web3()
        chain_id = web3.eth.chain_id
        accounts = web3.eth.accounts
        balance = web3.from_wei(web3.eth.get_balance(accounts[0]), "ether") if accounts else "n/a"
        rpc_url = web3.provider.endpoint_uri if hasattr(web3.provider, "endpoint_uri") else "n/a"
        reporter.emit(
            6, "Connect to Ganache", SUCCESS, f"Connected. Chain ID {chain_id}.",
            detail={
                "rpc_url": rpc_url, "chain_id": str(chain_id),
                "account[0] (RA)": accounts[0] if accounts else "n/a",
                "balance_eth": str(balance), "total_accounts": str(len(accounts)),
            },
            group="chain", actors=ACTORS_CHAIN,
        )

        # ------------------------------------------------------------
        # [7] Load the deployed DeviceRegistry contract
        # ------------------------------------------------------------
        reporter.emit(7, "Load DeviceRegistry contract", RUNNING, "Reading ABI + deployed address\u2026", group="chain", actors=["contract", "chain"])
        reporter.gate(7, "Load DeviceRegistry contract")
        contract = get_device_registry_contract(web3)
        reporter.emit(
            7, "Load DeviceRegistry contract", SUCCESS, "Contract loaded.",
            detail={"contract_address": contract.address, "abi_functions": str(len(contract.abi))},
            group="chain", actors=["contract", "chain"],
        )

        # ------------------------------------------------------------
        # [8] Create the Registration Authority
        # ------------------------------------------------------------
        reporter.emit(8, "Initialize Registration Authority", RUNNING, "Binding RA to Ganache account[0]\u2026", group="chain", actors=["ra", "chain"])
        reporter.gate(8, "Initialize Registration Authority")
        ra_account = web3.eth.accounts[0]
        ra = RegistrationAuthority(web3=web3, contract=contract, ra_account=ra_account)
        reporter.emit(
            8, "Initialize Registration Authority", SUCCESS, "Registration Authority ready; this is also the contract's deployer/owner account.",
            detail={"ra_account": ra_account}, group="chain", actors=["ra", "chain"],
        )

        # ------------------------------------------------------------
        # [9] Register devices
        # ------------------------------------------------------------
        reporter.emit(9, "Register devices on-chain", RUNNING, "Deriving each device's on-chain ID (Algorithm 1), then calling registerDevice()\u2026", group="registration", actors=ACTORS_REG)
        reporter.gate(9, "Register devices on-chain")
        for name, device in (("A", device_a), ("B", device_b), ("C", device_c)):
            breakdown = explain_device_id(device.x25519_public_bytes, device.ed25519_public_bytes)
            reporter.substep(9, f"Device {name}: SHA256(pkX \u2016 pkEd \u2016 t) \u2192 fold to 64 bits via h1\u2295h2\u2295h3\u2295h4", {"device": name, **{k: str(v) for k, v in breakdown.items()}})
            reporter.gate(9, f"Device ID derived for {name}")

            result = ra.register_device(device.x25519_public_bytes, device.ed25519_public_bytes)
            device.device_id = result.device_id
            rcpt = receipt_info(web3, result.tx_hash)
            reporter.chain_call(
                "write", "registerDevice",
                {"device": name, "device_id": h(result.device_id), "tx_hash": result.tx_hash, **rcpt},
            )
            reporter.substep(9, f"registerDevice(deviceId={h(result.device_id)}, \u2026) confirmed", {"device": name, "tx_hash": result.tx_hash, **rcpt})
            reporter.emit(
                9, "Register devices on-chain", SUCCESS, f"Device {name} registered on-chain (block {rcpt.get('block_number', '?')}).",
                detail={
                    "device": name, "device_id": h(result.device_id), "tx_hash": result.tx_hash,
                    **rcpt,
                },
                group="registration", actors=ACTORS_REG,
            )
            reporter.gate(9, f"Register Device {name}")

        # ------------------------------------------------------------
        # [10] Verify on-chain public keys match the originals
        # ------------------------------------------------------------
        reporter.emit(10, "Verify on-chain public keys", RUNNING, "Reading keys back via getX25519PublicKey / getEd25519PublicKey\u2026", group="registration", actors=["contract", "chain"])
        reporter.gate(10, "Verify on-chain public keys")
        for name, device in (("A", device_a), ("B", device_b), ("C", device_c)):
            x_pub_chain, ed_pub_chain = ra.get_public_keys(device.device_id)
            reporter.chain_call("read", "getX25519PublicKey", {"device": name, "device_id": h(device.device_id)})
            reporter.chain_call("read", "getEd25519PublicKey", {"device": name, "device_id": h(device.device_id)})
            match = x_pub_chain == device.x25519_public_bytes and ed_pub_chain == device.ed25519_public_bytes
            assert match, f"Device {name} public key mismatch!"
        reporter.emit(
            10, "Verify on-chain public keys", SUCCESS, "All three devices' on-chain public keys match locally generated keys.",
            detail={"A": "MATCH", "B": "MATCH", "C": "MATCH"}, group="registration", actors=["contract", "chain"],
        )

        # ------------------------------------------------------------
        # [11] Authenticated D2D key exchange (Section 5.2 / Fig. 4)
        #      Run as its individual 1-15 protocol steps (not the
        #      one-shot wrapper) so every ephemeral value is visible.
        # ------------------------------------------------------------
        reporter.emit(11, "Authenticated key exchange", RUNNING, "Running the Fig. 4 handshake for A\u2194B and A\u2194C\u2026", group="exchange", actors=ACTORS_EXCHANGE)

        def run_handshake(initiator, responder, pair_label: str) -> bytes:
            reporter.gate(11, f"{pair_label}: initiator reads peer's key")
            reporter.chain_call("read", "isRevoked", {"pair": pair_label, "checked_device": responder.name})
            reporter.chain_call("read", "getX25519PublicKey", {"pair": pair_label, "fetched_by": initiator.name, "of_device": responder.name})
            msg, k1 = initiate_key_exchange(initiator, responder.device_id, contract)
            reporter.substep(11, f"{pair_label}: D1 \u2192 D2  \u27e8ID1, t1, h1\u27e9 (K1 = DH(skD1, pkD2))",
                              {"pair": pair_label, "K1": h(k1), "t1": str(msg.t1), "h1": h(msg.h1)})

            reporter.gate(11, f"{pair_label}: responder verifies + replies")
            reporter.chain_call("read", "isRevoked", {"pair": pair_label, "checked_device": initiator.name})
            reporter.chain_call("read", "getX25519PublicKey", {"pair": pair_label, "fetched_by": responder.name, "of_device": initiator.name})
            resp, k2 = respond_to_key_exchange(responder, msg, contract)
            reporter.substep(11, f"{pair_label}: D2 checks |now-t1|\u2264\u0394T, recomputes K2, verifies h1 \u2713, replies \u27e8t1, t2, h2\u27e9",
                              {"pair": pair_label, "K2": h(k2), "t2": str(resp.t2), "h2": h(resp.h2), "h1_verified": "true"})

            reporter.gate(11, f"{pair_label}: initiator finalizes session")
            session_key = finalize_key_exchange(k1, resp)
            reporter.substep(11, f"{pair_label}: D1 checks |now-t2|\u2264\u0394T, verifies h2 \u2713 \u2192 session established (K1==K2)",
                              {"pair": pair_label, "session_key": h(session_key)})
            return session_key

        session_key_ab = run_handshake(device_a, device_b, "A-B")
        reporter.emit(
            11, "Authenticated key exchange", SUCCESS, "A\u2194B session key established (HMAC-authenticated, Fig. 4 Steps 1-15).",
            detail={"pair": "A-B", "session_key": h(session_key_ab)}, group="exchange", actors=ACTORS_EXCHANGE,
        )
        session_key_ac = run_handshake(device_a, device_c, "A-C")
        assert session_key_ab != session_key_ac
        reporter.emit(
            11, "Authenticated key exchange", SUCCESS, "A\u2194C session key established; distinct from A\u2194B.",
            detail={"pair": "A-C", "session_key": h(session_key_ac)}, group="exchange", actors=ACTORS_EXCHANGE,
        )

        # ------------------------------------------------------------
        # [12] Live replay-attack simulation
        # ------------------------------------------------------------
        reporter.emit(12, "Live replay-attack simulation", RUNNING, "Replaying a stale handshake message\u2026", group="attack", actors=ACTORS_ATTACK)
        reporter.gate(12, "Live replay-attack simulation")
        message, _k1 = initiate_key_exchange(device_a, device_b.device_id, contract)
        stale_message = dataclasses.replace(message, t1=message.t1 - 3600)
        reporter.substep(12, "Attacker replays a captured message with t1 shifted back 1 hour", {"original_t1": str(message.t1), "replayed_t1": str(stale_message.t1)})
        try:
            respond_to_key_exchange(device_b, stale_message, contract)
            reporter.emit(12, "Live replay-attack simulation", FAILED, "Replay attack was NOT detected (unexpected).", group="attack", actors=ACTORS_ATTACK)
        except KeyExchangeError as exc:
            reporter.emit(
                12, "Live replay-attack simulation", BLOCKED, f"Replay attack correctly rejected: {exc}",
                detail={"rejection_reason": str(exc), "check": "|now - t1| \u2264 \u0394T (5s) freshness window"}, group="attack", actors=ACTORS_ATTACK,
            )

        # ------------------------------------------------------------
        # [13] Live modification-attack simulation
        # ------------------------------------------------------------
        reporter.emit(13, "Live modification-attack simulation", RUNNING, "Tampering with a handshake HMAC\u2026", group="attack", actors=ACTORS_ATTACK)
        reporter.gate(13, "Live modification-attack simulation")
        tampered = dataclasses.replace(message, h1=bytes([message.h1[0] ^ 0x01]) + message.h1[1:])
        reporter.substep(13, "Attacker flips 1 bit of h1 in an intercepted message", {"original_h1": h(message.h1), "tampered_h1": h(tampered.h1)})
        try:
            respond_to_key_exchange(device_b, tampered, contract)
            reporter.emit(13, "Live modification-attack simulation", FAILED, "Modification attack was NOT detected (unexpected).", group="attack", actors=ACTORS_ATTACK)
        except KeyExchangeError as exc:
            reporter.emit(
                13, "Live modification-attack simulation", BLOCKED, f"Modification attack correctly rejected: {exc}",
                detail={"rejection_reason": str(exc), "check": "HMAC-SHA256 integrity (constant-time compare)"}, group="attack", actors=ACTORS_ATTACK,
            )

        # ------------------------------------------------------------
        # [14] X25519 key update (Section 5.3 / Fig. 5)
        # ------------------------------------------------------------
        reporter.emit(14, "X25519 key update (Device A)", RUNNING, "Device A signing + submitting a new X25519 key\u2026", group="update", actors=ACTORS_UPDATE)
        reporter.gate(14, "X25519 key update (Device A)")
        old_x_pub = device_a.x25519_public_bytes
        request, new_private_key = build_key_update_request(device_a)
        reporter.substep(
            14, "A builds signed request \u27e8deviceId, newPkX, t\u27e9 and signs it with its Ed25519 key",
            {"new_x25519_pub": h(request.new_x25519_public_key), "timestamp": str(request.timestamp), "signature": h(request.signature)},
        )
        reporter.gate(14, "RA verifies signature + submits updateX25519PublicKey")
        result = ra.update_device_key(
            device_id=request.device_id, new_x25519_public_key=request.new_x25519_public_key,
            timestamp=request.timestamp, signature=request.signature,
        )
        rcpt = receipt_info(web3, result.tx_hash)
        reporter.chain_call("write", "updateX25519PublicKey", {"device": "A", "tx_hash": result.tx_hash, **rcpt})
        reporter.substep(14, "RA: checked |now-t|\u2264\u0394T, fetched A's Ed25519 key on-chain, verified signature \u2713, wrote new key", {"tx_hash": result.tx_hash, **rcpt})
        apply_key_update(device_a, new_private_key)
        assert device_a.x25519_public_bytes != old_x_pub
        reporter.gate(14, "Confirming updated session key")
        new_session_key_ab = run_handshake(device_a, device_b, "A-B (post-update)")
        assert new_session_key_ab != session_key_ab
        reporter.emit(
            14, "X25519 key update (Device A)", SUCCESS,
            f"Key updated on-chain (block {rcpt.get('block_number', '?')}); post-update A\u2194B session key differs from the pre-update key.",
            detail={
                "tx_hash": result.tx_hash, **rcpt,
                "old_x25519_pub": h(old_x_pub),
                "new_x25519_pub": h(device_a.x25519_public_bytes),
                "new_session_key_ab": h(new_session_key_ab),
            },
            group="update", actors=ACTORS_UPDATE,
        )

        # ------------------------------------------------------------
        # [15] Device revocation (Section 5.4 / Algorithm 6)
        # ------------------------------------------------------------
        reporter.emit(15, "Revoke Device C", RUNNING, "Calling revokeDevice() for Device C\u2026", group="revocation", actors=ACTORS_REVOKE)
        reporter.gate(15, "Revoke Device C")
        revoked_id = device_c.device_id
        reporter.substep(15, "On-chain effect: devices[deviceId].revoked = true; DeviceRevoked event emitted", {"device_id": h(revoked_id)})
        revoke_tx = revoke_and_forget(ra, revoked_id)
        rcpt = receipt_info(web3, revoke_tx)
        reporter.chain_call("write", "revokeDevice", {"device": "C", "tx_hash": revoke_tx, **rcpt})
        reporter.emit(
            15, "Revoke Device C", SUCCESS, f"Device C revoked on-chain (block {rcpt.get('block_number', '?')}).",
            detail={"tx_hash": revoke_tx, "revoked_device_id": h(revoked_id), **rcpt}, group="revocation", actors=ACTORS_REVOKE,
        )
        reporter.gate(15, "Attempting key exchange with revoked device")
        reporter.chain_call("read", "isRevoked", {"checked_device": "C", "expect": "True"})
        reporter.substep(15, "A attempts to fetch C's key; fetch_active_public_key() checks isRevoked() FIRST", {"device_id": h(revoked_id)})
        try:
            initiate_key_exchange(device_a, revoked_id, contract)
            reporter.emit(15, "Revoke Device C", FAILED, "Key exchange with revoked device SUCCEEDED (unexpected!).", group="revocation", actors=ACTORS_REVOKE)
        except KeyExchangeError as exc:
            reporter.emit(
                15, "Revoke Device C", BLOCKED, f"Key exchange with revoked device correctly rejected: {exc}",
                detail={"rejection_reason": str(exc), "note": "deviceId is permanently unusable \u2014 registered stays true, so it can never be re-registered either"}, group="revocation", actors=ACTORS_REVOKE,
            )

        # ------------------------------------------------------------
        # [16] Re-registration under a fresh identity (Section 5.4)
        # ------------------------------------------------------------
        reporter.emit(16, "Re-register Device C", RUNNING, "Issuing Device C a brand-new key pair + identity\u2026", group="revocation", actors=ACTORS_REG)
        reporter.gate(16, "Re-register Device C")
        reporter.substep(16, "Discarding C's old X25519 + Ed25519 private keys; generating brand-new pairs", {})
        rereg = reregister_device(device_c, ra)
        rcpt = receipt_info(web3, rereg.tx_hash)
        reporter.chain_call("write", "registerDevice", {"device": "C (new identity)", "device_id": h(rereg.new_device_id), "tx_hash": rereg.tx_hash, **rcpt})
        reporter.substep(
            16, "New Algorithm-1 device ID assigned \u2014 no on-chain link to the old, revoked ID",
            {"old_device_id": h(rereg.old_device_id), "new_device_id": h(rereg.new_device_id)},
        )
        assert rereg.new_device_id != revoked_id
        reporter.gate(16, "Confirming Device C can exchange keys again")
        restored_session_key = run_handshake(device_a, device_c, "A-C (re-registered)")
        reporter.emit(
            16, "Re-register Device C", SUCCESS, f"Device C re-registered under a new identity (block {rcpt.get('block_number', '?')}) and can exchange keys again.",
            detail={
                "old_device_id": h(rereg.old_device_id),
                "new_device_id": h(rereg.new_device_id),
                "tx_hash": rereg.tx_hash, **rcpt,
                "session_key_a_newc": h(restored_session_key),
            },
            group="revocation", actors=ACTORS_REG,
        )

        reporter.log("Full BEdX25519 simulation completed (Stages 1-16).", level="success")
        reporter.finish_run(success=True)

    except Exception as exc:  # noqa: BLE001 - surface any failure to the dashboard
        reporter.log(f"Simulation aborted: {exc}", level="error")
        reporter.finish_run(success=False)
        raise


def main() -> None:
    host, port = "127.0.0.1", 5050
    url = f"http://{host}:{port}"

    print("=" * 60)
    print("BEdX25519 - Live Dashboard Demo")
    print("=" * 60)
    print(f"Starting dashboard server at {url}")
    run_server(host=host, port=port)
    time.sleep(0.6)  # give Flask a moment to bind before opening the browser
    try:
        webbrowser.open(url)
    except Exception:
        pass
    print(f"If your browser didn't open automatically, open {url} yourself.")
    print("Use the Play / Pause / Step controls and speed slider in the")
    print("dashboard to control the pace. Running now...\n")

    run_demo()

    print("\nSimulation finished. The dashboard stays up so you can review it.")
    print("Press Ctrl+C to stop the server.")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        print("\nStopped.")


if __name__ == "__main__":
    main()
