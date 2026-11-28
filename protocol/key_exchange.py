"""
protocol/key_exchange.py

Stage 7: Authenticated key exchange between two IoT devices, implementing
Section 5.2 / Fig. 4 / Algorithm 3 of the BEdX25519 paper.

Unlike registration (Section 5.1), the Registration Authority is NOT
involved here at all -- devices retrieve each other's public keys
*directly* from the blockchain via read-only smart-contract calls
(`getX25519PublicKey`, `isRevoked`), exactly as the paper specifies:
"the Registration Authority does not participate in any device-to-device
communication after registration."

Protocol summary (paper notation, Fig. 4):

    D1 (initiator)                                   D2 (responder)
    --------------                                   --------------
    1. read pk_x2 from chain via SC
    2. K1 = DH(sk_x1, pk_x2)
    3. t1 = now(); h1 = HMAC_K1(ID1 || t1)
    4. send (ID1, t1, h1) -------------------------->
                                                       5. check |now - t1| <= dT
                                                       6. read pk_x1 from chain via SC
                                                       7. K2 = DH(sk_x2, pk_x1)
                                                       8. h1' = HMAC_K2(ID1 || t1)
                                                       9. if h1' != h1: ABORT
                                                       10. t2 = now(); h2 = HMAC_K2(t1 || t2)
    11. (t1, t2, h2) <--------------------------------
    12. check |now - t2| <= dT
    13. h2' = HMAC_K1(t1 || t2)
    14. if h2' != h2: ABORT
    15. SESSION ESTABLISHED, session_key = K1 (== K2)

Every failure mode raises `KeyExchangeError` with a message identifying
which check failed (stale timestamp / bad HMAC / revoked or unknown
device), which the attack-simulation tests in tests/test_security_attacks.py
exercise directly.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from dataclasses import dataclass

# Delta_T from Table 1: the maximum acceptable timestamp delay. Kept
# generous for a local simulation where "network latency" is really just
# Python function-call overhead, but small enough to meaningfully reject
# a replayed message once time has moved on.
MAX_ACCEPTABLE_DELAY_SECONDS = 5


class KeyExchangeError(Exception):
    """Raised whenever a step of the authenticated key exchange fails:
    stale/replayed timestamp, HMAC mismatch (tampering or impersonation),
    or the peer device is unknown/revoked on-chain."""


def _hmac_sha256(key: bytes, *parts: bytes) -> bytes:
    """HMAC-SHA256 over the concatenation of `parts`, using `key`."""
    mac = hmac.new(key, digestmod=hashlib.sha256)
    for part in parts:
        mac.update(part)
    return mac.digest()


def _int_to_bytes(value: int) -> bytes:
    return value.to_bytes(8, "big")


def fetch_active_public_key(contract, device_id: bytes) -> bytes:
    """
    Read a peer's X25519 public key directly from the blockchain
    (Algorithm 3: X25519 public key retrieval), refusing to hand back
    the key of a revoked device.

    This is called by BOTH devices during key exchange, and mirrors the
    on-chain `require` checks in Algorithm 3 (device must exist and must
    not be on the revocation list), just performed as an explicit
    off-chain check before the read so we can raise a clear Python error
    instead of surfacing a raw contract revert.
    """
    if contract.functions.isRevoked(device_id).call():
        raise KeyExchangeError(f"Device {device_id.hex()} is revoked; refusing to exchange keys.")
    return contract.functions.getX25519PublicKey(device_id).call()


@dataclass
class InitiationMessage:
    """Wire format for Steps 1-6 (D1 -> D2): <ID1, t1, h1>."""

    initiator_id: bytes
    t1: int
    h1: bytes


@dataclass
class ResponseMessage:
    """Wire format for Steps 7-13 (D2 -> D1): <t1, t2, h2>."""

    t1: int
    t2: int
    h2: bytes


def initiate_key_exchange(
    initiator, target_device_id: bytes, contract
) -> tuple[InitiationMessage, bytes]:
    """
    Steps 1-6 (initiator / Device D1 side).

    Retrieves the target's public key from the blockchain, derives the
    shared secret K1, and builds the authenticated <ID1, t1, h1> message
    to send to the target device.

    Returns:
        (message_to_send, shared_secret_k1)
    """
    if initiator.device_id is None:
        raise KeyExchangeError("Initiator must be registered (device_id is None).")

    peer_public_key = fetch_active_public_key(contract, target_device_id)
    k1 = initiator.compute_shared_secret(peer_public_key)

    t1 = int(time.time())
    h1 = _hmac_sha256(k1, initiator.device_id, _int_to_bytes(t1))

    return InitiationMessage(initiator_id=initiator.device_id, t1=t1, h1=h1), k1


def respond_to_key_exchange(
    responder,
    message: InitiationMessage,
    contract,
    max_delay_seconds: int = MAX_ACCEPTABLE_DELAY_SECONDS,
) -> tuple[ResponseMessage, bytes]:
    """
    Steps 7-10 (responder / Device D2 side).

    Validates the freshness of `message.t1`, retrieves the initiator's
    public key from the blockchain, derives K2, and verifies h1. If (and
    only if) verification succeeds, builds the <t1, t2, h2> response.

    Raises:
        KeyExchangeError: on a stale timestamp (replay) or HMAC mismatch
            (tampering / impersonation attempt).

    Returns:
        (response_message, shared_secret_k2)
    """
    now = int(time.time())
    if abs(now - message.t1) > max_delay_seconds:
        raise KeyExchangeError(
            f"Rejected initiation: timestamp {message.t1} is outside the "
            f"acceptable delay window (|{now} - {message.t1}| > {max_delay_seconds}s). "
            "Possible replay attack."
        )

    peer_public_key = fetch_active_public_key(contract, message.initiator_id)
    k2 = responder.compute_shared_secret(peer_public_key)

    expected_h1 = _hmac_sha256(k2, message.initiator_id, _int_to_bytes(message.t1))
    if not hmac.compare_digest(expected_h1, message.h1):
        raise KeyExchangeError(
            "Rejected initiation: HMAC verification failed. The message may "
            "have been tampered with, or the sender does not possess the "
            "private key matching the claimed device ID (impersonation)."
        )

    t2 = int(time.time())
    h2 = _hmac_sha256(k2, _int_to_bytes(message.t1), _int_to_bytes(t2))

    return ResponseMessage(t1=message.t1, t2=t2, h2=h2), k2


def finalize_key_exchange(
    initiator_shared_secret: bytes,
    response: ResponseMessage,
    max_delay_seconds: int = MAX_ACCEPTABLE_DELAY_SECONDS,
) -> bytes:
    """
    Steps 11-15 (initiator / Device D1 side, final check).

    Validates the freshness of `response.t2` and verifies h2 using K1.
    On success, the session is established and the shared session key
    (K1 == K2) is returned.

    Raises:
        KeyExchangeError: on a stale response timestamp or HMAC mismatch.

    Returns:
        The 32-byte shared session key.
    """
    now = int(time.time())
    if abs(now - response.t2) > max_delay_seconds:
        raise KeyExchangeError(
            f"Rejected response: timestamp {response.t2} is outside the "
            f"acceptable delay window (|{now} - {response.t2}| > {max_delay_seconds}s)."
        )

    expected_h2 = _hmac_sha256(
        initiator_shared_secret, _int_to_bytes(response.t1), _int_to_bytes(response.t2)
    )
    if not hmac.compare_digest(expected_h2, response.h2):
        raise KeyExchangeError(
            "Rejected response: HMAC verification failed. Session aborted "
            "(K1 != K2, or the response was tampered with)."
        )

    return initiator_shared_secret


def perform_key_exchange(
    initiator, responder, contract, max_delay_seconds: int = MAX_ACCEPTABLE_DELAY_SECONDS
) -> bytes:
    """
    Convenience wrapper that runs the full Fig. 4 handshake end-to-end
    between two in-process `IoTDevice` objects, for demos and tests.
    In a real deployment each side of this function would run on a
    physically separate device, exchanging `InitiationMessage` /
    `ResponseMessage` over the network instead of as direct Python
    functions calls.

    Returns:
        The 32-byte shared session key (identical on both sides).
    """
    message, k1 = initiate_key_exchange(initiator, responder.device_id, contract)
    response, k2 = respond_to_key_exchange(responder, message, contract, max_delay_seconds)
    session_key = finalize_key_exchange(k1, response, max_delay_seconds)

    assert session_key == k2, "Protocol invariant violated: K1 != K2"
    return session_key
