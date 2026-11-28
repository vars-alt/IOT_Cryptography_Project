"""
protocol/key_update.py

Stage 8: X25519 key-pair update, implementing Section 5.3 / Fig. 5 of the
BEdX25519 paper.

Flow (paper notation):

    Device D_i                              Registration Authority
    -----------                             -----------------------
    1. generate fresh {sk_x_new, pk_x_new}
       t_i = now()
       sigma_i = Sign_sk_s(ID_i || pk_x_new || t_i)
    2. send <ID_i, pk_x_new, t_i, sigma_i> ------------------------->
                                             3. check |now - t_i| <= dT
                                             4-6. fetch pk_s_i from chain
                                                  (Algorithm 4)
                                             7. verify sigma_i with pk_s_i
                                             8-11. call updateX25519PublicKey
                                                   on-chain (Algorithm 5)
    14. (device applies the new key pair locally only after the RA's
        update call succeeds -- see `apply_key_update` below)

This module intentionally splits "build the signed request" (device
side, `build_key_update_request`) from "process it" (RA side, already
implemented as `RegistrationAuthority.update_device_key` in
registration_authority/ra.py) so that, exactly as in the paper, the new
private key is generated and signed *before* being sent anywhere, and is
only committed to the device's local, persistent storage after the RA
confirms the on-chain update succeeded -- never before.
"""

from __future__ import annotations

import time
from dataclasses import dataclass

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey


class KeyUpdateError(Exception):
    """Raised if a device tries to apply a key update it never actually
    requested / was never confirmed by the RA."""


@dataclass
class KeyUpdateRequest:
    """Wire format for Step 2: <ID_i, pk_x_new, t_i, sigma_i>."""

    device_id: bytes
    new_x25519_public_key: bytes
    timestamp: int
    signature: bytes


def build_key_update_request(device) -> tuple[KeyUpdateRequest, X25519PrivateKey]:
    """
    Step 1 (device side): generate a fresh X25519 key pair, sign
    (ID_i || pk_x_new || t_i) with the device's existing Ed25519 private
    key, and package it into a `KeyUpdateRequest`.

    IMPORTANT: this does NOT mutate `device` yet. The new private key is
    returned separately so the caller can only commit it to the device
    (via `apply_key_update`) after the RA has confirmed the on-chain
    update, matching the paper's "update-then-commit" ordering (Fig. 5,
    Steps 1-19).
    """
    if device.device_id is None:
        raise KeyUpdateError("Device must be registered before it can request a key update.")

    new_private_key = X25519PrivateKey.generate()
    new_public_key_bytes = new_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )

    timestamp = int(time.time())
    payload = device.device_id + new_public_key_bytes + timestamp.to_bytes(8, "big")
    signature = device.sign(payload)

    request = KeyUpdateRequest(
        device_id=device.device_id,
        new_x25519_public_key=new_public_key_bytes,
        timestamp=timestamp,
        signature=signature,
    )
    return request, new_private_key


def apply_key_update(device, new_private_key: X25519PrivateKey) -> None:
    """
    Steps 14-19 (device side): once the RA has confirmed the on-chain
    update succeeded, replace the device's locally stored X25519 private
    key with the new one.
    """
    device._x25519_private_key = new_private_key
    device._x25519_public_key = new_private_key.public_key()


def perform_key_update(device, ra) -> str:
    """
    Convenience wrapper running the full Fig. 5 flow end-to-end for a
    single in-process `IoTDevice`: build the signed request, submit it to
    the RA (which verifies the signature and writes the new key
    on-chain), and only then commit the new key pair locally.

    Returns:
        The transaction hash of the on-chain key-update transaction.

    Raises:
        registration_authority.ra.RegistrationAuthorityError: if the RA
            rejects the request (stale timestamp or bad signature) --
            in that case the device's old key pair is left untouched.
    """
    request, new_private_key = build_key_update_request(device)

    result = ra.update_device_key(
        device_id=request.device_id,
        new_x25519_public_key=request.new_x25519_public_key,
        timestamp=request.timestamp,
        signature=request.signature,
    )

    # Only commit the new key pair after the RA/blockchain confirmed it.
    apply_key_update(device, new_private_key)
    return result.tx_hash
