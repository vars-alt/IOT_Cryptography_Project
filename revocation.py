"""
protocol/revocation.py

Stage 9: Device revocation and re-registration, implementing Section 5.4 /
Algorithm 6 of the BEdX25519 paper.

Revoking a device is a single RA-authorized on-chain call
(`RegistrationAuthority.revoke_device`, already implemented in
registration_authority/ra.py). What this module adds is the
*re-registration* half of Section 5.4:

    "To reintroduce the device into the network, a complete
    re-registration is required. The device must generate new
    cryptographic key pairs (X25519 for key exchange and Ed25519 for
    digital signatures) to ensure that no residual information from the
    compromised state is reused."

i.e. a revoked device ID is permanently dead. Rejoining means throwing
away ALL old key material -- both X25519 and Ed25519 -- and registering
as what is, on-chain, an entirely new device with a fresh ID.
"""

from __future__ import annotations

from dataclasses import dataclass

from devices.iot_device import IoTDevice
from registration_authority.ra import RegistrationAuthority, RegistrationResult


class RevocationError(Exception):
    """Raised when an operation is attempted against a device ID that is
    (or should be) on the revocation list."""


@dataclass
class ReregistrationResult:
    old_device_id: bytes
    new_device_id: bytes
    tx_hash: str


def revoke_and_forget(ra: RegistrationAuthority, device_id: bytes) -> str:
    """
    Revoke `device_id` on-chain (Algorithm 6). After this call, every
    honest device will refuse to complete a key exchange with
    `device_id` (see protocol/key_exchange.py::fetch_active_public_key,
    which checks `isRevoked` before returning a public key).

    Returns:
        The revocation transaction hash.
    """
    return ra.revoke_device(device_id)


def reregister_device(
    device: IoTDevice, ra: RegistrationAuthority
) -> ReregistrationResult:
    """
    Perform the full re-registration flow for a (typically previously
    revoked) device, per Section 5.4:

      1. Generate a brand-new X25519 key pair.
      2. Generate a brand-new Ed25519 key pair.
      3. Register the new public keys with the RA, which assigns a new
         device ID (Algorithm 1) distinct from the old, revoked one.

    The device's OLD private keys are discarded (overwritten) in step 1
    and 2 -- there is no path back to the compromised key material.

    Returns:
        A `ReregistrationResult` recording both the old and new device
        IDs, for logging/demo purposes.
    """
    old_device_id = device.device_id

    # Steps 1-2: fresh key pairs, discarding the old ones.
    device.generate_x25519_keys()
    device.generate_ed25519_keys()

    # Step 3: register as a new device (Section 5.1 flow, reused as-is).
    result: RegistrationResult = ra.register_device(
        device.x25519_public_bytes, device.ed25519_public_bytes
    )
    device.device_id = result.device_id

    return ReregistrationResult(
        old_device_id=old_device_id,
        new_device_id=result.device_id,
        tx_hash=result.tx_hash,
    )
