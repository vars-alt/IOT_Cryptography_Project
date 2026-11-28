"""
devices/iot_device.py

Simulated IoT device for the BEdX25519 protocol demo.

This module implements Stages 1-3 of the project:
  - Stage 1: The IoTDevice class / data model.
  - Stage 2: X25519 key generation + shared-secret demonstration.
  - Stage 3: Ed25519 key generation + sign/verify demonstration.

IMPORTANT SECURITY NOTE:
  We NEVER implement the elliptic-curve math ourselves. All cryptographic
  operations use the `cryptography` library (pyca/cryptography), which wraps
  well-audited, constant-time implementations (backed by OpenSSL). Rolling
  your own crypto primitives is a common and dangerous mistake -- don't do it.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization
from cryptography.exceptions import InvalidSignature


@dataclass
class IoTDevice:
    """
    Represents a single simulated IoT device.

    Attributes:
        name: Human-friendly label for logging/demo purposes only
              (e.g. "Device A"). This is NOT the on-chain device ID.
        device_id: The unique on-chain identifier assigned during
              registration (Stage 6). It is `None` until the device
              has been registered with the Registration Authority.
        _x25519_private_key / _x25519_public_key:
              X25519 key pair used for Diffie-Hellman style key exchange.
        _ed25519_private_key / _ed25519_public_key:
              Ed25519 key pair used for digital signatures.
    """

    name: str
    device_id: Optional[bytes] = None

    _x25519_private_key: Optional[X25519PrivateKey] = field(default=None, repr=False)
    _x25519_public_key: Optional[X25519PublicKey] = field(default=None, repr=False)

    _ed25519_private_key: Optional[Ed25519PrivateKey] = field(default=None, repr=False)
    _ed25519_public_key: Optional[Ed25519PublicKey] = field(default=None, repr=False)

    # ------------------------------------------------------------------
    # Stage 2: X25519 key generation
    # ------------------------------------------------------------------
    def generate_x25519_keys(self) -> None:
        """
        Generate an X25519 key pair for this device.

        The private key MUST stay on the device and is never transmitted
        or written to the blockchain. Only the public key is ever shared.
        """
        self._x25519_private_key = X25519PrivateKey.generate()
        self._x25519_public_key = self._x25519_private_key.public_key()

    @property
    def x25519_public_bytes(self) -> bytes:
        """Return the raw 32-byte X25519 public key (safe to share/register)."""
        if self._x25519_public_key is None:
            raise ValueError(f"{self.name}: X25519 keys not generated yet.")
        return self._x25519_public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def compute_shared_secret(self, peer_public_key_bytes: bytes) -> bytes:
        """
        Perform an X25519 Diffie-Hellman exchange using this device's
        private key and a peer's raw public key bytes.

        Returns:
            32-byte raw shared secret. NOTE: in a production system this
            raw ECDH output should be passed through a KDF (e.g. HKDF)
            before use as a symmetric key. That step belongs to a later
            stage (out of scope here) and is intentionally omitted.
        """
        if self._x25519_private_key is None:
            raise ValueError(f"{self.name}: X25519 keys not generated yet.")
        peer_public_key = X25519PublicKey.from_public_bytes(peer_public_key_bytes)
        return self._x25519_private_key.exchange(peer_public_key)

    # ------------------------------------------------------------------
    # Stage 3: Ed25519 key generation, signing, and verification
    # ------------------------------------------------------------------
    def generate_ed25519_keys(self) -> None:
        """Generate an Ed25519 signing key pair for this device."""
        self._ed25519_private_key = Ed25519PrivateKey.generate()
        self._ed25519_public_key = self._ed25519_private_key.public_key()

    @property
    def ed25519_public_bytes(self) -> bytes:
        """Return the raw 32-byte Ed25519 public (verification) key."""
        if self._ed25519_public_key is None:
            raise ValueError(f"{self.name}: Ed25519 keys not generated yet.")
        return self._ed25519_public_key.public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )

    def sign(self, message: bytes) -> bytes:
        """Sign `message` with this device's Ed25519 private key."""
        if self._ed25519_private_key is None:
            raise ValueError(f"{self.name}: Ed25519 keys not generated yet.")
        return self._ed25519_private_key.sign(message)

    def verify(self, message: bytes, signature: bytes) -> bool:
        """
        Verify `signature` over `message` using THIS device's own public key.
        (Used when a device or observer wants to check something this
        device itself signed.)
        """
        if self._ed25519_public_key is None:
            raise ValueError(f"{self.name}: Ed25519 keys not generated yet.")
        return self._verify_with_public_key(self._ed25519_public_key, message, signature)

    @staticmethod
    def verify_with_public_bytes(
        public_key_bytes: bytes, message: bytes, signature: bytes
    ) -> bool:
        """
        Verify a signature using an arbitrary raw Ed25519 public key
        (e.g. one retrieved from the blockchain for a peer device).
        """
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        return IoTDevice._verify_with_public_key(public_key, message, signature)

    @staticmethod
    def _verify_with_public_key(
        public_key: Ed25519PublicKey, message: bytes, signature: bytes
    ) -> bool:
        try:
            public_key.verify(signature, message)
            return True
        except InvalidSignature:
            return False

    def __repr__(self) -> str:  # pragma: no cover - cosmetic only
        dev_id = self.device_id.hex() if self.device_id else None
        return f"IoTDevice(name={self.name!r}, device_id={dev_id})"


# ----------------------------------------------------------------------
# Stage 2 demonstration: X25519 shared-secret agreement between two devices
# ----------------------------------------------------------------------
def demonstrate_x25519_key_exchange() -> None:
    """
    Creates Device A and Device B, generates X25519 keys for both, and
    proves that:
        A_private + B_public  ==  B_private + A_public  (shared secret)
    """
    device_a = IoTDevice(name="Device A")
    device_b = IoTDevice(name="Device B")

    device_a.generate_x25519_keys()
    device_b.generate_x25519_keys()

    shared_secret_a = device_a.compute_shared_secret(device_b.x25519_public_bytes)
    shared_secret_b = device_b.compute_shared_secret(device_a.x25519_public_bytes)

    print(f"Shared secret (A's view): {shared_secret_a.hex()}")
    print(f"Shared secret (B's view): {shared_secret_b.hex()}")

    assert shared_secret_a == shared_secret_b, "Shared secrets do NOT match!"
    print("Shared secret A == Shared secret B -> SUCCESS")


# ----------------------------------------------------------------------
# Stage 3 demonstration: Ed25519 signing + verification (and tamper check)
# ----------------------------------------------------------------------
def demonstrate_ed25519_signing() -> None:
    """
    Device A signs a message, verifies it, then shows that modifying the
    message causes verification to fail.
    """
    device_a = IoTDevice(name="Device A")
    device_a.generate_ed25519_keys()

    message = b"Hello from Device A"
    signature = device_a.sign(message)

    is_valid = device_a.verify(message, signature)
    print(f"Signature verification (original message): {'SUCCESS' if is_valid else 'FAILED'}")
    assert is_valid

    tampered_message = b"Hello from Device A!!"  # modified
    is_valid_tampered = device_a.verify(tampered_message, signature)
    print(
        "Signature verification (tampered message): "
        f"{'SUCCESS' if is_valid_tampered else 'FAILED as expected'}"
    )
    assert not is_valid_tampered


if __name__ == "__main__":
    print("=== X25519 demonstration ===")
    demonstrate_x25519_key_exchange()
    print("\n=== Ed25519 demonstration ===")
    demonstrate_ed25519_signing()
