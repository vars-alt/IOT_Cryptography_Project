"""
registration_authority/ra.py

Stage 6: Simulated Registration Authority (RA).

Architecture (per the project brief):

    IoT Device
         |
         | public keys
         v
    Registration Authority
         |
         | Web3.py transaction
         v
    DeviceRegistry Smart Contract
         |
         v
    Ganache Blockchain

The RA:
    1. Receives a device's public keys (X25519 + Ed25519).
    2. Generates a unique device ID (Algorithm 1 from the BEdX25519 paper).
    3. Calls registerDevice() on the smart contract.
    4. Stores the transaction hash.
    5. Returns the device ID to the device.

SECURITY RULES ENFORCED HERE:
    - The RA's methods only ever accept PUBLIC key bytes as parameters.
      There is no code path in this class that can accept, store, or log
      a private key.
    - Nothing here writes secret material to disk or to logs.
"""

from __future__ import annotations

import hashlib
import time
from dataclasses import dataclass
from typing import Tuple

from web3 import Web3
from web3.contract.contract import Contract

from devices.iot_device import IoTDevice

# Maximum acceptable clock delay (paper's Delta_T) for timestamp-based
# freshness checks on key-update requests (Section 5.3).
MAX_UPDATE_DELAY_SECONDS = 30


class RegistrationAuthorityError(Exception):
    """Raised when the RA rejects a request (bad signature, stale
    timestamp, unknown/revoked device, etc.)."""


def generate_device_id(x25519_public_key: bytes, ed25519_public_key: bytes) -> bytes:
    """
    Implements Algorithm 1 (Unique ID generation) from the BEdX25519 paper.

    Paper's algorithm:
        t   <- Now()                                  # Unix timestamp
        d   <- <pk_x_i || pk_s_i || t>                 # deterministic encoding
        H   <- SHA256(d)                               # H in {0,1}^256
        h1  <- H[0:63]     (most significant 64 bits)
        h2  <- H[64:127]
        h3  <- H[128:191]
        h4  <- H[192:255]
        ID_i <- h1 XOR h2 XOR h3 XOR h4                 # 64-bit (8-byte) ID
        return ID_i

    This folds the 256-bit hash down to a compact 64-bit (8-byte) ID by
    XOR-ing four 64-bit chunks together, which matches Table 7 of the
    paper ("IoT Device ID: 8 bytes") and keeps on-chain storage cheap.

    Returns:
        8 raw bytes representing the device ID.
    """
    timestamp = int(time.time())
    # Deterministic encoding: pubkey_x || pubkey_ed || timestamp (8-byte big-endian)
    encoded = x25519_public_key + ed25519_public_key + timestamp.to_bytes(8, "big")

    digest = hashlib.sha256(encoded).digest()  # 32 bytes = 256 bits

    h1 = digest[0:8]
    h2 = digest[8:16]
    h3 = digest[16:24]
    h4 = digest[24:32]

    device_id = bytes(a ^ b ^ c ^ d for a, b, c, d in zip(h1, h2, h3, h4))
    return device_id  # 8 bytes -> maps directly to Solidity's `bytes8`


@dataclass
class RegistrationResult:
    device_id: bytes
    tx_hash: str


class RegistrationAuthority:
    """
    Simulated Registration Authority. Holds a reference to the deployed
    DeviceRegistry contract and the Ganache account authorized to call it.
    """

    def __init__(self, web3: Web3, contract: Contract, ra_account: str):
        """
        Args:
            web3: Connected Web3 instance (see blockchain/connection.py).
            contract: The DeviceRegistry contract instance.
            ra_account: The Ganache account address for the RA. This MUST
                        be the same account that deployed the contract
                        (i.e. the contract's `owner`), otherwise every
                        registerDevice() call will revert with
                        "not the Registration Authority".
        """
        self.web3 = web3
        self.contract = contract
        self.ra_account = ra_account

    def register_device(
        self, x25519_public_key: bytes, ed25519_public_key: bytes
    ) -> RegistrationResult:
        """
        Register a device's public keys on-chain and return its new ID.

        Only public key bytes are accepted/used here -- never private keys.
        """
        if len(x25519_public_key) != 32 or len(ed25519_public_key) != 32:
            raise ValueError("Both public keys must be exactly 32 raw bytes.")

        device_id = generate_device_id(x25519_public_key, ed25519_public_key)

        tx_hash = self.contract.functions.registerDevice(
            device_id,
            x25519_public_key,
            ed25519_public_key,
        ).transact({"from": self.ra_account})

        receipt = self.web3.eth.wait_for_transaction_receipt(tx_hash)

        return RegistrationResult(
            device_id=device_id,
            tx_hash=receipt.transactionHash.hex(),
        )

    def get_public_keys(self, device_id: bytes) -> Tuple[bytes, bytes]:
        """Read a device's public keys back from the smart contract."""
        x25519_pub = self.contract.functions.getX25519PublicKey(device_id).call()
        ed25519_pub = self.contract.functions.getEd25519PublicKey(device_id).call()
        return x25519_pub, ed25519_pub

    def get_revocation_status(self, device_id: bytes) -> bool:
        """Return True if `device_id` has been revoked on-chain."""
        return self.contract.functions.isRevoked(device_id).call()

    # ------------------------------------------------------------------
    # Section 5.3: Update X25519 key pair (Fig. 5 / Algorithm 5)
    # ------------------------------------------------------------------
    def update_device_key(
        self,
        device_id: bytes,
        new_x25519_public_key: bytes,
        timestamp: int,
        signature: bytes,
        max_delay_seconds: int = MAX_UPDATE_DELAY_SECONDS,
    ) -> RegistrationResult:
        """
        Process a device's signed key-update request, exactly as described
        in Fig. 5 / Section 5.3:

          1. Check that `timestamp` is within the acceptable delay window
             (Delta_T) of the RA's current clock -- rejects stale/replayed
             update requests.
          2. Retrieve the device's Ed25519 public (signature-verification)
             key from the blockchain (Algorithm 4: Ed25519 public key
             retrieval) -- this also rejects unknown or revoked devices.
          3. Verify `signature` over (device_id || new_x25519_public_key ||
             timestamp) using that Ed25519 key.
          4. Only if both checks pass, invoke the smart contract's
             `updateX25519PublicKey` (Algorithm 5: On-chain key update).

        Raises:
            RegistrationAuthorityError: on stale timestamp or bad signature.
        """
        now = int(time.time())
        if abs(now - timestamp) > max_delay_seconds:
            raise RegistrationAuthorityError(
                "Key update rejected: timestamp outside the acceptable "
                f"delay window (|{now} - {timestamp}| > {max_delay_seconds}s)."
            )

        # Algorithm 4: Ed25519 public key retrieval (reverts on-chain, via
        # the contract's own `require`, if the device is unknown -- Web3
        # surfaces that as an exception here, which we let propagate).
        ed25519_public_key = self.contract.functions.getEd25519PublicKey(device_id).call()
        if self.get_revocation_status(device_id):
            raise RegistrationAuthorityError(
                f"Key update rejected: device {device_id.hex()} is revoked."
            )

        payload = device_id + new_x25519_public_key + timestamp.to_bytes(8, "big")
        if not IoTDevice.verify_with_public_bytes(ed25519_public_key, payload, signature):
            raise RegistrationAuthorityError(
                "Key update rejected: Ed25519 signature verification failed "
                "(request may be forged or tampered with)."
            )

        tx_hash = self.contract.functions.updateX25519PublicKey(
            device_id, new_x25519_public_key
        ).transact({"from": self.ra_account})
        receipt = self.web3.eth.wait_for_transaction_receipt(tx_hash)

        return RegistrationResult(device_id=device_id, tx_hash=receipt.transactionHash.hex())

    # ------------------------------------------------------------------
    # Section 5.4: Device revocation and re-registration (Algorithm 6)
    # ------------------------------------------------------------------
    def revoke_device(self, device_id: bytes) -> str:
        """
        Revoke `device_id` on-chain. Only the RA may call this (enforced
        by the contract's `onlyAuthorized` modifier). Once revoked, the
        device ID can never be reused -- the device must re-register with
        a brand-new key pair (and therefore a brand-new device ID) via
        `register_device()` to rejoin the network, per Section 5.4.

        Returns:
            The transaction hash of the revocation transaction.
        """
        tx_hash = self.contract.functions.revokeDevice(device_id).transact(
            {"from": self.ra_account}
        )
        receipt = self.web3.eth.wait_for_transaction_receipt(tx_hash)
        return receipt.transactionHash.hex()
