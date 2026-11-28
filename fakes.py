"""
tests/fakes.py

Lightweight in-memory stand-ins for `web3.Web3` and the deployed
`DeviceRegistry` contract, implementing just enough of their interface
(`.functions.X(...).call()` / `.transact(...)`, plus
`web3.eth.wait_for_transaction_receipt`) for `RegistrationAuthority` and
the `protocol/` modules to run against, WITHOUT a running Ganache
instance. This lets the Section 5.2/5.3/5.4 protocol logic be unit
tested quickly and deterministically; the real end-to-end path against
an actual chain is still exercised by scripts/main_demo.py.

The Solidity contract's `require(...)` revert semantics are reproduced
here as plain Python exceptions so that the same failure modes (unknown
device, already registered, revoked, not authorized) are observable in
tests.
"""

from __future__ import annotations

import itertools
from dataclasses import dataclass, field
from typing import Dict


class ContractLogicError(Exception):
    """Stand-in for web3's ContractLogicError, raised on a simulated
    Solidity `require(...)` failure."""


@dataclass
class _Device:
    x25519_public_key: bytes
    ed25519_public_key: bytes
    revoked: bool = False


@dataclass
class _Receipt:
    transactionHash: "_TxHash"


class _TxHash:
    def __init__(self, value: bytes):
        self._value = value

    def hex(self) -> str:
        return "0x" + self._value.hex()


class FakeEth:
    def __init__(self, accounts):
        self.accounts = accounts
        self.chain_id = 1337

    def wait_for_transaction_receipt(self, tx_hash):
        return _Receipt(transactionHash=tx_hash)


class FakeWeb3:
    """Minimal stand-in for `web3.Web3`."""

    def __init__(self, accounts=("0xRA_ACCOUNT",)):
        self.eth = FakeEth(list(accounts))

    def is_connected(self) -> bool:
        return True


class _BoundCall:
    """Represents `contract.functions.someMethod(*args)` before `.call()`
    or `.transact()` is invoked on it."""

    def __init__(self, fn, args):
        self._fn = fn
        self._args = args

    def call(self):
        return self._fn(*self._args, sender=None, is_call=True)

    def transact(self, tx_opts):
        return self._fn(*self._args, sender=tx_opts.get("from"), is_call=False)


class _Functions:
    def __init__(self, contract: "FakeDeviceRegistry"):
        self._contract = contract

    def registerDevice(self, device_id, x25519_pub, ed25519_pub):
        return _BoundCall(self._contract._register_device, (device_id, x25519_pub, ed25519_pub))

    def getX25519PublicKey(self, device_id):
        return _BoundCall(self._contract._get_x25519, (device_id,))

    def getEd25519PublicKey(self, device_id):
        return _BoundCall(self._contract._get_ed25519, (device_id,))

    def isRevoked(self, device_id):
        return _BoundCall(self._contract._is_revoked, (device_id,))

    def updateX25519PublicKey(self, device_id, new_x25519_pub):
        return _BoundCall(self._contract._update_x25519, (device_id, new_x25519_pub))

    def revokeDevice(self, device_id):
        return _BoundCall(self._contract._revoke, (device_id,))


class FakeDeviceRegistry:
    """
    In-memory re-implementation of contracts/DeviceRegistry.sol's public
    interface, faithful to its `require(...)` checks and `onlyAuthorized`
    modifier, so RegistrationAuthority and protocol/* can be tested
    without Ganache/Web3/solc.
    """

    def __init__(self, owner: str = "0xRA_ACCOUNT"):
        self.owner = owner
        self._devices: Dict[bytes, _Device] = {}
        self._tx_counter = itertools.count(1)
        self.functions = _Functions(self)

    def _new_tx_hash(self) -> _TxHash:
        return _TxHash(next(self._tx_counter).to_bytes(32, "big"))

    def _require_authorized(self, sender):
        if sender != self.owner:
            raise ContractLogicError(
                "DeviceRegistry: caller is not the Registration Authority"
            )

    def _register_device(self, device_id, x25519_pub, ed25519_pub, sender, is_call):
        self._require_authorized(sender)
        if device_id in self._devices:
            raise ContractLogicError("DeviceRegistry: device ID already registered")
        self._devices[device_id] = _Device(x25519_pub, ed25519_pub)
        return self._new_tx_hash()

    def _get_x25519(self, device_id, sender, is_call):
        self._require_registered(device_id)
        return self._devices[device_id].x25519_public_key

    def _get_ed25519(self, device_id, sender, is_call):
        self._require_registered(device_id)
        return self._devices[device_id].ed25519_public_key

    def _is_revoked(self, device_id, sender, is_call):
        self._require_registered(device_id)
        return self._devices[device_id].revoked

    def _update_x25519(self, device_id, new_pub, sender, is_call):
        self._require_authorized(sender)
        self._require_registered(device_id)
        if self._devices[device_id].revoked:
            raise ContractLogicError("DeviceRegistry: device is revoked")
        self._devices[device_id].x25519_public_key = new_pub
        return self._new_tx_hash()

    def _revoke(self, device_id, sender, is_call):
        self._require_authorized(sender)
        self._require_registered(device_id)
        if self._devices[device_id].revoked:
            raise ContractLogicError("DeviceRegistry: device already revoked")
        self._devices[device_id].revoked = True
        return self._new_tx_hash()

    def _require_registered(self, device_id):
        if device_id not in self._devices:
            raise ContractLogicError("DeviceRegistry: device not registered")
