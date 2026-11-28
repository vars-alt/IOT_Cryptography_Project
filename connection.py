"""
blockchain/connection.py

Stage 4: Connects to a local Ganache blockchain via Web3.py.
Also provides a helper (Stage 5/6 support) to load the deployed
DeviceRegistry contract using its ABI + address.

No real Ethereum network, Infura, or mainnet/testnet is used anywhere.
Everything talks to your local Ganache instance only.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict

from web3 import Web3
from dotenv import load_dotenv

load_dotenv()  # reads variables from a local .env file, if present

DEFAULT_RPC_URL = "http://127.0.0.1:7545"  # Ganache GUI default
BUILD_DIR = Path(__file__).resolve().parent.parent / "contracts" / "build"


def get_web3(rpc_url: str | None = None) -> Web3:
    """
    Create and return a connected Web3 instance pointed at the local
    Ganache RPC endpoint.

    Args:
        rpc_url: Optional override. If not given, uses the GANACHE_RPC_URL
                  environment variable, falling back to the standard
                  Ganache GUI default (http://127.0.0.1:7545).
    """
    url = rpc_url or os.getenv("GANACHE_RPC_URL", DEFAULT_RPC_URL)
    web3 = Web3(Web3.HTTPProvider(url))

    if not web3.is_connected():
        raise ConnectionError(
            f"Could not connect to Ganache at {url}. "
            "Make sure Ganache is running (see README.md)."
        )
    return web3


def print_connection_info(web3: Web3) -> None:
    """Print basic diagnostic info proving we're connected to Ganache."""
    chain_id = web3.eth.chain_id
    accounts = web3.eth.accounts

    print("Blockchain connection: SUCCESS")
    print(f"Connected chain ID: {chain_id}")
    if accounts:
        print(f"Example available account: {accounts[0]}")
        print(f"Balance: {web3.from_wei(web3.eth.get_balance(accounts[0]), 'ether')} ETH (test funds)")
    else:
        print("WARNING: No accounts found on this Ganache instance.")


def load_contract_artifact() -> Dict[str, Any]:
    """
    Load the compiled contract artifact (ABI + deployed address) that
    scripts/compile_and_deploy.py writes out after deployment.

    Expected file: contracts/build/DeviceRegistry.json
        {
          "abi": [...],
          "address": "0x..."
        }
    """
    artifact_path = BUILD_DIR / "DeviceRegistry.json"
    if not artifact_path.exists():
        raise FileNotFoundError(
            f"Contract artifact not found at {artifact_path}. "
            "Run `python scripts/compile_and_deploy.py` first."
        )
    with open(artifact_path, "r", encoding="utf-8") as f:
        return json.load(f)


def get_device_registry_contract(web3: Web3):
    """Return a Web3 contract instance for the deployed DeviceRegistry."""
    artifact = load_contract_artifact()
    address_env = os.getenv("CONTRACT_ADDRESS")  # allows .env override
    address = Web3.to_checksum_address(address_env or artifact["address"])
    return web3.eth.contract(address=address, abi=artifact["abi"])


if __name__ == "__main__":
    w3 = get_web3()
    print_connection_info(w3)
