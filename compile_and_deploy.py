"""
scripts/compile_and_deploy.py

Compiles contracts/DeviceRegistry.sol using py-solc-x and deploys it to
your locally running Ganache instance. Writes the resulting ABI + deployed
address to contracts/build/DeviceRegistry.json, which blockchain/connection.py
reads at runtime.

Run this ONCE per Ganache session (every time you restart Ganache, its
in-memory chain resets, so you need to redeploy).

Usage:
    python scripts/compile_and_deploy.py
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

from solcx import compile_standard, install_solc, set_solc_version

# Make the project root importable when running this script directly.
sys.path.append(str(Path(__file__).resolve().parent.parent))

from blockchain.connection import get_web3  # noqa: E402

SOLC_VERSION = "0.8.20"
PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONTRACT_PATH = PROJECT_ROOT / "contracts" / "DeviceRegistry.sol"
BUILD_DIR = PROJECT_ROOT / "contracts" / "build"


def compile_contract() -> dict:
    install_solc(SOLC_VERSION)
    set_solc_version(SOLC_VERSION)

    source = CONTRACT_PATH.read_text(encoding="utf-8")

    compiled = compile_standard(
        {
            "language": "Solidity",
            "sources": {"DeviceRegistry.sol": {"content": source}},
            "settings": {
                "outputSelection": {
                    "*": {"*": ["abi", "evm.bytecode.object"]}
                }
            },
        },
        solc_version=SOLC_VERSION,
    )

    contract_data = compiled["contracts"]["DeviceRegistry.sol"]["DeviceRegistry"]
    abi = contract_data["abi"]
    bytecode = contract_data["evm"]["bytecode"]["object"]
    return {"abi": abi, "bytecode": bytecode}


def deploy_contract(abi: list, bytecode: str) -> str:
    web3 = get_web3()
    deployer_account = web3.eth.accounts[0]  # first Ganache account = RA

    DeviceRegistry = web3.eth.contract(abi=abi, bytecode=bytecode)
    tx_hash = DeviceRegistry.constructor().transact({"from": deployer_account})
    receipt = web3.eth.wait_for_transaction_receipt(tx_hash)

    print(f"Deployed DeviceRegistry at: {receipt.contractAddress}")
    print(f"Deployed by (Registration Authority account): {deployer_account}")
    return receipt.contractAddress


def main() -> None:
    print("Compiling DeviceRegistry.sol ...")
    compiled = compile_contract()
    print("Compilation successful.")

    print("Deploying to Ganache ...")
    address = deploy_contract(compiled["abi"], compiled["bytecode"])

    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    artifact_path = BUILD_DIR / "DeviceRegistry.json"
    with open(artifact_path, "w", encoding="utf-8") as f:
        json.dump({"abi": compiled["abi"], "address": address}, f, indent=2)

    print(f"Saved ABI + address to {artifact_path}")
    print("\nYou can now run: python scripts/main_demo.py")


if __name__ == "__main__":
    main()
