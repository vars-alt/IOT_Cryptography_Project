# BEdX25519 Simulation (Stages 1-14, full protocol)

A fully simulated, single-laptop implementation of the **entire**
**BEdX25519** protocol (Hasan et al., *Journal of Information Security
and Applications*, 2026): simulated IoT devices generating X25519 +
Ed25519 key pairs, registering their **public** keys on a local
Ethereum-compatible blockchain (Ganache) through a Solidity smart contract
via a simulated Registration Authority (RA) — and now also performing
authenticated device-to-device key exchange (Section 5.2), X25519 key
updates (Section 5.3), and device revocation + re-registration
(Section 5.4), with software-level reproductions of the paper's replay,
modification, and impersonation attack simulations (Section 7.2.4).

**No physical hardware is used anywhere** (no ESP32, no Arduino IDE, no
ESP-NOW). Devices are plain Python objects. The "blockchain" is a local
Ganache instance running on your own machine — not any real network.

---

## 1. Folder structure

```
bedx25519/
├── devices/
│   ├── __init__.py
│   └── iot_device.py          # IoTDevice class: X25519 + Ed25519 keys, sign/verify
├── blockchain/
│   ├── __init__.py
│   └── connection.py          # Web3.py connection to Ganache + contract loader
├── contracts/
│   ├── DeviceRegistry.sol     # Solidity smart contract (registration, update, revoke)
│   └── build/                 # (generated) compiled ABI + deployed address
│       └── DeviceRegistry.json
├── registration_authority/
│   ├── __init__.py
│   └── ra.py                  # Device-ID generation (Algorithm 1), registration,
│                               # key-update verification (Algorithm 4/5), revocation
├── protocol/
│   ├── __init__.py
│   ├── key_exchange.py        # Section 5.2 / Fig. 4: HMAC + timestamp D2D key exchange
│   ├── key_update.py          # Section 5.3 / Fig. 5: signed X25519 key rotation
│   └── revocation.py          # Section 5.4 / Algorithm 6: revoke + re-register
├── scripts/
│   ├── compile_and_deploy.py  # Compiles + deploys DeviceRegistry.sol to Ganache
│   └── main_demo.py           # Runs the full Stage 1-14 end-to-end demo
├── tests/
│   ├── fakes.py                        # In-memory Web3/contract doubles (no Ganache needed)
│   ├── test_devices_and_ra.py          # Crypto + Algorithm 1 unit tests
│   ├── test_key_exchange.py            # Section 5.2 unit tests
│   ├── test_key_update_and_revocation.py  # Section 5.3 / 5.4 unit tests
│   └── test_security_attacks.py        # Replay / modification / impersonation sims
├── requirements.txt
├── .env.example
└── README.md
```

### What each file does

| File | Purpose |
|---|---|
| `devices/iot_device.py` | `IoTDevice` class. Generates X25519 (key exchange) and Ed25519 (signing) key pairs using the `cryptography` library. Never hand-rolls elliptic-curve math. Includes demo functions for shared-secret agreement and sign/verify. |
| `blockchain/connection.py` | Connects to Ganache via Web3.py, verifies the connection, and loads the deployed `DeviceRegistry` contract using its saved ABI + address. |
| `contracts/DeviceRegistry.sol` | The on-chain registry: `registerDevice`, `getDevice`, `getX25519PublicKey`, `getEd25519PublicKey`, `isRevoked`, `updateX25519PublicKey`, `revokeDevice`. Only the RA (contract deployer) can register/update/revoke. Emits `DeviceRegistered`, `DeviceKeyUpdated`, `DeviceRevoked`. |
| `registration_authority/ra.py` | `generate_device_id()` implements Algorithm 1. `RegistrationAuthority` wraps registration, `update_device_key()` (verifies the device's Ed25519 signature + timestamp before writing on-chain, Algorithm 4/5), `revoke_device()` (Algorithm 6), and `get_revocation_status()`. |
| `protocol/key_exchange.py` | Implements the full Fig. 4 handshake: `initiate_key_exchange` / `respond_to_key_exchange` / `finalize_key_exchange`, plus the `perform_key_exchange` convenience wrapper. Devices fetch each other's public keys **directly from the blockchain**, not via the RA. Raises `KeyExchangeError` on stale timestamps or HMAC mismatches. |
| `protocol/key_update.py` | Implements Fig. 5: `build_key_update_request` (device signs its new public key), `apply_key_update` (commit locally only after RA confirms), `perform_key_update` convenience wrapper. |
| `protocol/revocation.py` | `revoke_and_forget()` and `reregister_device()` implementing Algorithm 6 and the paper's "revoke, then fully re-register with fresh keys" policy. |
| `scripts/compile_and_deploy.py` | Compiles the Solidity contract with `py-solc-x` and deploys it to your running Ganache instance. Writes the ABI + address to `contracts/build/DeviceRegistry.json`. |
| `scripts/main_demo.py` | Runs everything end-to-end: registration, key exchange, live replay/modification attack sims, key update, revocation, and re-registration. |

---

## 2. Installation steps

### 2.1 Install Node.js (only needed if you install Ganache via npm)

Download the LTS installer from https://nodejs.org and run it, **or**
install Ganache's desktop GUI app instead (recommended for beginners —
see step 2.2), in which case you can skip Node.js entirely.

Verify:
```
node -v
npm -v
```

### 2.2 Install Ganache

**Easiest option — Ganache GUI (recommended):**
Download the desktop app for Windows from https://trufflesuite.com/ganache/
and install it like any other Windows program.

**Alternative — Ganache CLI (via npm, requires Node.js):**
```
npm install -g ganache
```

### 2.3 Start a local blockchain

- **GUI:** Open Ganache → click **"Quickstart"**. It starts a workspace
  with 10 funded test accounts and prints the RPC server address at the
  top (e.g. `HTTP://127.0.0.1:7545`).
- **CLI:**
  ```
  ganache
  ```
  This starts a chain at `http://127.0.0.1:8545` by default. Note the
  printed RPC URL and update `.env` accordingly if it differs from 7545.

### 2.4 Obtain the RPC URL

Shown at the top of the Ganache GUI window (default:
`http://127.0.0.1:7545`), or printed by `ganache` in the CLI (default:
`http://127.0.0.1:8545`).

### 2.5 Obtain test accounts

The Ganache GUI's "Accounts" tab lists 10 pre-funded accounts (100 fake
ETH each — **not real money**). `scripts/compile_and_deploy.py` and
`scripts/main_demo.py` automatically use `web3.eth.accounts[0]` as the
Registration Authority account — no manual copying needed.

### 2.6 Set up the Python project

```
cd bedx25519
python -m venv venv
venv\Scripts\activate          (Windows)
pip install -r requirements.txt
copy .env.example .env
```

Edit `.env` if your Ganache RPC URL differs from the default
`http://127.0.0.1:7545`.

---

## 3. Compiling and deploying the smart contract

With Ganache running:
```
python scripts/compile_and_deploy.py
```
This will:
1. Download/compile with solc `0.8.20` (via `py-solc-x`, first run only downloads the compiler binary).
2. Deploy `DeviceRegistry` using Ganache account `[0]` (this becomes the RA / contract owner).
3. Write `contracts/build/DeviceRegistry.json` containing the ABI and deployed address.

**Re-run this every time you restart Ganache** — Ganache's default
in-memory chain resets on restart, so the old contract address becomes
invalid.

---

## 4. Configuring the contract address in Python

You normally don't need to do anything manually — `blockchain/connection.py`
reads the address straight out of `contracts/build/DeviceRegistry.json`.

If you ever want to point at a different deployment without re-running the
compile script, set `CONTRACT_ADDRESS` in your `.env` file.

---

## 5. Running the simulation

```
python scripts/main_demo.py
```

### Expected output (abbreviated)

```
=========================================
BEdX25519 Simulation
=========================================

[1] Creating IoT devices...
Device A created
Device B created
Device C created

[2] Generating X25519 keys...
X25519 keys generated successfully

[3] Generating Ed25519 keys...
Ed25519 keys generated successfully

[4] Testing X25519...
Shared secret A == Shared secret B
SUCCESS

[5] Testing Ed25519...
Signature verification: SUCCESS
Modified message verification: FAILED as expected

[6] Connecting to Ganache...
Blockchain connection: SUCCESS
Connected chain ID: 1337
Example available account: 0x...

[7] Registering devices...
Device A registered (tx: 0x...)
Device B registered (tx: 0x...)
Device C registered (tx: 0x...)

Device IDs:
Device A ID: <16 hex chars>
Device B ID: <16 hex chars>
Device C ID: <16 hex chars>

[8] Verifying blockchain data...
Device A public key: MATCH
Device B public key: MATCH
Device C public key: MATCH

[9] Authenticated key exchange (Section 5.2)...
A<->B session key: <64 hex chars>
A<->C session key: <64 hex chars>
Distinct session keys per device pair: SUCCESS

[9b] Live replay-attack simulation...
Replay attack correctly rejected: Rejected initiation: timestamp ... Possible replay attack.

[9c] Live modification-attack simulation...
Modification attack correctly rejected: Rejected initiation: HMAC verification failed. ...

[10] X25519 key update (Section 5.3)...
Device A key updated (tx: 0x...)
Old X25519 public key: <64 hex chars>
New X25519 public key: <64 hex chars>
Post-update A<->B session key differs from pre-update key: SUCCESS

[11] Device revocation (Section 5.4)...
Device C revoked (tx: 0x...)
Key exchange with revoked device correctly rejected: Device ... is revoked; refusing to exchange keys.

[12] Re-registering (former) Device C under a new identity...
Old (revoked) device ID: <16 hex chars>
New device ID:           <16 hex chars>
A<->(new)C session key: <64 hex chars>
Re-registered device can exchange keys again: SUCCESS

=========================================
Full BEdX25519 simulation completed (Stages 1-14)
=========================================
```

### Running the unit tests (no Ganache required)

```
python -m pytest tests/ -v
```

This covers `devices/`, `registration_authority/`, and all of `protocol/`
(key exchange, key update, revocation, and the replay/modification/
impersonation attack simulations) against the in-memory fakes in
`tests/fakes.py` — none of it needs Ganache running. `scripts/main_demo.py`
is the only piece that talks to a real (local) chain.

---

## 6. How this maps to the BEdX25519 paper

| Paper concept | Implementation |
|---|---|
| **Section 4.1 X25519** — ECDH key exchange over Curve25519 | `IoTDevice.generate_x25519_keys()` / `compute_shared_secret()`, backed by `cryptography.hazmat.primitives.asymmetric.x25519`. |
| **Section 4.2 Ed25519** — EdDSA signatures | `IoTDevice.generate_ed25519_keys()` / `sign()` / `verify()`, backed by `cryptography.hazmat.primitives.asymmetric.ed25519`. |
| **Section 4.4/4.5 Blockchain & smart contract** | Ganache (local Ethereum-compatible chain) + `contracts/DeviceRegistry.sol`, deployed via `py-solc-x` + Web3.py. |
| **Section 5.1, Algorithm 1 (Unique ID generation)** | `registration_authority/ra.py::generate_device_id()` — implements `SHA256(pk_x || pk_s || timestamp)`, split into four 64-bit chunks, XORed together to form an 8-byte ID, exactly as specified. |
| **Section 5.1, Algorithm 2 (On-chain device registration)** | `DeviceRegistry.registerDevice()` — checks `msg.sender == owner` (⇔ paper's `SC.caller = RA`) and that the ID doesn't already exist, reverting otherwise; mirrors Algorithm 2 line-for-line. |
| **Section 5.1, Fig. 3 (registration process, Steps 1-9)** | Reproduced across `IoTDevice` (Steps 1, 9), `RegistrationAuthority.register_device()` (Steps 2-8), and `DeviceRegistry.sol` (Steps 5-7, the on-chain write + event). |
| **Table 1 notations** `pk^x_i`, `pk^s_i`, `ID_i` | `x25519_public_bytes`, `ed25519_public_bytes`, `device_id` respectively. |
| **Section 5.2, Fig. 4 (authenticated key exchange)** | `protocol/key_exchange.py` — `initiate_key_exchange` (Steps 1-6), `respond_to_key_exchange` (Steps 7-10), `finalize_key_exchange` (Steps 11-15). Public keys are read directly from the chain via `getX25519PublicKey`/`isRevoked`, matching the paper's "the RA does not participate in D2D communication after registration." |
| **Section 5.3, Fig. 5, Algorithms 4/5 (X25519 key update)** | `protocol/key_update.py::build_key_update_request` (device signs `ID_i \|\| pk_x_new \|\| t_i` with Ed25519) + `registration_authority/ra.py::update_device_key` (RA fetches `pk^s_i` on-chain, verifies the signature and timestamp, then calls `updateX25519PublicKey`). |
| **Section 5.4, Algorithm 6 (revocation + re-registration)** | `registration_authority/ra.py::revoke_device` + `protocol/revocation.py::reregister_device` (fresh X25519 **and** Ed25519 key pairs, new device ID via Algorithm 1). |
| **Section 7.2.4 (attack simulations)** | `tests/test_security_attacks.py` and the live sims in `scripts/main_demo.py` Step 9b/9c — software reproductions of the paper's replay, modification, and impersonation attacks (no Kali/Wireshark/Bettercap, since there's no physical network here to sniff). |

**Not implemented** (explicitly out of scope for this local simulation,
per the project brief and the paper's own stated assumptions): a real
HTTP/network transport between devices and the RA (everything here is
direct Python function calls standing in for the wire), a KDF over the
raw X25519 ECDH output (Section 4.1 notes this should go through HKDF in
production), Layer-1/Layer-2 mainnet deployment and gas-cost benchmarking
(Section 7.2.2 — this project only targets a local Ganache chain), and
post-quantum cryptography (explicitly flagged as future work in the
paper's own Section 8/9).

---

## 7. Security notes — what's simplified for this local simulation

This is an **educational, local-only simulation**, not a production
deployment. Notable simplifications, all intentional:

- **HMAC / timestamp-based authenticated key exchange IS implemented**
  (`protocol/key_exchange.py`, Section 5.2), including live replay- and
  modification-attack rejection — but it runs as direct Python function
  calls between in-process objects, not over a real network socket, so
  there's no actual packet to sniff. `tests/test_security_attacks.py`
  simulates "capturing and altering a packet" by mutating the message
  dataclasses that would otherwise be serialized onto the wire.
- **Raw ECDH output used directly as the HMAC key.** In
  `compute_shared_secret()`, the raw 32-byte X25519 output is used
  as-is. A production system should run this through a KDF (e.g. HKDF)
  before deriving both the HMAC key and any symmetric encryption key
  from it, and should use separate keys for each purpose.
- **Key updates and revocation ARE implemented** (Sections 5.3/5.4, via
  `protocol/key_update.py` and `protocol/revocation.py`), including
  Ed25519 signature verification and timestamp freshness checks on
  update requests — but the RA-device transport is again direct
  function calls, not a real network API.
- **Single trusted RA, single trusted account.** The RA's Ganache account
  is trusted implicitly, matching the paper's stated threat-model
  assumption (Section 5) that the RA and blockchain APIs are secure. RA
  decentralization is called out as future work in the paper itself
  (Section 8).
- **No Sybil-resistant device onboarding.** Anything the RA is told to
  register, it registers — there's no proof-of-possession check that the
  device generating a key pair is who it claims to be (also mirrors the
  paper's own noted limitation in Section 8).
- **Local Ganache only.** No real ETH, no mainnet/testnet gas fees, no
  Infura. Perfect for learning; not representative of real-world
  transaction cost or latency (see the paper's Section 7.2.2 for real
  Ethereum/Polygon gas benchmarks).
- **No post-quantum cryptography.** Explicitly flagged as future work in
  the paper (Section 8/9); this simulation implements the paper's
  X25519/Ed25519-based design as published.

---

## 8. Running it in VS Code

1. **Install VS Code** from https://code.visualstudio.com/ if you don't
   already have it, and install Microsoft's **Python extension** from the
   Extensions panel (`Ctrl+Shift+X` → search "Python" → Install).
2. **Open the project folder**: `File → Open Folder...` → select the
   `bedx25519` folder (the one containing `devices/`, `contracts/`,
   `scripts/`, etc. — i.e. this README's folder).
3. **Create and select the virtual environment** (if you haven't already
   via Section 2.6):
   ```
   python -m venv venv
   ```
   Then `Ctrl+Shift+P` → **"Python: Select Interpreter"** → pick the one
   under `.\venv\Scripts\python.exe` (Windows) so VS Code (and its
   integrated terminal) uses your project's venv, not a system Python.
4. **Open an integrated terminal**: `` Ctrl+` `` (backtick) or
   `Terminal → New Terminal`. It should auto-activate the venv (you'll
   see `(venv)` in the prompt); if not, run
   `venv\Scripts\activate` (Windows) manually.
5. **Install dependencies**:
   ```
   pip install -r requirements.txt
   copy .env.example .env
   ```
6. **Start Ganache** (GUI app or `ganache` CLI — see Section 2.3) *outside*
   VS Code, and leave it running in the background.
7. **Run the compile/deploy script** from the VS Code terminal:
   ```
   python scripts/compile_and_deploy.py
   ```
8. **Run the full demo**:
   ```
   python scripts/main_demo.py
   ```
   You can also open `scripts/main_demo.py` in the editor and click the
   ▷ **"Run Python File"** button in the top-right corner instead of
   typing the command, once the interpreter is correctly selected.
9. **Run the test suite** (no Ganache required) either from the terminal:
   ```
   python -m pytest tests/ -v
   ```
   or via VS Code's built-in **Testing** panel (flask icon in the
   sidebar): `Ctrl+Shift+P` → **"Python: Configure Tests"** → choose
   **pytest** → select the project root. Tests then show up as a tree
   you can run/debug individually, with pass/fail icons inline in the
   editor gutter.
10. **Setting breakpoints**: click in the gutter next to any line (e.g.
    inside `protocol/key_exchange.py::respond_to_key_exchange`) and use
    `F5` (Run → Start Debugging, choose "Python File") to step through
    the HMAC/timestamp checks live — handy for seeing exactly why a
    replay or modification attack gets rejected.

---

## 9. Live dashboard (optional)

There's an interactive dashboard you can watch — and drive — while the
simulation runs, instead of (or alongside) the plain console output.

```
python scripts/run_dashboard_demo.py
```

This runs the exact same Stage 1-16 simulation as `scripts/main_demo.py`
(same modules, same calls into Ganache — nothing about the protocol logic
is different), but opens `http://127.0.0.1:5050` in your browser and
streams live progress to it over Server-Sent Events.

**What it shows:**
- A stage timeline down the left, color-coded by phase (Setup / Blockchain /
  Registration / Key Exchange / Attack Simulations / Key Update /
  Revocation), with running stats (devices registered, on-chain
  transactions, session keys derived, attacks rejected).
- A **"how this works" explainer** for every stage — e.g. exactly how the
  8-byte device ID is derived (Algorithm 1: SHA-256 of both public keys
  + a timestamp, folded to 64 bits via XOR), what each of the Fig. 4
  handshake's 15 steps does, and what `revokeDevice()` actually changes
  in contract storage — plus a **live step trace** underneath it showing
  the real intermediate values (t1, h1, K1, the SHA-256 digest chunks,
  etc.) as this run actually produces them.
- A system-architecture panel (IoT Devices → Registration Authority →
  DeviceRegistry contract → Ganache) that highlights exactly which
  component(s) are involved in whatever step is currently running, with
  an animated pulse along the active connection.
- A **Devices** tab with a live card per device (A/B/C): device ID,
  X25519/Ed25519 public keys, registration block, revoked status, and
  the most recent session key it derived.
- A **Blockchain** tab with the RPC URL, chain ID, RA account + balance,
  and a table of every on-chain transaction with its *real* block number
  and gas used (read from the actual transaction receipt, not estimated).
- A **Smart Contract** tab with the deployed address and a live tally of
  every read (`getX25519PublicKey`, `getEd25519PublicKey`, `isRevoked`)
  and write (`registerDevice`, `updateX25519PublicKey`, `revokeDevice`)
  call made against `DeviceRegistry.sol` this run.
- A **Registration Authority** tab with the RA's account and a running
  log of every action it took (registrations, key updates, revocations,
  rejected requests).
- A live event log (with sub-steps indented underneath their stage) and
  a click-to-inspect detail panel for any stage.

**Playback controls (top right):** Play, Pause, Step, and a speed
selector (Slow / Normal / Fast / Instant). The default is **Normal**,
which pauses briefly at every step *and* sub-step (device-ID derivation,
each message of the handshake, etc.) so the whole run takes roughly a
couple of minutes and every individual step is easy to actually read as
it happens, rather than flying past. Pausing genuinely blocks the
simulation's own thread at the next step — it isn't just hiding data —
so you can stop right before, say, the replay-attack simulation, read
what's about to happen, and click **Step** to run exactly that one step.
"Run again" appears once a run finishes. Switch to **Instant** if you'd
rather see the whole thing resolve immediately.

It needs Ganache running and the contract already deployed, exactly like
`main_demo.py` (steps 2.3 and 3 above). The dashboard's Flask server runs
in a background thread inside the same process, so no extra terminal or
separate `pip install` is needed beyond `requirements.txt`. New files:

```
dashboard/
├── __init__.py
├── reporter.py           # event bus + play/pause/step/speed gate + substeps
├── server.py              # Flask app: page + /api/state, /stream, /control
└── static/
    └── index.html          # the dashboard UI (single file, no build step)
scripts/
└── run_dashboard_demo.py  # instrumented copy of main_demo.py's stages
```

Every number and event on the dashboard — including the device-ID
algorithm breakdown, the handshake's intermediate HMACs, and the
transaction receipts — reflects a real call into `devices/`,
`registration_authority/`, `protocol/`, or the chain itself; pausing and
stepping control *when* that real work happens, not what gets shown.

---

## 10. Troubleshooting

- **`ConnectionError: Could not connect to Ganache`** — make sure Ganache
  is actually running and that `GANACHE_RPC_URL` in `.env` matches the
  URL shown in the Ganache window.
- **`FileNotFoundError: Contract artifact not found`** — run
  `python scripts/compile_and_deploy.py` before `main_demo.py`.
- **Contract calls revert with "not the Registration Authority"** — the
  account calling `registerDevice()` must be the same one that deployed
  the contract (Ganache account `[0]` in this setup). If you restarted
  Ganache, redeploy with `compile_and_deploy.py` so the owner is reset
  correctly.
