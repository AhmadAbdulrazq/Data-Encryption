# DE (Data Encryption): A Sovereign Single-Binary Architecture for Endpoint Defense, Authenticated Object Containers, and Deterministic Layer-1 Settlement

**Author:** Ahmad Omar Saeed Abdelrazzaq  
**Version:** 1.0.0  
**Repository:** `github.com/AhmadAbdulrazq/Data-Encryption`  
**License:** Apache-2.0  

---

## Abstract

Modern endpoint computing suffers from structural fragmentation. Users and developers are forced to assemble ad-hoc stacks—combining closed-source security agents that themselves harvest telemetry, disconnected CLI encryption utilities prone to key-handling mistakes, and financial rails dependent on custodial intermediaries or pre-mined tokens.

**DE (`Data Encryption`)** resolves this by unifying three orthogonal security primitives inside a single, self-contained native binary (`data-encryption.exe`) with zero external runtime dependencies:

1. **DES (`Data Encryption Security` / Nebula):** Continuous local socket telemetry auditing, beacon stripping, decoy sandbox containment, and a low-latency split-tunnel lane for real-time UDP traffic.
2. **ZeroOne (`.zo`):** Authenticated symmetric file vaults (`XChaCha20-Poly1305`), ephemeral peer envelopes (`X25519`), and standalone offline file authorship signatures (`Ed25519` `.proof.zo`) enforced with strict volatile memory zeroization.
3. **ENC (`Encryption Coin`):** A 100% fair-launch, zero-premine Layer-1 proof-of-work ledger (`21,000,000 ENC` hard cap) governed by exact 64-bit integer accounting (`Bits`), dual-gate consensus (`4x4 Modular Determinant + SHA-256`), and atomic Hash Time-Locked Contracts (`HTLC`) for voluntary peer-to-peer data bounties.

---

## 1. Threat Model & Design Axioms

DE is engineered around four explicit security assumptions:

* **Axiom I — Local Host Sovereignty:** No remote server is trusted to hold decryption keys, identity certificates, or raw behavioral telemetry. All cryptographic operations execute locally in user space with deterministic memory scrubbing (`Zeroize`).
* **Axiom II — Minimal Attack Surface:** Shipping a native `tao`/`wry` monochrome runtime (`#000000` / `#FFFFFF`) inside a single Rust binary eliminates third-party browser extensions, Electron bloat, and external package manager supply-chain drift at runtime.
* **Axiom III — Verifiable Provenance Without Authorities:** Digital artifacts must be provably bound to their creator's keypair (`ZOS1`) without relying on centralized X.509 Certificate Authorities or timestamping vendors.
* **Axiom IV — Monetary Neutrality & Fair Distribution:** A native settlement layer embedded in a security tool fails if insiders hold pre-allocated supply. `ENC` launches with a genesis supply of `0 Bits`, an immutable ceiling of `21,000,000 ENC`, and a continuous protocol burn (`10,000 Bits` per transfer) that couples scarcity directly to network utility.

---

## 2. Subsystem I: DES (Nebula) Endpoint & Telemetry Shield

Conventional firewalls inspect static port rules while permitting first-party OS processes, browsers, and background updaters to stream persistent device fingerprints and usage telemetry.

### 2.1 Socket Auditing & Telemetry Stripping

`src/nebula.rs` continuously inspects active local TCP/UDP socket tables and outbound connection descriptors:

* **Beacon Classification:** Outbound connections matching known telemetry endpoints, analytics collectors, and background tracking daemons are flagged and neutralized before payload exfiltration.
* **Decoy Sandbox (Honeypot Containment):** Suspicious inbound probes or unauthorized local port scans are routed into an isolated decoy responder that records adversary interaction patterns without exposing real filesystem descriptors.
* **Split-Tunnel Game Lane:** Real-time interactive UDP workloads (low-latency gaming and voice streams) bypass deep-packet inspection queues via a dedicated fast-path rule, preserving sub-millisecond jitter while background telemetry remains throttled or blocked.

### 2.2 Deterministic Security Candlesticks

Rather than opaque protection scores, DES renders real-time OHLC-style security candlesticks (`#00FF66` for mitigated/defended intervals, `#FF3333` for active probe or anomaly spikes) directly on the monochrome canvas, giving operators immediate visual telemetry of host network pressure.

---

## 3. Subsystem II: ZeroOne (`.zo`) Cryptographic Object Formats

ZeroOne defines three self-describing binary formats (`src/zeroone.rs`) designed to encapsulate any arbitrary byte stream—source repositories, raw video, databases, compiled executables, or nested `.zo` containers—without leaking original file extensions or metadata.

### 3.1 Symmetric Vault Container (`Magic: ZO01`)

```text
+---------------+----------------+------------------+-----------------------------------------------+
| Magic (4B)    | Salt (16B)     | XNonce (24B)     | AEAD Ciphertext + 16B Poly1305 Tag            |
| "ZO01"        | CSPRNG Bytes   | CSPRNG Bytes     | Encrypt( 1B NameLen || FileName || RawBytes ) |
+---------------+----------------+------------------+-----------------------------------------------+
```

* **Key Derivation (`ZEROONE_KDF_V1`):** A 256-bit symmetric key `K` is derived from the user passphrase `P` and 128-bit random salt `S` via 4,096 rounds of domain-separated `SHA-256` stretching:

```text
K_0 = SHA-256("ZEROONE_KDF_V1" || S || P)
K_i = SHA-256(K_{i-1} || S || i_LE)   for i = 1..4096
```

* **Authenticated Encryption:** `XChaCha20-Poly1305` provides a 192-bit extended nonce (`XNonce`), eliminating nonce-collision risk under random generation across massive file batches, while authenticating both the embedded filename and file payload against tampering.
* **Volatile Memory Scrubbing:** Both `K_4096` and intermediate plaintext buffers implement `zeroize::Zeroize` and are overwritten with zeros immediately upon function exit or error return.

### 3.2 Proof-of-Authorship Container (`Magic: ZOS1` / `.proof.zo`)

```text
+---------------+--------------------+--------------------+---------------+--------------+-----------+
| Magic (4B)    | Author PubKey(32B) | Ed25519 Sig (64B)  | NameLen (1B)  | FileName     | RawBytes  |
| "ZOS1"        | Ed25519 Public     | Detached Signature | UTF-8 Length  | UTF-8 Bytes  | Payload   |
+---------------+--------------------+--------------------+---------------+--------------+-----------+
```

* **Digest Construction:** The author signs the domain-separated `SHA-256` digest using their `Ed25519` secret scalar:

```text
M = SHA-256("ZO_PROOF_V1:" || NameLen || FileName || RawBytes)
```

* **Offline Verification:** Any verifier running `DE` (or an independent `Ed25519` verifier) extracts `Author PubKey`, recomputes `M`, and validates the 64-byte signature in constant time—proving both creator identity and bit-for-bit integrity without network access.

### 3.3 Ephemeral Peer Envelope (`Magic: ZOB1`)

When fulfilling voluntary data bounties, ZeroOne strips local filesystem paths and seals the payload to the buyer's static `X25519` public key `B_pub`:

1. Sender generates an ephemeral `X25519` keypair `(e_priv, E_pub)`.
2. Shared secret `Z = X25519(e_priv, B_pub)` is passed through `SHA-256("ZOB1_ECDH_V1" || Z || E_pub || B_pub)` to derive a single-use `XChaCha20-Poly1305` key.
3. Ephemeral private scalar `e_priv` is zeroized immediately after sealing, providing forward secrecy for every individual delivery.

---

## 4. Subsystem III: ENC Layer-1 Consensus & Monetary Physics

`src/enc_coin.rs` implements a deterministic, standalone proof-of-work ledger engineered for auditability and resistance to floating-point consensus splits.

### 4.1 Exact Integer Accounting (`Bits`)

All balances, block subsidies, fees, and HTLC escrows are stored as `u64` integers denominated in **Bits**:

* **Unit Definition:** `1 ENC = 100,000,000 Bits` (`10^8 Bits`)
* **Maximum Supply Cap:** `21,000,000 ENC` (`2,100,000,000,000,000 Bits`)
* **Genesis Premine:** `0 Bits` (`0.00000000 ENC`)
* **Block Subsidy:** `50,000 Bits` (`0.0005 ENC`) per valid block until cumulative issuance reaches `2,100,000,000,000,000 Bits`
* **Deflationary Transfer Burn:** Every standard transfer destroys `10,000 Bits` (`0.0001 ENC`) permanently, tracked explicitly via `burned_bits` in state and RPC telemetry.

### 4.2 Cryptographic Identity & Deterministic Recovery

* **Keypair:** `Ed25519` signing keypair.
* **Address Encoding:** `enc1` prefix concatenated with the lowercase hexadecimal encoding of the first 19 bytes (38 hex characters) of `SHA-256(Ed25519_PublicKey)`.
* **Mnemonic Derivation:** A 12-word recovery phrase maps deterministically via domain-separated `SHA-256` into a 32-byte `Ed25519` seed, allowing air-gapped wallet restoration across machines.

### 4.3 Dual-Gate Proof-of-Work Consensus

To prevent trivial single-loop nonce brute-forcing and enforce structural coupling to the parent block hash, every candidate block header `H = (index || prev_hash || merkle_root || timestamp || nonce)` must pass two sequential gates:

1. **Gate 1 — Modular 4x4 Determinant Check:**  
   Bytes derived from `prev_hash` and `nonce` populate a `4x4` integer matrix `M`. Using Laplace expansion across the first row, the integer determinant `det(M)` is computed and checked against:
   `det(M) mod 11 == 0`
   Candidate nonces failing Gate 1 are rejected prior to cryptographic hashing.
2. **Gate 2 — Leading-Zero `SHA-256` Work Target:**  
   For nonces passing Gate 1, the node computes `D = SHA-256(H)` and verifies that the leading hexadecimal nibbles of `D` are zero up to `TARGET_BITS`.
3. **Anti-Isolation Liveness Guard:**  
   To prevent solitary nodes from mining divergent offline forks during network partition, the miner thread automatically suspends block production whenever `active_peers == 0` (outside explicit local genesis initialization).
4. **Fork Choice Rule:**  
   Nodes converge deterministically on the **Longest Valid Chain** whose cumulative proof-of-work and state transitions (`minted_bits`, `burned_bits`, `Ed25519` transaction signatures, and non-negative `u64` balances) validate from block `0`.

### 4.4 Atomic Data Bounties (`HTLC`)

Buyers can lock `ENC` into an on-chain Hash Time-Locked Contract parameterized by hash lock `H_lock = SHA-256(R)` and block expiration height `T_exp`:

* The contributor encrypts anonymized telemetry or datasets into a `ZOB1` envelope using secret key `R` and transmits it off-chain.
* Upon verifying ciphertext integrity, the buyer releases `R` (or claims on-chain), atomically unlocking the escrowed `Bits` to the contributor—eliminating escrow middlemen and chargeback fraud.

---

## 5. Local Developer Interface (`JSON-RPC 2.0`)

Every running `DE` node exposes a local HTTP `JSON-RPC` endpoint bound strictly to loopback (`127.0.0.1:9332`), enabling external scripts, miners, and automated agents to query state or submit signed transactions without touching UI controls:

| Method | Parameters | Return Value |
| :--- | :--- | :--- |
| `getblockcount` | `[]` | Current verified chain height (`u64`) |
| `getsupply` | `[]` | `{ "minted_bits": u64, "burned_bits": u64, "circulating_bits": u64 }` |
| `getbalance` | `["enc1..."]` | Confirmed account balance in `Bits` (`u64`) |
| `sendrawtx` | `[{ signed_tx }]` | Verifies `Ed25519` signature & balance, queues in mempool |
| `submitchain` | `[[ block_array ]]` | Validates full chain & adopts if strictly longer and valid |

---

## 6. Current Scope & Engineering Roadmap

Honest engineering requires separating shipped guarantees from planned upgrades:

* **v1.0.0 (Current Release):**
  * Standalone monochrome desktop runtime (`tao`/`wry`) + System Tray background daemon.
  * `ZO01` symmetric vault, `ZOS1` offline authorship proofs, and `ZOB1` ephemeral peer sealing with RAM `zeroize`.
  * Local socket/telemetry inspection, decoy sandbox trapping, split-tunnel game lane, and live security candlesticks.
  * Deterministic `ENC` Layer-1 ledger (`Bits` accounting, `4x4 + SHA-256` PoW, `HTLC` bounties) and `127.0.0.1:9332` `JSON-RPC`.
* **v1.1.0 (Next Milestone):**
  * Kernel-mode Windows Filtering Platform (`WFP`) callout driver for pre-socket packet enforcement.
  * Hybrid post-quantum key encapsulation (`X25519 + ML-KEM-768`) for `ZOB1` envelopes following public test-vector verification.
  * Full `Argon2id` memory-hard KDF option alongside `ZEROONE_KDF_V1` with backward-compatible magic header versioning (`ZO02`).

---

## 7. Verification & Reproducibility

All cryptographic primitives, binary layouts, and consensus rules in this specification correspond directly to the Rust source modules in `src/`:

* `src/nebula.rs` — Socket inspection, telemetry filtering, decoy trap, and candlestick state.
* `src/zeroone.rs` — `ZO01`, `ZOS1`, and `ZOB1` binary encoders/decoders and memory zeroization.
* `src/enc_coin.rs` — `Bits` state machine, `Ed25519` signatures, `4x4 + SHA-256` PoW, and `HTLC` contracts.
* `src/main.rs` — Native window lifecycle, tray daemon, P2P sync, and `127.0.0.1:9332` `JSON-RPC` server.