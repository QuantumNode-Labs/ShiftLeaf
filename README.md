# ShiftLeaf

[![CI, Differential Oracle & Fuzzing](https://github.com/QuantumNode-Labs/ShiftLeaf/actions/workflows/ci.yml/badge.svg)](https://github.com/QuantumNode-Labs/ShiftLeaf/actions/workflows/ci.yml)
[![CrypShift Engine](https://img.shields.io/crates/v/crypshift-policy.svg?label=crypshift-policy)](https://crates.io/crates/crypshift-policy)
[![Rust Safety](https://img.shields.io/badge/unsafe-forbidden-success.svg)](crates/shiftleaf-core/src/lib.rs)
[![NIST Level](https://img.shields.io/badge/policy-NIST%20Category%205%20Hybrid-0891B2.svg)](docs/THREAT_MODEL.md)
[![License](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-APACHE)

**Sub-Kilobyte Post-Quantum Merkle Tree Credentials, `HttpOnly` Session Cookies & Microsecond Verifier SDK** (`MIT OR Apache-2.0`) engineered in memory-safe Rust (`#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`) and WebAssembly on top of [`crypshift-core`](https://crates.io/crates/crypshift-core) and [`crypshift-policy`](https://crates.io/crates/crypshift-policy) `v0.2.1`.

> **Maturity Notice:** ShiftLeaf is **Pre-1.0 (`v0.1.0`)** cryptographic infrastructure built on `CrypShift v0.2.1`. Review [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) and [SECURITY.md](SECURITY.md) prior to deployment in regulated production workloads.

---

## Executive Overview

Deploying NIST FIPS 204 `ML-DSA` signatures directly inside HTTP session tokens and microservice JWTs hits a hard physical wall: **RFC 6265 limits browser cookies to `4,096 bytes`**, whereas a single hybrid `Ed25519 + ML-DSA-87` compact token weighs **`~6,585 bytes`** in Base64url and requires hundreds of microseconds of lattice polynomial arithmetic on every API call.

**ShiftLeaf** brings the amortization paradigm of **IETF PLANTS Merkle Tree Certificates (`MTC`)** and **RFC 6962** to application-layer credentials:

1. **Amortized NIST Category 5 Hybrid Authority (`SignedTreeHead`):**
   - Instead of embedding a `4,691-byte` hybrid `Ed25519 + ML-DSA-87` signature inside every user token, `ShiftLeafAuthority` commits batches of `1..1,048,576` blinded session leaves into a canonical RFC 6962 binary Merkle tree (`SHA-256` or `SHA-384`) and signs the `32/48-byte` root **once** via `CrypShift`.
2. **Sub-Kilobyte `HttpOnly` Cookie Wire Format (`SLT1`):**
   - Clients carry only canonical length-prefixed claims (including bound `authority_id`), a snapshot `proof_tree_size`, a 128-bit CSPRNG privacy blinding nonce, and an `O(log N)` Merkle inclusion path (`~620 bytes` Base64url for `1,024` sessions -- **`10.6x` smaller** than a PQC JWT and comfortably inside `4,096-byte` `HttpOnly; Secure; SameSite=Strict` cookies, QR codes, and single-MTU UDP packets).
3. **Stateless-DB `~1.7 us` Verification & Irreversible `1-Bit` Instant Revocation:**
   - Downstream verifiers (Rust, WebAssembly Edge Workers, Unix-socket sidecars) verify the `Ed25519 + ML-DSA-87` `SignedTreeHead` once per epoch sync, validate RFC 6962 append-only **consistency proofs** and irreversible revocation supersets against split-view or un-revocation attacks, preserve pre-expansion browser cookie continuity across `append_to_epoch`, check revocation in `O(1)` (`1 bit` per session), and verify each HTTP request using `10..16` hash operations (**`220x` faster** than per-request lattice verification).
4. **Zero-Secret Asymmetric Sender-Constrained Proof-of-Possession (`PoP`):**
   - High-assurance machine-to-machine callers bind a `32-byte` `SHA-256` commitment of their hybrid `Ed25519 + ML-DSA-87` `PublicTrustBundle` into their `< 1 KB` Merkle leaf (`ShiftLeafPopProof`), signing `(authority_id, epoch_id, leaf_index, timestamp, 16B_nonce, method, path, body_sha256)` while sharing **zero client secrets** with stateless verifiers and blocking PoP-to-bearer downgrade attacks.

---

## Architecture & Cryptographic Flow

![ShiftLeaf Sub-1KB PQC Merkle Architecture](docs/shiftleaf-architecture.svg)

---

## Empirical Benchmark (`shiftleaf bench`)

Measured on `x86_64` Linux (`rustc --release`, `LTO = true`, `CrypShift v0.2.1` pure-Rust backend):

| Credential Construction | Base64url Size | RFC 6265 `4 KB` Cookie Fit | Verify Latency | Throughput Speedup |
| :--- | ---: | :---: | ---: | ---: |
| `CS-PQC+JWT` (`Ed25519 + ML-DSA-87`) | `6,585 B` | **NO** (`160.8%`) | `371.76 us` | `1.0x` |
| `ShiftLeaf SLT1` (`SHA-256`, `N = 1`) | `194 B` | **YES** (`4.7%`) | `0.65 us` | **`569.2x`** |
| `ShiftLeaf SLT1` (`SHA-256`, `N = 64`) | `450 B` | **YES** (`11.0%`) | `1.23 us` | **`302.6x`** |
| `ShiftLeaf SLT1` (`SHA-256`, `N = 1,024`) | `620 B` | **YES** (`15.1%`) | `1.69 us` | **`219.7x`** |
| `ShiftLeaf SLT1` (`SHA-256`, `N = 16,384`) | `791 B` | **YES** (`19.3%`) | `2.14 us` | **`173.6x`** |
| `ShiftLeaf SLT1` (`SHA-384`, `N = 1,024`) | `834 B` | **YES** (`20.4%`) | `4.18 us` | **`89.0x`** |
| `ShiftLeaf SLT1` (`SHA-384`, `N = 16,384`) | `1,090 B` | **YES** (`26.6%`) | `5.31 us` | **`70.0x`** |

Reproduce locally at any time with `cargo run --release -p shiftleaf-cli -- bench`.

---

## Multi-Oracle Assurance & Fuzzing Matrix

Every module in ShiftLeaf is verified across four independent assurance layers:

1. **Compiler-Enforced Memory Safety & NatSpec (`cargo test --workspace` & `cargo doc`):**
   - `#![forbid(unsafe_code)]` across all 5 crates and `#![deny(missing_docs)]` across library targets.
   - Positive and negative unit tests covering leaf/node domain separation (`0x00`/`0x01`), `CVE-2012-2459` odd-tree non-duplication, bitset padding canonicality, PoP downgrade blocking, and RFC 9112 HTTP smuggling rejection.
2. **Differential RFC 6962 Reference Oracle (`shiftleaf-fuzz` Pillar 1 -- `12,832` vectors):**
   - Cross-checks the `O(N)` arena-indexed `MerkleTree` and iterative bit-routed verifiers against a completely independent textbook recursive RFC 6962 Section 2.1 specification across all tree sizes `1..=96` and dyadic boundaries (`127..513`) in both `SHA-256` and `SHA-384`.
3. **Exhaustive Bitwise Soundness & Algebraic Invariants (`shiftleaf-fuzz` Pillar 2 -- `102,582` checks):**
   - Flips every individual bit across valid `SLT1` wire frames (`> 2,500` bit positions) even across multi-snapshot expanded epochs, proving zero malleable unauthenticated bits exist anywhere in the binary format.
   - Verifies injective length-prefixed framing across `100,000` adversarial claim pairs, enforces irreversible revocation monotonicity (`1 -> 0` un-revocation blocked), and proves worst-case `2^20`-leaf `SHA-384` `PoP` tokens remain `< 2,200 B` (`< 4,096 B` cookie ceiling).
4. **Structure-Aware, Live Unix-Socket & 3-Runtime Polyglot Differential Fuzzing (`454,000+` cases):**
   - `450,000` mutated `SLT1`, `FrameReader`, Merkle proof, and `RevocationBitset` fuzz inputs + `4,000` concurrent hostile Unix-socket HTTP streams against `shiftleaf-daemon`.
   - `scripts/verify_differential_polyglot.py` verifies `100%` verdict equivalence across **Native Rust**, an **independent Python 3 byte-level `SLT1` verifier**, and **Node.js WebAssembly (`WasmShiftLeafVerifier`)**.

---

## Quickstart

### 1. Rust Library (`shiftleaf-core`)

```rust
use crypshift_policy::SigningKeySet;
use shiftleaf_core::{
    build_cat5_hybrid_engine, ClaimSpec, HashSuite, ShiftLeafAuthority, ShiftLeafVerifier,
};

let engine = build_cat5_hybrid_engine()?;
let mut signing_keys = SigningKeySet::new();
signing_keys.generate_and_set_primary(&engine)?;

// 1. Initialize NIST Category 5 Hybrid Authority (Ed25519 + ML-DSA-87 + SHA-384 Merkle tree)
let mut authority = ShiftLeafAuthority::new("auth.quantumnode.internal", HashSuite::Sha384, signing_keys)?;
let mut verifier = ShiftLeafVerifier::new("auth.quantumnode.internal", authority.export_trust_bundle(), 10)?;

// 2. Mint an epoch batch with a single post-quantum STH signature
let now = 1_900_000_000;
let bundle = authority.issue_epoch_batch(
    1,
    &[ClaimSpec {
        subject: "usr_44102".to_owned(),
        role: "member".to_owned(),
        scope: "payments:read".to_owned(),
        pop_key_commitment: None,
    }],
    now,
    3600,
)?;

// 3. Sync SignedTreeHead + 1-bit RevocationBitset to downstream verifier
verifier.sync_tree_head(&bundle.sth, &bundle.revocation_bitset, None, now)?;

// 4. Deliver < 1 KB Base64url token inside an HttpOnly cookie and verify in microseconds
let cookie = bundle.tokens[0].to_cookie_value()?;
assert!(cookie.len() < 1024);
let verified_claims = verifier.verify_bearer_cookie(&cookie, now + 5)?;
assert_eq!(verified_claims.subject, "usr_44102");

// 5. Revoke leaf #0 in 1 bit and sync updated STH
let (revoked_sth, revoked_bitset) = authority.revoke_leaf(1, 0, now + 10)?;
verifier.sync_tree_head(&revoked_sth, &revoked_bitset, None, now + 10)?;
assert!(verifier.verify_bearer_cookie(&cookie, now + 11).is_err());
```

### 2. CLI Lifecycle & Benchmark (`shiftleaf`)

```bash
# Build OPSEC-remapped release binaries
RUSTFLAGS="--remap-path-prefix=$(pwd)=/src --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo --remap-path-prefix=$HOME=/build" \
  cargo build --release -p shiftleaf-cli -p shiftleaf-daemon -p shiftleaf-fuzz

# 1. Generate sealed Ed25519 + ML-DSA-87 authority keyset + trust-bundle.json
./target/release/shiftleaf keygen \
  --authority-dir ./.demo-authority/server \
  --credentials-dir ./.demo-authority/credentials

# 2. Mint 1,024 sub-kilobyte SLT1 cookies under a single SignedTreeHead
./target/release/shiftleaf issue-batch \
  --authority-dir ./.demo-authority/server \
  --credentials-dir ./.demo-authority/credentials \
  --out-dir ./.demo-authority/epoch \
  --suite sha-256 \
  --count 1024

# 3. Revoke leaf #42 (1 bit) and re-sign SignedTreeHead
./target/release/shiftleaf revoke \
  --authority-dir ./.demo-authority/server \
  --credentials-dir ./.demo-authority/credentials \
  --epoch-dir ./.demo-authority/epoch \
  --leaf-index 42

# 4. Run full differential oracle, algebraic invariants, fuzzing & polyglot WASM suite
./target/release/shiftleaf-fuzz
python3 scripts/build_wasm.py
python3 scripts/verify_differential_polyglot.py
./target/release/shiftleaf bench
```

---

## Repository Architecture

| Path | Description |
| :--- | :--- |
| [`crates/shiftleaf-core`](crates/shiftleaf-core) | RFC 6962 `O(N)` arena Merkle engine (`SHA-256`/`SHA-384`), `SignedTreeHead` (`Ed25519 + ML-DSA-87`), `SLT1` cookie codec, `1-bit` `RevocationBitset`, `PoP` request tags, and `ShiftLeafVerifier` |
| [`crates/shiftleaf-cli`](crates/shiftleaf-cli) | Key ceremony, epoch batch minting, offline verification, 1-bit revocation, and head-to-head PQC benchmark CLI |
| [`crates/shiftleaf-daemon`](crates/shiftleaf-daemon) | Zero-TCP Unix-socket authority & Nginx `auth_request` verification sidecar (`systemd LoadCredential` + `SL_AUDIT_EVENT`) |
| [`crates/shiftleaf-wasm`](crates/shiftleaf-wasm) | Zero-unsafe WebAssembly edge & browser verifier (`WasmShiftLeafVerifier`, `780 KB` stripped) |
| [`crates/shiftleaf-fuzz`](crates/shiftleaf-fuzz) | Recursive RFC 6962 differential oracle, bitwise soundness & cookie-ceiling invariants, `450k` parser fuzzer, and multi-threaded Unix-socket fuzzer |
| [`docs/THREAT_MODEL.md`](docs/THREAT_MODEL.md) | Formal `CRQC` security reduction (`ML-DSA-87` + Grover/`BHT` hash bounds) and structural attack mitigations |
| [`docs/WIRE_SPECIFICATION.md`](docs/WIRE_SPECIFICATION.md) | `SLT1` byte offsets, domain separators, canonical length-prefixed preimage grammar, and bitset specification |
| [`scripts/build_wasm.py`](scripts/build_wasm.py) | Reproducible WASM compiler + Custom Section (`name`, `producers`) & host-path OPSEC scrubber |
| [`scripts/verify_differential_polyglot.py`](scripts/verify_differential_polyglot.py) | Three-runtime (`Rust == Python 3 == Node.js WebAssembly`) differential verification suite |
| [`deploy/`](deploy) | Hardened `systemd` unit (`LoadCredential`, `RestrictAddressFamilies=AF_UNIX`) |

---

## License

Dual-licensed under [MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-APACHE), at your option.

