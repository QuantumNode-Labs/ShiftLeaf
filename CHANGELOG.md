# Changelog

All notable changes to **ShiftLeaf** are documented in this file.

## [0.1.0] - 2026-12-29

### Added
- **`shiftleaf-core`**: Sub-kilobyte Post-Quantum Merkle Tree Credential engine built on `crypshift-core` and `crypshift-policy` `v0.2.1` (`NIST Category 5 Hybrid: Ed25519 + ML-DSA-87`), featuring RFC 6962 `SHA-256` and `SHA-384` trees, 16-byte leaf privacy blinding nonces, iterative `O(log N)` inclusion and consistency proof verifiers, canonical monotonic 1-bit `RevocationBitset`, `SLT1` `< 1 KB` `HttpOnly`-cookie codec with pre-expansion snapshot continuity, and zero-secret asymmetric `Ed25519 + ML-DSA-87` Proof-of-Possession (`PoP`).
- **`shiftleaf-cli`**: Authority lifecycle and empirical benchmarking CLI (`keygen`, `issue-batch`, `verify`, `revoke`, `bench`).
- **`shiftleaf-daemon`**: Zero-TCP Unix-socket verification and issuance sidecar supporting `systemd LoadCredential` (`$CREDENTIALS_DIRECTORY`), RFC 9112 header hardening, and `SL_AUDIT_EVENT` structured JSON logging.
- **`shiftleaf-wasm`**: OPSEC-sanitized WebAssembly verifier (`WasmShiftLeafVerifier`) for edge runtimes and browsers.
- **`shiftleaf-fuzz` & `scripts/verify_differential_polyglot.py`**: Four-pillar assurance suite combining an independent recursive RFC 6962 mathematical oracle, exhaustive bitwise non-malleability and sub-4KB cookie invariants, 450,000+ structure-aware parser/Merkle fuzz iterations, 4,000 concurrent hostile Unix-socket HTTP streams, and a three-runtime (`Rust == Python 3 == Node.js WebAssembly`) differential cross-check.

