# Security Policy -- ShiftLeaf

**QuantumNode-Labs** treats cryptographic soundness, memory safety, constant-time root verification, and append-only Merkle transparency as mandatory security invariants.

## Supported Versions

| Crate / Component | Version | Security Support |
| :--- | :--- | :--- |
| `shiftleaf-core` | `0.1.x` | Active |
| `shiftleaf-cli` | `0.1.x` | Active |
| `shiftleaf-daemon` | `0.1.x` | Active |
| `shiftleaf-wasm` | `0.1.x` | Active |

## Built-in Security Invariants

1. **Memory Safety and Compiler-Enforced NatSpec:**
   - `#![forbid(unsafe_code)]` is enforced across every crate in the workspace (`shiftleaf-core`, `shiftleaf-cli`, `shiftleaf-daemon`, `shiftleaf-wasm`, and `shiftleaf-fuzz`).
   - `#![deny(missing_docs)]` is enforced on all library crates, ensuring complete NatSpec specification of preconditions, parameters, and security properties.
   - All binary decoders (`FrameReader`, `ShiftLeafToken::from_wire_bytes`, `RevocationBitset::from_bytes`) use checked offset arithmetic, enforce maximum size caps prior to heap allocation, and reject trailing unparsed bytes.
2. **RFC 6962 Domain Separation & Non-Malleability:**
   - Blinded leaves use `0x00 || suite_id || blinding_nonce_16B || u32_be(len) || canonical_claims` while interior nodes use `0x01 || suite_id || left || right`, neutralizing leaf-node second-preimage confusion and sibling-claim enumeration.
   - Odd-sized trees use canonical left-heavy dyadic splitting without leaf duplication (eliminating `CVE-2012-2459` malleability).
   - Unused high bits in `RevocationBitset` are strictly rejected if non-zero.
3. **NIST Category 5 Hybrid Authority & Anti-Rollback:**
   - `SignedTreeHead` checkpoints are signed via `crypshift-core` and `crypshift-policy` `v0.2.1` under `Ed25519 + ML-DSA-87` (`minimum_nist_level: 5`, `require_hybrid: true`).
   - `ShiftLeafVerifier` enforces monotonic `tree_size`, monotonic `revocation_version`, RFC 6962 append-only consistency proofs across tree expansions, and prevents downgrading sender-constrained `PoP` tokens into bearer cookies.

For full threat analysis, review [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md).

## Reporting a Vulnerability

Please do **not** open public GitHub issues for suspected cryptographic, parser, or memory-safety vulnerabilities.

1. Report privately via GitHub Security Advisories (`https://github.com/QuantumNode-Labs/ShiftLeaf/security/advisories/new`) or email `contact@quantumnode.com.co`.
2. Include a minimal reproduction, affected component/commit, and impact assessment.
3. Reports are acknowledged within 48 hours and coordinated for a patched release prior to public disclosure.

