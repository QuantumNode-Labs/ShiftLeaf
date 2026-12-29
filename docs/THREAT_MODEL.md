# ShiftLeaf Threat Model & Cryptographic Reduction

ShiftLeaf is a **Sub-Kilobyte Post-Quantum Merkle Tree Credential Engine** built on [`crypshift-core`](https://crates.io/crates/crypshift-core) and [`crypshift-policy`](https://crates.io/crates/crypshift-policy) (`v0.2.1`, **NIST Category 5 Hybrid**).

It adapts the amortization architecture of **IETF PLANTS Merkle Tree Certificates (`MTC`)** and **RFC 6962** to application-layer session cookies, API tokens, QR credentials, and microservice authentication.

---

## 1. Formal Post-Quantum Security Reduction

Let an adversary equipped with a Cryptographically Relevant Quantum Computer (`CRQC`) attempt an existential forgery (`EUF-CMA`) of a `ShiftLeafToken` accepted by `ShiftLeafVerifier`.

Because `ShiftLeafVerifier` accepts a token `(claims, proof_tree_size, blinding_nonce, inclusion_proof)` if and only if its reconstructed root equals a `snapshot_root` cached from a consistency-verified `SignedTreeHead` (`STH`), the adversary must succeed at one of two disjoint sub-problems:

1. **Path A -- Forge a `SignedTreeHead` (`Ed25519 + ML-DSA-87` Forgery):**
   - Produce a valid hybrid `Ed25519 + ML-DSA-87` signature over a fresh `SL-STH-V1` canonical preimage without possession of the authority's private signing key.
   - **Hardness:** Reduces directly to the `EUF-CMA` security of `CrypShift`'s non-short-circuiting `Ed25519 AND FIPS 204 ML-DSA-87` combiner (`NIST Category 5`).
2. **Path B -- Forge a Leaf or Audit Path Under an Authentic `merkle_root` (`SHA-256` / `SHA-384` Second-Preimage or Collision):**
   - Produce `(claims*, nonce*, proof*)` distinct from the committed leaf at `leaf_index < proof_tree_size` that evaluates to the exact 32-byte (`SHA-256`) or 48-byte (`SHA-384`) `snapshot_root`.
   - **Hardness:** Shor's algorithm provides zero exponential speedup against unstructured hash functions. Under Grover's search algorithm, second-preimage resistance of `SHA-256` requires $O(2^{128})$ serial quantum queries ($O(2^{192})$ for `SHA-384`), and under the Brassard-Hoyer-Tapp (`BHT`) quantum collision bound, `SHA-384` achieves $O(2^{128})$ quantum collision cost.

---

## 2. Mitigated Structural & Protocol Attack Classes

### 2.1 Leaf / Interior-Node Second-Preimage Confusion
- **Attack:** Passing two concatenated 32-byte interior digests (`64 B`) as a fake leaf payload so a proof terminates one tree level early.
- **Mitigation:** Strict RFC 6962 domain separation prefixes every leaf with `0x00 || suite_id || blinding_nonce_16B || u32_be(len)` and every interior node with `0x01 || suite_id`, while the iterative bit-routed verifier enforces exact consumption of `proof_tree_size - 1` bit shifts (`sn_val == 0`).

### 2.2 Odd-Tree Duplication Malleability (`CVE-2012-2459` Class)
- **Attack:** Duplicating trailing odd nodes so trees of size `5` and `6` yield identical Merkle roots.
- **Mitigation:** Canonical RFC 6962 left-heavy dyadic splitting (`k = largest_pow2_lt(n)`). Odd leaves are promoted deterministically without duplication; `tree_size` is cryptographically bound inside `SignedTreeHead`.

### 2.3 Sibling-Claim Enumeration (Neighbor Privacy Leakage)
- **Attack:** Brute-forcing low-entropy user identifiers from the adjacent leaf digest (`proof[0]`) included in a user's inclusion proof.
- **Mitigation:** Every leaf incorporates an independent 128-bit (`16 B`) CSPRNG `blinding_nonce` hashed prior to `LeafClaims`, rendering sibling digests computationally indistinguishable from uniform random strings.

### 2.4 Compromised Authority Split-View, Un-Revocation & Rollback Attacks
- **Attack:** Issuing a backdoored ephemeral tree head to one verifier, rolling back `revocation_version`, equivocating two distinct roots at the same `revocation_version`, or clearing a previously revoked bit (`1 -> 0`) in a newer `SignedTreeHead`.
- **Mitigation:** `ShiftLeafVerifier::sync_tree_head` enforces immutable `hash_suite` and `expires_at_unix`, monotonic `tree_size`, monotonic `revocation_version` (with strict byte-wise equality if `revocation_version` is unchanged), irreversible revocation supersets (`RevocationBitset::is_monotonic_superset_of`), and requires a valid RFC 6962 Section 2.1.4.2 **append-only consistency proof** whenever an existing `epoch_id` expands.

### 2.5 Pre-Expansion Cookie Continuity & Instant Cross-Snapshot Revocation
- **Attack:** Appending new users to an active epoch either breaks existing browser cookies minted at an earlier `tree_size` or leaves historical snapshots immune to later revocations.
- **Mitigation:** Each `SLT1` token binds its `proof_tree_size`, and `ShiftLeafVerifier` retains consistency-verified historical snapshot roots (`MAX_SNAPSHOTS_PER_EPOCH = 64`) while checking revocation exclusively against `latest_bitset`. Existing cookies continue verifying seamlessly and are revoked in `1 bit` across all historical snapshots.

### 2.6 Cross-Authority Confusion, Bitset Padding & Framing Injection
- **Attack:** Replaying a leaf hash across multi-tenant authorities, flipping unused high bits in `RevocationBitset`, mutating hex casing/whitespace in JSON checkpoints, or injecting delimiters (`:`, `|`, `\n`) into claims.
- **Mitigation:** `authority_id` is bound inside `SL-LEAF-CLAIMS-V1` and checked by `ShiftLeafVerifier`; `RevocationBitset::from_bytes` rejects non-zero bits at index `>= tree_size`; signed hex fields enforce strict canonical lowercase decoding; all preimages use injective tagged big-endian length prefixes (`u16_be(tag_len) || tag || u32_be(val_len) || val`).

### 2.7 Zero-Secret Asymmetric Proof-of-Possession (`PoP`) & Downgrade Blocking
- **Attack:** Sharing symmetric `PoP` keys with edge verifiers (allowing a compromised verifier to impersonate clients) or replaying a stolen `PoP`-committed `SLT1` token against a bearer-cookie endpoint.
- **Mitigation:** `ShiftLeafPopProof` uses asymmetric NIST Category 5 Hybrid signatures (`Ed25519 + ML-DSA-87` via `CrypShift`) over `(authority_id, epoch_id, leaf_index, request_unix, 16B_csprng_nonce, signer_kid, method, path, body_sha256)`, committing only a `32 B` `SHA-256` hash of the client's canonical `PublicTrustBundle` inside the `< 1 KB` `SLT1` leaf. Stateless verifiers hold **zero client secrets**, and `verify_bearer_token` rejects any token where `pop_key_commitment.is_some()`.

---

## 3. Explicit Out-of-Scope Boundaries

1. **Stolen Bearer Cookie Without `PoP` Mode:** In pure `HttpOnly` bearer mode (`pop_key_commitment: None`), possession of the `< 1 KB` cookie over TLS grants access until `expires_at_unix` or 1-bit revocation propagation, identical to standard `HttpOnly; Secure; SameSite=Strict` session cookies. High-risk machine-to-machine callers should enable asymmetric `pop_key_commitment` (`ShiftLeafPopProof`).
2. **Stale Revocation Window Between `STH` Syncs:** Verifiers enforce revocations as soon as they sync the latest `SignedTreeHead` + `RevocationBitset`. Deployment topologies should push or poll `/v1/checkpoint` at an interval matching their revocation SLA (e.g. `1-5 seconds`).
