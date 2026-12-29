# ShiftLeaf Binary Wire & Cryptographic Specification (`SLT1 / STH v1`)

This document specifies the exact byte layouts, domain separators, and canonical serialization rules implemented in `crates/shiftleaf-core`.

---

## 1. Domain Separators & Wire Identifiers

| Identifier | Value | Purpose |
| :--- | :--- | :--- |
| `TOKEN_WIRE_MAGIC` | `b"SLT1"` (`0x53 0x4C 0x54 0x31`) | 4-byte binary token header magic |
| `HashSuite::Sha256` | `0x01` (`32 B` digest) | Wire suite ID for FIPS 180-4 `SHA-256` |
| `HashSuite::Sha384` | `0x02` (`48 B` digest) | Wire suite ID for FIPS 180-4 `SHA-384` |
| `LEAF_DOMAIN_PREFIX` | `0x00` | RFC 6962 leaf hash domain byte |
| `NODE_DOMAIN_PREFIX` | `0x01` | RFC 6962 interior node hash domain byte |
| `LEAF_CLAIMS_DOMAIN` | `b"SL-LEAF-CLAIMS-V1"` | Canonical `LeafClaims` preimage tag |
| `STH_SIGNING_DOMAIN` | `b"SL-STH-V1"` | Canonical `SignedTreeHead` signing preimage tag |
| `BITSET_DIGEST_DOMAIN` | `b"SL-REVOCATION-BITSET-V1:"` | Domain prefix for `RevocationBitset::digest` |
| `POP_PK_COMMIT_DOMAIN` | `b"SL-POP-PK-COMMIT-V1:"` | Domain prefix for asymmetric `compute_pop_key_commitment` |
| `POP_REQUEST_SIG_DOMAIN` | `b"SL-POP-REQ-V1"` | Canonical `Ed25519 + ML-DSA-87` per-request `PoP` preimage tag |

---

## 2. Canonical Tagged Length-Prefixed Preimage Grammar

Every multi-field cryptographic preimage (`LeafClaims`, `SignedTreeHead`, `ShiftLeafPopProof`) encodes fields sequentially as:

```text
canonical_field(tag, value) := u16_be(len(tag)) || ascii(tag) || u32_be(len(value)) || value
```

No delimiter characters are used, guaranteeing strict injectivity across arbitrary byte payloads. All hexadecimal fields inside signed JSON structures (`merkle_root_hex`, `revocation_digest_hex`, `signer_kid`, `request_nonce_hex`) are strictly validated as canonical lowercase hexadecimal with zero whitespace.

---

## 3. Blinded Merkle Leaf & Interior Node Formulas

Given `suite` in `{Sha256 (0x01), Sha384 (0x02)}` with digest function `H` and `blinding_nonce` (`16 B` CSPRNG):

```text
LeafHash     = H( 0x00 || suite_wire_id || blinding_nonce_16B || u32_be(len(canonical_claims)) || canonical_claims )
InteriorHash = H( 0x01 || suite_wire_id || left_digest || right_digest )
```

`LeafClaims` serializes fields in exact order: `dom`, `auth` (`authority_id`), `sub`, `role`, `scope`, `epoch`, `idx`, `iat`, `nbf`, `exp`, and `pop` (`32 B` public-key commitment or `0 B` empty slice).

For `n > 1` leaves, the canonical split point is `k = largest_pow2_lt(n)` ($2^j$ such that $k < n \le 2k$):

```text
MTH(D[0..1]) = D[0]
MTH(D[0..n]) = InteriorHash( MTH(D[0..k]), MTH(D[k..n]) )
```

---

## 4. `SLT1` Compact Binary Token Layout

```text
Offset   Size          Field
------   -----------   --------------------------------------------------------
0        4 B           Magic: "SLT1"
4        1 B           Flags: bit 0 = HAS_POP_BINDING (0x01); bits 1..7 MUST be 0
5        1 B           HashSuite wire ID: 0x01 (SHA-256) or 0x02 (SHA-384)
6        8 B           epoch_id         (u64 big-endian)
14       8 B           leaf_index       (u64 big-endian, < proof_tree_size)
22       8 B           proof_tree_size  (u64 big-endian, 1..=1_048_576)
30       8 B           issued_at_unix   (u64 big-endian)
38       8 B           not_before_unix  (u64 big-endian)
46       8 B           expires_at_unix  (u64 big-endian)
54       2 + L_aut B   authority_id     (u16_be length + printable non-whitespace ASCII, 1..=128 B)
...      2 + L_sub B   subject          (u16_be length + printable UTF-8, 1..=128 B)
...      2 + L_rol B   role             (u16_be length + printable UTF-8, 1..=128 B)
...      2 + L_scp B   scope            (u16_be length + printable UTF-8, 0..=128 B)
...      0 or 32 B     pop_key_commit   (present iff Flags & 0x01 != 0)
...      16 B          blinding_nonce   (128-bit CSPRNG leaf privacy salt)
...      1 B           proof_count      (u8, 0..=24)
...      K * D_len B   inclusion_proof  (proof_count * {32 or 48} B, bottom-up order)
```

For HTTP cookie transport, the raw `SLT1` binary frame is encoded with unpadded RFC 4648 URL-safe Base64 (`MAX_COOKIE_TOKEN_CHARS = 3,800`, strictly below RFC 6265's `4,096 B` browser cookie ceiling).

---

## 5. Canonical Monotonic 1-Bit `RevocationBitset`

- Byte length: `ceil(tree_size / 8)`.
- Bit mapping for `leaf_index`: byte `leaf_index / 8`, bit `(leaf_index % 8)` (`1 = revoked`, `0 = active`).
- Canonical padding invariant: if `tree_size % 8 != 0`, all upper bits `(tree_size % 8)..8` in the final byte **must be `0`**.
- Irreversible monotonicity invariant: for any updated `RevocationBitset` in the same epoch, `(old_byte & !new_byte) == 0` must hold across all prior bytes.
- Committed digest in `SignedTreeHead`:
  ```text
  RevocationDigest = H( "SL-REVOCATION-BITSET-V1:" || u64_be(tree_size) || canonical_bitset_bytes )
  ```
