//! @title ShiftLeaf Sub-Kilobyte Post-Quantum Merkle Credential Core
//! @author QuantumNode-Labs
//! @notice Amortizes NIST Category 5 Hybrid (`Ed25519 + ML-DSA-87`) `CrypShift` signatures across RFC 6962 / IETF PLANTS binary Merkle trees, yielding `< 1 KB` `HttpOnly`-cookie-compatible post-quantum credentials with irreversible `O(1)` 1-bit revocation and microsecond verification.
//! @dev Enforces `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]` across every module in the crate.
//! @custom:security Protects against leaf/node second-preimage confusion (`0x00`/`0x01`), odd-tree duplication malleability (`CVE-2012-2459`), sibling-claim enumeration (`16 B` CSPRNG blinding nonces), bitset padding malleability, revocation un-setting, cross-authority confusion, PoP-to-bearer downgrade, and split-view / rollback attacks.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// @notice Epoch batch issuer and stateful anti-rollback verifier.
pub mod authority;
/// @notice Canonical `1-bit` per-token monotonic revocation bitset.
pub mod bitset;
/// @notice Domain error taxonomy.
pub mod error;
/// @notice Injective big-endian length-prefixed binary framing and canonical hex codecs.
pub mod framing;
/// @notice RFC 6962 binary Merkle tree, inclusion proofs, and append-only consistency proofs.
pub mod merkle;
/// @notice Post-quantum `Ed25519 + ML-DSA-87` Signed Tree Head (`STH`).
pub mod sth;
/// @notice Compact `SLT1` wire and cookie codec with asymmetric `Ed25519 + ML-DSA-87` Proof-of-Possession (`PoP`).
pub mod token;

pub use authority::{
    ClaimSpec, IssuedEpochBundle, ShiftLeafAuthority, ShiftLeafVerifier, MAX_CACHED_EPOCHS,
    MAX_MANAGED_EPOCHS, MAX_SNAPSHOTS_PER_EPOCH,
};
pub use bitset::RevocationBitset;
pub use error::ShiftLeafError;
pub use framing::{
    hex_decode, hex_decode_canonical_lower, hex_encode, FrameReader, FrameWriter,
};
pub use merkle::{
    compute_merkle_root, hash_blinded_leaf, hash_interior_node, largest_pow2_lt,
    verify_consistency_proof, verify_inclusion_proof, HashSuite, MerkleTree,
    LEAF_BLINDING_NONCE_LEN, MAX_PROOF_NODES, MAX_TREE_LEAVES,
};
pub use sth::{
    build_cat5_hybrid_engine, validate_authority_id, SignedTreeHead, MAX_AUTHORITY_ID_LEN,
    SHIFTLEAF_POLICY_ID, STH_SCHEMA_VERSION, STH_SIGNING_DOMAIN,
};
pub use token::{
    compute_pop_key_commitment, LeafClaims, ShiftLeafPopProof, ShiftLeafToken,
    MAX_CLAIM_STRING_BYTES, MAX_COOKIE_TOKEN_CHARS, MAX_POP_BUNDLE_JSON_BYTES,
    MAX_POP_HTTP_METHOD_LEN, MAX_POP_HTTP_PATH_LEN, MAX_WIRE_TOKEN_BYTES, POP_REQUEST_NONCE_LEN,
    TOKEN_WIRE_MAGIC,
};

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_policy::SigningKeySet;

    /// @notice Verifies sender-constrained asymmetric `PoP` tokens cannot be downgraded to bearer cookies and cross-authority tokens are rejected.
    #[test]
    fn pop_bound_token_blocks_downgrade_and_cross_authority_confusion() {
        let engine = build_cat5_hybrid_engine().expect("engine");
        let mut auth_sks = SigningKeySet::new();
        let _ = auth_sks.generate_and_set_primary(&engine).expect("auth keygen");

        let mut auth =
            ShiftLeafAuthority::new("pop.quantumnode.co", HashSuite::Sha256, auth_sks)
                .expect("auth");
        let tb = auth.export_trust_bundle();
        let mut verifier =
            ShiftLeafVerifier::new("pop.quantumnode.co", tb.clone(), 5).expect("verifier");
        let other_verifier =
            ShiftLeafVerifier::new("other.quantumnode.co", tb, 5).expect("other verifier");

        let mut client_sks = SigningKeySet::new();
        let _ = client_sks
            .generate_and_set_primary(&engine)
            .expect("client keygen");
        let commit =
            compute_pop_key_commitment(&client_sks.export_public_trust_bundle()).expect("commit");
        let now = 1_900_000_000u64;

        let bundle = auth
            .issue_epoch_batch(
                1,
                &[ClaimSpec {
                    subject: "svc_settlement".to_owned(),
                    role: "machine".to_owned(),
                    scope: "ledger:write".to_owned(),
                    pop_key_commitment: Some(commit),
                }],
                now,
                600,
            )
            .expect("issue");

        verifier
            .sync_tree_head(&bundle.sth, &bundle.revocation_bitset, None, now)
            .expect("sync");

        let tok = &bundle.tokens[0];
        // Cross-authority rejection
        assert!(matches!(
            other_verifier.verify_bearer_token(tok, now + 1),
            Err(ShiftLeafError::PopVerificationFailed(_))
        ));

        // Bearer verification MUST reject a PoP-committed leaf!
        assert!(matches!(
            verifier.verify_bearer_token(tok, now + 1),
            Err(ShiftLeafError::PopVerificationFailed(_))
        ));

        // Full asymmetric PoP verification succeeds with ZERO client secrets on the verifier!
        let pop = ShiftLeafPopProof::sign_request(
            &engine,
            &client_sks,
            "pop.quantumnode.co",
            1,
            0,
            now + 1,
            "POST",
            "/v1/settle",
            b"tx_payload",
        )
        .expect("pop sign");
        let claims = verifier
            .verify_token_with_pop(tok, &pop, "POST", "/v1/settle", b"tx_payload", now + 1)
            .expect("pop verify");
        assert_eq!(claims.subject, "svc_settlement");
        assert_eq!(claims.authority_id, "pop.quantumnode.co");
    }
}
