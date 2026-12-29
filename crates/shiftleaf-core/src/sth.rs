//! @title Post-Quantum Signed Tree Head (`STH`)
//! @author QuantumNode-Labs
//! @notice Amortizes a single NIST Category 5 Hybrid (`Ed25519 + ML-DSA-87`) `CrypShift` signature over an entire epoch Merkle tree and its 1-bit revocation bitset.
//! @dev Uses canonical tagged length-prefixed framing (`SL-STH-V1`) so no field separator ambiguity can occur across authority IDs or hex digests.

use crate::bitset::RevocationBitset;
use crate::error::ShiftLeafError;
use crate::framing::{hex_decode_canonical_lower, hex_encode, FrameWriter};
use crate::merkle::{HashSuite, MAX_TREE_LEAVES};
use crypshift_core::{AeadSuite, BackendKind, KemSuite, SigSuite};
use crypshift_policy::{
    decode_base64, encode_base64, AeadPolicy, CryptoPolicy, KemPolicy, PolicyEngine,
    PublicTrustBundle, SignaturePolicy, SigningKeySet, ValidatedPolicy,
};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;

/// @notice Domain separator bound into every `SignedTreeHead` canonical preimage.
pub const STH_SIGNING_DOMAIN: &[u8] = b"SL-STH-V1";

/// @notice Current `SignedTreeHead` wire schema version.
pub const STH_SCHEMA_VERSION: u8 = 1;

/// @notice Maximum permitted byte length for an `authority_id` string.
pub const MAX_AUTHORITY_ID_LEN: usize = 128;

/// @notice Declarative `CrypShift` policy identifier enforcing NIST Category 5 Hybrid (`Ed25519 + ML-DSA-87`).
pub const SHIFTLEAF_POLICY_ID: &str = "shiftleaf-nist-cat5-hybrid-v1";

/// @notice Builds a hard-pinned NIST Category 5 Hybrid `CrypShift` `PolicyEngine` (`Ed25519 + ML-DSA-87`, `X25519 + ML-KEM-1024`, `AES-256-GCM`).
/// @return Validated `PolicyEngine` or `ShiftLeafError::CryptoPolicyFailure`.
pub fn build_cat5_hybrid_engine() -> Result<PolicyEngine, ShiftLeafError> {
    let policy = CryptoPolicy {
        version: "1.0".to_owned(),
        policy_id: SHIFTLEAF_POLICY_ID.to_owned(),
        minimum_nist_level: 5,
        require_hybrid: true,
        backend: BackendKind::RustCrypto,
        kem: KemPolicy {
            active_suite: KemSuite::X25519MlKem1024,
            allowed_decapsulation_suites: vec![KemSuite::X25519MlKem1024],
            allow_legacy_rsa_oaep_unwrap: false,
        },
        signature: SignaturePolicy {
            active_suite: SigSuite::Ed25519MlDsa87,
            allowed_verification_suites: vec![SigSuite::Ed25519MlDsa87],
            allow_legacy_transition_verify: false,
        },
        aead: AeadPolicy {
            active_cipher: AeadSuite::Aes256Gcm,
            allowed_decryption_ciphers: vec![AeadSuite::Aes256Gcm],
        },
    };
    let validated: ValidatedPolicy = policy
        .validate()
        .map_err(|e| ShiftLeafError::CryptoPolicyFailure(e.to_string()))?;
    PolicyEngine::new(validated).map_err(|e| ShiftLeafError::CryptoPolicyFailure(e.to_string()))
}

/// @notice Post-quantum authenticated checkpoint committing an epoch's Merkle root and revocation bitset digest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedTreeHead {
    /// @notice Schema version (`1`).
    pub version: u8,
    /// @notice Cryptographic hash suite (`sha-256` or `sha-384`) used by the Merkle tree and revocation digest.
    pub hash_suite: HashSuite,
    /// @notice Logical authority identifier (e.g. `auth.quantumnode.internal`).
    pub authority_id: String,
    /// @notice Monotonic or window-scoped epoch identifier.
    pub epoch_id: u64,
    /// @notice Total number of leaves committed in this epoch (`1..=MAX_TREE_LEAVES`).
    pub tree_size: u64,
    /// @notice UNIX timestamp (seconds) when this checkpoint was signed.
    pub issued_at_unix: u64,
    /// @notice UNIX timestamp (seconds) after which all leaves in this epoch expire.
    pub expires_at_unix: u64,
    /// @notice Monotonically increasing counter bumped on every revocation or append update within `epoch_id`.
    pub revocation_version: u64,
    /// @notice Lowercase hex encoding of the canonical RFC 6962 Merkle root.
    pub merkle_root_hex: String,
    /// @notice Lowercase hex encoding of `RevocationBitset::digest(hash_suite)`.
    pub revocation_digest_hex: String,
    /// @notice Lowercase 16-hex-character `KeyId` of the signing `Ed25519 + ML-DSA-87` authority key.
    pub signer_kid: String,
    /// @notice Signature suite identifier (`"ed25519-mldsa87"`).
    pub signature_suite: String,
    /// @notice Base64-encoded `CrypShift` Version 2 hybrid `Ed25519 + ML-DSA-87` signature (`4,703` bytes raw).
    pub signature_b64: String,
}

impl SignedTreeHead {
    /// @notice Constructs and signs a new `SignedTreeHead` using the authority's `SigningKeySet`.
    /// @param engine Validated NIST Category 5 Hybrid `PolicyEngine`.
    /// @param keyset Authority `SigningKeySet` holding an active primary `Ed25519 + ML-DSA-87` key.
    /// @param hash_suite Merkle tree `HashSuite`.
    /// @param authority_id Logical issuer identifier (`1..=128` ASCII bytes, no control chars).
    /// @param epoch_id Epoch identifier.
    /// @param tree_size Number of leaves committed (`1..=MAX_TREE_LEAVES`).
    /// @param merkle_root Raw Merkle root digest bytes.
    /// @param bitset Canonical `RevocationBitset` for `tree_size`.
    /// @param revocation_version Monotonic revision number within `epoch_id`.
    /// @param issued_at_unix Issuance UNIX timestamp in seconds.
    /// @param expires_at_unix Expiration UNIX timestamp in seconds (`> issued_at_unix`).
    /// @return Cryptographically signed `SignedTreeHead`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        engine: &PolicyEngine,
        keyset: &SigningKeySet,
        hash_suite: HashSuite,
        authority_id: &str,
        epoch_id: u64,
        tree_size: u64,
        merkle_root: &[u8],
        bitset: &RevocationBitset,
        revocation_version: u64,
        issued_at_unix: u64,
        expires_at_unix: u64,
    ) -> Result<Self, ShiftLeafError> {
        validate_authority_id(authority_id)?;
        if tree_size == 0 || tree_size > (MAX_TREE_LEAVES as u64) {
            return Err(ShiftLeafError::InvalidParameter("invalid STH tree_size"));
        }
        if bitset.tree_size() != tree_size {
            return Err(ShiftLeafError::InvalidParameter(
                "bitset tree_size does not match STH tree_size",
            ));
        }
        if merkle_root.len() != hash_suite.digest_len() {
            return Err(ShiftLeafError::InvalidParameter(
                "merkle_root length does not match hash_suite",
            ));
        }
        if expires_at_unix <= issued_at_unix {
            return Err(ShiftLeafError::InvalidParameter(
                "STH expires_at_unix must exceed issued_at_unix",
            ));
        }

        let primary_kid = keyset
            .primary_key_id()
            .ok_or_else(|| {
                ShiftLeafError::CryptoPolicyFailure("signing keyset has no primary key".to_owned())
            })?
            .to_hex();

        let rev_digest = bitset.digest(hash_suite);
        let mut sth = Self {
            version: STH_SCHEMA_VERSION,
            hash_suite,
            authority_id: authority_id.to_owned(),
            epoch_id,
            tree_size,
            issued_at_unix,
            expires_at_unix,
            revocation_version,
            merkle_root_hex: hex_encode(merkle_root),
            revocation_digest_hex: hex_encode(&rev_digest),
            signer_kid: primary_kid,
            signature_suite: "ed25519-mldsa87".to_owned(),
            signature_b64: String::new(),
        };

        let preimage = sth.canonical_signing_bytes()?;
        let sig_raw = engine
            .sign_with_keyset(keyset, &preimage)
            .map_err(|e| ShiftLeafError::CryptoPolicyFailure(e.to_string()))?;
        sth.signature_b64 = encode_base64(&sig_raw);
        Ok(sth)
    }

    /// @notice Builds the injective length-prefixed byte preimage covered by `signature_b64`.
    /// @return Canonical preimage bytes.
    pub fn canonical_signing_bytes(&self) -> Result<Vec<u8>, ShiftLeafError> {
        let dlen = self.hash_suite.digest_len();
        let root_raw = hex_decode_canonical_lower(&self.merkle_root_hex, dlen)?;
        let rev_raw = hex_decode_canonical_lower(&self.revocation_digest_hex, dlen)?;
        let _ = hex_decode_canonical_lower(&self.signer_kid, 8)?;

        let mut w = FrameWriter::with_capacity(256);
        w.write_canonical_field("dom", STH_SIGNING_DOMAIN)?;
        w.write_canonical_field("ver", &[self.version])?;
        w.write_canonical_field("hash", &[self.hash_suite.wire_id()])?;
        w.write_canonical_field("auth", self.authority_id.as_bytes())?;
        w.write_canonical_field("epoch", &self.epoch_id.to_be_bytes())?;
        w.write_canonical_field("size", &self.tree_size.to_be_bytes())?;
        w.write_canonical_field("iat", &self.issued_at_unix.to_be_bytes())?;
        w.write_canonical_field("exp", &self.expires_at_unix.to_be_bytes())?;
        w.write_canonical_field("rver", &self.revocation_version.to_be_bytes())?;
        w.write_canonical_field("root", &root_raw)?;
        w.write_canonical_field("revd", &rev_raw)?;
        w.write_canonical_field("kid", self.signer_kid.as_bytes())?;
        w.write_canonical_field("suite", self.signature_suite.as_bytes())?;
        Ok(w.into_bytes())
    }

    /// @notice Cryptographically verifies this `SignedTreeHead` and its `RevocationBitset` against `trust_bundle`.
    /// @param engine Validated NIST Category 5 Hybrid `PolicyEngine`.
    /// @param trust_bundle Trusted authority public keys (`Ed25519 + ML-DSA-87`).
    /// @param expected_authority_id Expected authority identifier (`sub`/`iss` pinning).
    /// @param bitset Companion `RevocationBitset` whose digest must match `revocation_digest_hex` in constant time.
    /// @param now_unix Current UNIX timestamp in seconds.
    /// @param clock_skew_secs Permitted clock tolerance in seconds.
    /// @return Decoded canonical `merkle_root` bytes upon successful verification.
    pub fn verify(
        &self,
        engine: &PolicyEngine,
        trust_bundle: &PublicTrustBundle,
        expected_authority_id: &str,
        bitset: &RevocationBitset,
        now_unix: u64,
        clock_skew_secs: u64,
    ) -> Result<Vec<u8>, ShiftLeafError> {
        if self.version != STH_SCHEMA_VERSION {
            return Err(ShiftLeafError::UnsupportedVersion);
        }
        validate_authority_id(&self.authority_id)?;
        if self.authority_id != expected_authority_id {
            return Err(ShiftLeafError::DomainViolation(
                "STH authority_id mismatch",
            ));
        }
        if self.signature_suite != "ed25519-mldsa87" {
            return Err(ShiftLeafError::DomainViolation(
                "STH signature_suite must be ed25519-mldsa87",
            ));
        }
        if self.tree_size == 0
            || self.tree_size > (MAX_TREE_LEAVES as u64)
            || bitset.tree_size() != self.tree_size
        {
            return Err(ShiftLeafError::UntrustedTreeHead(
                "STH tree_size invalid or mismatched with bitset".to_owned(),
            ));
        }
        if self.expires_at_unix <= self.issued_at_unix {
            return Err(ShiftLeafError::UntrustedTreeHead(
                "STH expires_at_unix <= issued_at_unix".to_owned(),
            ));
        }
        if u128::from(self.issued_at_unix) > u128::from(now_unix) + u128::from(clock_skew_secs) {
            return Err(ShiftLeafError::TokenNotYetValid);
        }
        if u128::from(now_unix) > u128::from(self.expires_at_unix) + u128::from(clock_skew_secs) {
            return Err(ShiftLeafError::TokenExpired);
        }

        let dlen = self.hash_suite.digest_len();
        let claimed_rev = hex_decode_canonical_lower(&self.revocation_digest_hex, dlen)?;
        let actual_rev = bitset.digest(self.hash_suite);
        if claimed_rev.len() != actual_rev.len() || !bool::from(actual_rev.ct_eq(&claimed_rev)) {
            return Err(ShiftLeafError::UntrustedTreeHead(
                "revocation bitset digest does not match signed STH".to_owned(),
            ));
        }

        let sig_bytes = decode_base64(&self.signature_b64)
            .map_err(|_| ShiftLeafError::UntrustedTreeHead("invalid STH signature base64".to_owned()))?;
        let preimage = self.canonical_signing_bytes()?;

        let (verified_suite, verified_kid) = engine
            .verify_with_trust_bundle(trust_bundle, &preimage, &sig_bytes)
            .map_err(|e| ShiftLeafError::UntrustedTreeHead(e.to_string()))?;

        if verified_suite != SigSuite::Ed25519MlDsa87 {
            return Err(ShiftLeafError::DomainViolation(
                "downgraded STH signature suite rejected",
            ));
        }
        if verified_kid.to_hex() != self.signer_kid {
            return Err(ShiftLeafError::UntrustedTreeHead(
                "STH signer_kid does not match verified signature header KeyId".to_owned(),
            ));
        }

        hex_decode_canonical_lower(&self.merkle_root_hex, dlen)
    }
}

/// @notice Validates that an authority identifier is `1..=128` printable ASCII bytes without whitespace or control chars.
pub fn validate_authority_id(authority_id: &str) -> Result<(), ShiftLeafError> {
    if authority_id.is_empty() || authority_id.len() > MAX_AUTHORITY_ID_LEN {
        return Err(ShiftLeafError::InvalidParameter(
            "authority_id must be 1..=128 bytes",
        ));
    }
    if authority_id
        .bytes()
        .any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(ShiftLeafError::InvalidParameter(
            "authority_id must contain printable non-whitespace ASCII",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies `SignedTreeHead` hybrid `Ed25519 + ML-DSA-87` signing, verification, and bitset/field tamper rejection.
    #[test]
    fn sth_sign_verify_and_tamper_rejection() {
        let engine = build_cat5_hybrid_engine().expect("engine");
        let mut sks = SigningKeySet::new();
        let _kid = sks.generate_and_set_primary(&engine).expect("keygen");
        let tb = sks.export_public_trust_bundle();

        let root = [0x42u8; 32];
        let mut bitset = RevocationBitset::new(16).expect("bitset");
        bitset.revoke(3).expect("rev");

        let now = 1_900_000_000u64;
        let sth = SignedTreeHead::sign(
            &engine,
            &sks,
            HashSuite::Sha256,
            "auth.quantumnode.internal",
            1,
            16,
            &root,
            &bitset,
            0,
            now,
            now + 3600,
        )
        .expect("sign sth");

        let verified_root = sth
            .verify(&engine, &tb, "auth.quantumnode.internal", &bitset, now + 10, 5)
            .expect("verify sth");
        assert_eq!(verified_root, root);

        // Wrong authority_id rejected
        assert!(sth
            .verify(&engine, &tb, "evil.internal", &bitset, now + 10, 5)
            .is_err());

        // Modified bitset rejected by constant-time digest check
        let mut tampered_bs = bitset.clone();
        tampered_bs.revoke(5).expect("rev 5");
        assert!(sth
            .verify(&engine, &tb, "auth.quantumnode.internal", &tampered_bs, now + 10, 5)
            .is_err());

        // Expired STH rejected
        assert_eq!(
            sth.verify(&engine, &tb, "auth.quantumnode.internal", &bitset, now + 4000, 5),
            Err(ShiftLeafError::TokenExpired)
        );
    }
}

