//! @title Sub-Kilobyte Post-Quantum `SLT1` Wire Token & Asymmetric Proof-of-Possession
//! @author QuantumNode-Labs
//! @notice Encodes and decodes compact binary and `HttpOnly`-cookie-compatible (`< 4,096 B` RFC 6265) Merkle leaf tokens, with optional asymmetric NIST Category 5 Hybrid (`Ed25519 + ML-DSA-87`) Proof-of-Possession (`PoP`) request binding.
//! @dev Binary wire header: `b"SLT1" (4 B) || flags (1 B) || hash_suite (1 B) || epoch_id (8 B) || leaf_index (8 B) || proof_tree_size (8 B) || iat (8 B) || nbf (8 B) || exp (8 B) || auth_lp || sub_lp || role_lp || scope_lp || opt_pop_pk_commit (0 or 32 B) || blinding_nonce (16 B) || proof_count (1 B) || proof_nodes`.

use crate::error::ShiftLeafError;
use crate::framing::{
    hex_decode_canonical_lower, hex_encode, FrameReader, FrameWriter,
};
use crate::merkle::{
    hash_blinded_leaf, HashSuite, LEAF_BLINDING_NONCE_LEN, MAX_PROOF_NODES, MAX_TREE_LEAVES,
};
use crate::sth::validate_authority_id;
use crypshift_core::SigSuite;
use crypshift_policy::{
    decode_base64, decode_base64url, encode_base64, encode_base64url, PolicyEngine,
    PublicTrustBundle, SigningKeySet,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

/// @notice 4-byte ASCII magic identifying a Version 1 ShiftLeaf binary token.
pub const TOKEN_WIRE_MAGIC: &[u8; 4] = b"SLT1";

/// @notice Strict Base64url string ceiling (`3,800 B`), guaranteeing `Set-Cookie` headers stay strictly below RFC 6265's `4,096 B` browser limit.
pub const MAX_COOKIE_TOKEN_CHARS: usize = 3_800;

/// @notice Maximum binary wire size of a decoded `SLT1` token (`2,850 B`).
pub const MAX_WIRE_TOKEN_BYTES: usize = 2_850;

/// @notice Maximum byte length of `subject`, `role`, or `scope` claims.
pub const MAX_CLAIM_STRING_BYTES: usize = 128;

/// @notice Maximum permitted serialized JSON byte length of a client `PublicTrustBundle` in `ShiftLeafPopProof`.
pub const MAX_POP_BUNDLE_JSON_BYTES: usize = 8_192;

/// @notice Byte length of the per-request CSPRNG `ShiftLeafPopProof` anti-replay nonce (`128 bits`).
pub const POP_REQUEST_NONCE_LEN: usize = 16;

/// @notice Maximum allowed byte length for an HTTP method bound in `ShiftLeafPopProof`.
pub const MAX_POP_HTTP_METHOD_LEN: usize = 32;

/// @notice Maximum allowed byte length for an HTTP request path bound in `ShiftLeafPopProof`.
pub const MAX_POP_HTTP_PATH_LEN: usize = 4_096;

const FLAG_HAS_POP_BINDING: u8 = 0b0000_0001;
const LEAF_CLAIMS_DOMAIN: &[u8] = b"SL-LEAF-CLAIMS-V1";
const POP_PK_COMMIT_DOMAIN: &[u8] = b"SL-POP-PK-COMMIT-V1:";
const POP_REQUEST_SIG_DOMAIN: &[u8] = b"SL-POP-REQ-V1";

/// @notice Application-level claims authenticated inside a ShiftLeaf Merkle tree leaf.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeafClaims {
    /// @notice Logical authority identifier bound into the leaf preimage (`1..=128` printable non-whitespace ASCII).
    pub authority_id: String,
    /// @notice Principal or session subject identifier (`1..=128` UTF-8 bytes, no control chars).
    pub subject: String,
    /// @notice Role or tier label (e.g. `"customer"`, `"service"`, `"auditor"`).
    pub role: String,
    /// @notice Space- or comma-delimited permission scope (`0..=128` UTF-8 bytes).
    pub scope: String,
    /// @notice Epoch identifier linking this leaf to its `SignedTreeHead`.
    pub epoch_id: u64,
    /// @notice Zero-based index of this leaf inside the epoch's Merkle tree (`0..tree_size`).
    pub leaf_index: u64,
    /// @notice Issuance UNIX timestamp in seconds.
    pub issued_at_unix: u64,
    /// @notice Earliest valid UNIX timestamp in seconds (`<= expires_at_unix`).
    pub not_before_unix: u64,
    /// @notice Expiration UNIX timestamp in seconds (`> issued_at_unix`).
    pub expires_at_unix: u64,
    /// @notice Optional `SHA-256("SL-POP-PK-COMMIT-V1:" || canonical_client_trust_bundle_json)` binding the leaf to a client's hybrid `Ed25519 + ML-DSA-87` public key.
    pub pop_key_commitment: Option<[u8; 32]>,
}

impl LeafClaims {
    /// @notice Validates authority ID, claim string bounds, control-character absence, and timestamp ordering.
    pub fn validate(&self) -> Result<(), ShiftLeafError> {
        validate_authority_id(&self.authority_id)?;
        validate_claim_str(&self.subject, false, "subject")?;
        validate_claim_str(&self.role, false, "role")?;
        validate_claim_str(&self.scope, true, "scope")?;
        if self.expires_at_unix <= self.issued_at_unix
            || self.not_before_unix > self.expires_at_unix
        {
            return Err(ShiftLeafError::InvalidParameter(
                "invalid claim timestamp ordering (iat/nbf/exp)",
            ));
        }
        Ok(())
    }

    /// @notice Serializes `LeafClaims` into an injective, delimiter-free canonical byte representation for `hash_blinded_leaf`.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ShiftLeafError> {
        self.validate()?;
        let mut w = FrameWriter::with_capacity(224);
        w.write_canonical_field("dom", LEAF_CLAIMS_DOMAIN)?;
        w.write_canonical_field("auth", self.authority_id.as_bytes())?;
        w.write_canonical_field("sub", self.subject.as_bytes())?;
        w.write_canonical_field("role", self.role.as_bytes())?;
        w.write_canonical_field("scope", self.scope.as_bytes())?;
        w.write_canonical_field("epoch", &self.epoch_id.to_be_bytes())?;
        w.write_canonical_field("idx", &self.leaf_index.to_be_bytes())?;
        w.write_canonical_field("iat", &self.issued_at_unix.to_be_bytes())?;
        w.write_canonical_field("nbf", &self.not_before_unix.to_be_bytes())?;
        w.write_canonical_field("exp", &self.expires_at_unix.to_be_bytes())?;
        match &self.pop_key_commitment {
            Some(commit) => w.write_canonical_field("pop", commit)?,
            None => w.write_canonical_field("pop", &[])?,
        }
        Ok(w.into_bytes())
    }
}

fn validate_claim_str(val: &str, allow_empty: bool, name: &'static str) -> Result<(), ShiftLeafError> {
    if (!allow_empty && val.is_empty()) || val.len() > MAX_CLAIM_STRING_BYTES {
        return Err(ShiftLeafError::InvalidParameter(name));
    }
    if val.bytes().any(|b| b < 0x20 || b == 0x7f) {
        return Err(ShiftLeafError::InvalidParameter(
            "control characters forbidden in claims",
        ));
    }
    Ok(())
}

/// @notice Computes the 32-byte public leaf commitment for a client's `Ed25519 + ML-DSA-87` `PublicTrustBundle`.
/// @dev Keeps the `SLT1` token sub-kilobyte (`+32 B` commitment) while eliminating any shared symmetric secret on stateless verifiers.
/// @param client_trust_bundle Client's exported `PublicTrustBundle`.
/// @return `SHA-256("SL-POP-PK-COMMIT-V1:" || canonical_trust_bundle_json)`.
pub fn compute_pop_key_commitment(
    client_trust_bundle: &PublicTrustBundle,
) -> Result<[u8; 32], ShiftLeafError> {
    let canonical_json = client_trust_bundle
        .to_json_string()
        .map_err(|e| ShiftLeafError::SerializationFailure(e.to_string()))?;
    if canonical_json.is_empty() || canonical_json.len() > MAX_POP_BUNDLE_JSON_BYTES {
        return Err(ShiftLeafError::CapacityExceeded(
            "client PublicTrustBundle JSON exceeds MAX_POP_BUNDLE_JSON_BYTES",
        ));
    }
    let mut h = Sha256::new();
    h.update(POP_PK_COMMIT_DOMAIN);
    h.update(canonical_json.as_bytes());
    let digest = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// @notice Asymmetric NIST Category 5 Hybrid (`Ed25519 + ML-DSA-87`) per-request Proof-of-Possession (`PoP`) envelope binding an HTTP request to a sender-constrained `ShiftLeafToken` without sharing any client secrets with verifiers.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShiftLeafPopProof {
    /// @notice Request UNIX timestamp in seconds (checked within `+/- clock_skew_secs`).
    pub request_unix: u64,
    /// @notice Lowercase 32-hex-character (`16-byte` CSPRNG) unique per-request nonce (`jti`).
    pub request_nonce_hex: String,
    /// @notice Lowercase 16-hex-character `KeyId` of the signing client key.
    pub signer_kid: String,
    /// @notice Canonical `CrypShift` `PublicTrustBundle` JSON hashed against `LeafClaims::pop_key_commitment`.
    pub client_trust_bundle_json: String,
    /// @notice Base64-encoded `CrypShift` hybrid `Ed25519 + ML-DSA-87` signature over the canonical HTTP request preimage.
    pub signature_b64: String,
}

impl ShiftLeafPopProof {
    /// @notice Signs an outgoing HTTP request context using the client's private `Ed25519 + ML-DSA-87` `SigningKeySet`.
    #[allow(clippy::too_many_arguments)]
    pub fn sign_request(
        engine: &PolicyEngine,
        client_keyset: &SigningKeySet,
        authority_id: &str,
        epoch_id: u64,
        leaf_index: u64,
        request_unix: u64,
        http_method: &str,
        http_path: &str,
        body_bytes: &[u8],
    ) -> Result<Self, ShiftLeafError> {
        validate_authority_id(authority_id)?;
        let signer_kid = client_keyset
            .primary_key_id()
            .ok_or_else(|| {
                ShiftLeafError::CryptoPolicyFailure("client PoP keyset has no primary key".to_owned())
            })?
            .to_hex();
        let client_tb = client_keyset.export_public_trust_bundle();
        let client_trust_bundle_json = client_tb
            .to_json_string()
            .map_err(|e| ShiftLeafError::SerializationFailure(e.to_string()))?;
        if client_trust_bundle_json.len() > MAX_POP_BUNDLE_JSON_BYTES {
            return Err(ShiftLeafError::CapacityExceeded(
                "client PublicTrustBundle JSON exceeds MAX_POP_BUNDLE_JSON_BYTES",
            ));
        }

        let mut nonce = [0u8; POP_REQUEST_NONCE_LEN];
        getrandom::getrandom(&mut nonce).map_err(|_| ShiftLeafError::CsprngFailure)?;
        let request_nonce_hex = hex_encode(&nonce);

        let preimage = build_pop_preimage(
            authority_id,
            epoch_id,
            leaf_index,
            request_unix,
            &nonce,
            &signer_kid,
            http_method,
            http_path,
            body_bytes,
        )?;
        let sig_raw = engine
            .sign_with_keyset(client_keyset, &preimage)
            .map_err(|e| ShiftLeafError::CryptoPolicyFailure(e.to_string()))?;

        Ok(Self {
            request_unix,
            request_nonce_hex,
            signer_kid,
            client_trust_bundle_json,
            signature_b64: encode_base64(&sig_raw),
        })
    }

    /// @notice Verifies the `pop_key_commitment` stored in `LeafClaims` and the client's `Ed25519 + ML-DSA-87` signature over the HTTP request using zero client secrets on the verifier.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_request(
        &self,
        engine: &PolicyEngine,
        expected_commitment: &[u8; 32],
        authority_id: &str,
        epoch_id: u64,
        leaf_index: u64,
        http_method: &str,
        http_path: &str,
        body_bytes: &[u8],
        now_unix: u64,
        clock_skew_secs: u64,
    ) -> Result<(), ShiftLeafError> {
        validate_authority_id(authority_id)?;
        if self.client_trust_bundle_json.is_empty()
            || self.client_trust_bundle_json.len() > MAX_POP_BUNDLE_JSON_BYTES
        {
            return Err(ShiftLeafError::PopVerificationFailed(
                "client_trust_bundle_json out of bounds",
            ));
        }

        // Pre-verify the 32-byte SHA-256 leaf commitment BEFORE invoking any JSON parser on untrusted client_trust_bundle_json!
        let mut raw_commit_hasher = Sha256::new();
        raw_commit_hasher.update(POP_PK_COMMIT_DOMAIN);
        raw_commit_hasher.update(self.client_trust_bundle_json.as_bytes());
        let raw_commit = raw_commit_hasher.finalize();
        if !bool::from(raw_commit.as_slice().ct_eq(expected_commitment)) {
            return Err(ShiftLeafError::PopVerificationFailed(
                "client public key does not match leaf pop_key_commitment",
            ));
        }

        let client_tb = PublicTrustBundle::from_json_str(&self.client_trust_bundle_json)
            .map_err(|_| ShiftLeafError::PopVerificationFailed("invalid client PublicTrustBundle JSON"))?;
        let canonical_json = client_tb
            .to_json_string()
            .map_err(|_| ShiftLeafError::PopVerificationFailed("cannot canonicalize client bundle"))?;
        if canonical_json != self.client_trust_bundle_json {
            return Err(ShiftLeafError::PopVerificationFailed(
                "non-canonical client_trust_bundle_json rejected",
            ));
        }

        if u128::from(self.request_unix) > u128::from(now_unix) + u128::from(clock_skew_secs)
            || u128::from(now_unix) > u128::from(self.request_unix) + u128::from(clock_skew_secs)
        {
            return Err(ShiftLeafError::PopVerificationFailed(
                "pop request timestamp outside skew window",
            ));
        }

        let nonce =
            hex_decode_canonical_lower(&self.request_nonce_hex, POP_REQUEST_NONCE_LEN)
                .map_err(|_| ShiftLeafError::PopVerificationFailed("non-canonical request_nonce_hex"))?;
        let _ = hex_decode_canonical_lower(&self.signer_kid, 8)
            .map_err(|_| ShiftLeafError::PopVerificationFailed("non-canonical signer_kid"))?;
        let nonce_arr: [u8; POP_REQUEST_NONCE_LEN] = nonce
            .try_into()
            .map_err(|_| ShiftLeafError::PopVerificationFailed("nonce slice mismatch"))?;

        let preimage = build_pop_preimage(
            authority_id,
            epoch_id,
            leaf_index,
            self.request_unix,
            &nonce_arr,
            &self.signer_kid,
            http_method,
            http_path,
            body_bytes,
        )?;
        let sig_bytes = decode_base64(&self.signature_b64)
            .map_err(|_| ShiftLeafError::PopVerificationFailed("invalid PoP signature base64"))?;

        let (verified_suite, verified_kid) = engine
            .verify_with_trust_bundle(&client_tb, &preimage, &sig_bytes)
            .map_err(|_| ShiftLeafError::PopVerificationFailed("hybrid PoP signature invalid"))?;

        if verified_suite != SigSuite::Ed25519MlDsa87 {
            return Err(ShiftLeafError::DomainViolation(
                "downgraded PoP signature suite rejected",
            ));
        }
        if verified_kid.to_hex() != self.signer_kid {
            return Err(ShiftLeafError::PopVerificationFailed(
                "PoP signer_kid does not match verified signature header KeyId",
            ));
        }
        Ok(())
    }
}

fn validate_pop_http_target(http_method: &str, http_path: &str) -> Result<(), ShiftLeafError> {
    if http_method.is_empty()
        || http_method.len() > MAX_POP_HTTP_METHOD_LEN
        || !http_method.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(ShiftLeafError::InvalidParameter(
            "http_method must be 1..=32 ASCII token characters",
        ));
    }
    if http_path.is_empty()
        || http_path.len() > MAX_POP_HTTP_PATH_LEN
        || !http_path.starts_with('/')
        || http_path.bytes().any(|b| b <= 0x20 || b >= 0x7f)
    {
        return Err(ShiftLeafError::InvalidParameter(
            "http_path must be 1..=4096 non-whitespace printable ASCII starting with '/'",
        ));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn build_pop_preimage(
    authority_id: &str,
    epoch_id: u64,
    leaf_index: u64,
    request_unix: u64,
    request_nonce: &[u8; POP_REQUEST_NONCE_LEN],
    signer_kid: &str,
    http_method: &str,
    http_path: &str,
    body_bytes: &[u8],
) -> Result<Vec<u8>, ShiftLeafError> {
    validate_pop_http_target(http_method, http_path)?;
    let body_hash = Sha256::digest(body_bytes);
    let mut w = FrameWriter::with_capacity(224);
    w.write_canonical_field("dom", POP_REQUEST_SIG_DOMAIN)?;
    w.write_canonical_field("auth", authority_id.as_bytes())?;
    w.write_canonical_field("epoch", &epoch_id.to_be_bytes())?;
    w.write_canonical_field("idx", &leaf_index.to_be_bytes())?;
    w.write_canonical_field("ts", &request_unix.to_be_bytes())?;
    w.write_canonical_field("nonce", request_nonce)?;
    w.write_canonical_field("kid", signer_kid.as_bytes())?;
    w.write_canonical_field("mth", http_method.as_bytes())?;
    w.write_canonical_field("pth", http_path.as_bytes())?;
    w.write_canonical_field("bsh", &body_hash)?;
    Ok(w.into_bytes())
}

/// @notice Self-contained sub-kilobyte Post-Quantum credential carrying `LeafClaims`, a snapshot `proof_tree_size`, a 16-byte blinding nonce, and an RFC 6962 inclusion path.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShiftLeafToken {
    /// @notice Hash suite governing `blinding_nonce` leaf hashing and `inclusion_proof`.
    pub hash_suite: HashSuite,
    /// @notice Authenticated session/credential claims.
    pub claims: LeafClaims,
    /// @notice Exact `SignedTreeHead` `tree_size` snapshot for which `inclusion_proof` was minted (`claims.leaf_index < proof_tree_size <= MAX_TREE_LEAVES`).
    pub proof_tree_size: u64,
    /// @notice 16-byte CSPRNG nonce blinding this leaf against sibling-hash enumeration.
    pub blinding_nonce: [u8; LEAF_BLINDING_NONCE_LEN],
    /// @notice Bottom-up RFC 6962 sibling digests (`0..=20` nodes).
    pub inclusion_proof: Vec<Vec<u8>>,
}

impl ShiftLeafToken {
    /// @notice Validates internal structural bounds across claims, `proof_tree_size`, and `inclusion_proof`.
    pub fn validate_structure(&self) -> Result<(), ShiftLeafError> {
        self.claims.validate()?;
        if self.proof_tree_size == 0 || self.proof_tree_size > (MAX_TREE_LEAVES as u64) {
            return Err(ShiftLeafError::InvalidParameter(
                "proof_tree_size must be in 1..=MAX_TREE_LEAVES",
            ));
        }
        if self.claims.leaf_index >= self.proof_tree_size {
            return Err(ShiftLeafError::InvalidParameter(
                "leaf_index must be strictly less than proof_tree_size",
            ));
        }
        if self.inclusion_proof.len() > MAX_PROOF_NODES {
            return Err(ShiftLeafError::CapacityExceeded(
                "inclusion_proof exceeds MAX_PROOF_NODES",
            ));
        }
        let dlen = self.hash_suite.digest_len();
        for node in &self.inclusion_proof {
            if node.len() != dlen {
                return Err(ShiftLeafError::InvalidParameter(
                    "proof node digest length mismatch",
                ));
            }
        }
        Ok(())
    }

    /// @notice Computes the blinded RFC 6962 leaf digest for this token.
    pub fn compute_leaf_hash(&self) -> Result<Vec<u8>, ShiftLeafError> {
        let canonical = self.claims.to_canonical_bytes()?;
        hash_blinded_leaf(self.hash_suite, &self.blinding_nonce, &canonical)
    }

    /// @notice Serializes this token into compact `SLT1` binary wire format.
    /// @return Compact binary vector (`typically 450..720 bytes`).
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, ShiftLeafError> {
        self.validate_structure()?;
        let dlen = self.hash_suite.digest_len();

        let flags = if self.claims.pop_key_commitment.is_some() {
            FLAG_HAS_POP_BINDING
        } else {
            0u8
        };

        let est_cap = 128 + self.inclusion_proof.len().saturating_mul(dlen);
        let mut w = FrameWriter::with_capacity(est_cap);
        w.write_fixed(TOKEN_WIRE_MAGIC);
        w.write_u8(flags);
        w.write_u8(self.hash_suite.wire_id());
        w.write_u64(self.claims.epoch_id);
        w.write_u64(self.claims.leaf_index);
        w.write_u64(self.proof_tree_size);
        w.write_u64(self.claims.issued_at_unix);
        w.write_u64(self.claims.not_before_unix);
        w.write_u64(self.claims.expires_at_unix);
        w.write_lp_u16(self.claims.authority_id.as_bytes())?;
        w.write_lp_u16(self.claims.subject.as_bytes())?;
        w.write_lp_u16(self.claims.role.as_bytes())?;
        w.write_lp_u16(self.claims.scope.as_bytes())?;
        if let Some(commit) = &self.claims.pop_key_commitment {
            w.write_fixed(commit);
        }
        w.write_fixed(&self.blinding_nonce);
        let count_u8 = u8::try_from(self.inclusion_proof.len())
            .map_err(|_| ShiftLeafError::CapacityExceeded("proof count overflow"))?;
        w.write_u8(count_u8);
        for node in &self.inclusion_proof {
            w.write_fixed(node);
        }

        let out = w.into_bytes();
        if out.len() > MAX_WIRE_TOKEN_BYTES {
            return Err(ShiftLeafError::CapacityExceeded(
                "serialized SLT1 wire token exceeds MAX_WIRE_TOKEN_BYTES",
            ));
        }
        Ok(out)
    }

    /// @notice Decodes and structurally validates an `SLT1` binary wire token, rejecting unknown flags, out-of-range tree bounds, or trailing bytes.
    /// @param wire Untrusted binary slice.
    /// @return Parsed `ShiftLeafToken`.
    pub fn from_wire_bytes(wire: &[u8]) -> Result<Self, ShiftLeafError> {
        if wire.len() > MAX_WIRE_TOKEN_BYTES {
            return Err(ShiftLeafError::CapacityExceeded(
                "wire token exceeds MAX_WIRE_TOKEN_BYTES",
            ));
        }
        let mut r = FrameReader::new(wire);
        let magic = r.read_exact(4)?;
        if magic != TOKEN_WIRE_MAGIC {
            return Err(ShiftLeafError::UnsupportedVersion);
        }
        let flags = r.read_u8()?;
        if (flags & !FLAG_HAS_POP_BINDING) != 0 {
            return Err(ShiftLeafError::MalformedWireToken(
                "unknown reserved flag bit set in SLT1 header",
            ));
        }
        let hash_suite = HashSuite::from_wire_id(r.read_u8()?)?;
        let dlen = hash_suite.digest_len();

        let epoch_id = r.read_u64()?;
        let leaf_index = r.read_u64()?;
        let proof_tree_size = r.read_u64()?;
        let issued_at_unix = r.read_u64()?;
        let not_before_unix = r.read_u64()?;
        let expires_at_unix = r.read_u64()?;

        let authority_id = r.read_clean_utf8(MAX_CLAIM_STRING_BYTES)?;
        let subject = r.read_clean_utf8(MAX_CLAIM_STRING_BYTES)?;
        let role = r.read_clean_utf8(MAX_CLAIM_STRING_BYTES)?;
        let scope = r.read_clean_utf8(MAX_CLAIM_STRING_BYTES)?;

        let pop_key_commitment = if (flags & FLAG_HAS_POP_BINDING) != 0 {
            let slice = r.read_exact(32)?;
            let mut arr = [0u8; 32];
            arr.copy_from_slice(slice);
            Some(arr)
        } else {
            None
        };

        let nonce_slice = r.read_exact(LEAF_BLINDING_NONCE_LEN)?;
        let mut blinding_nonce = [0u8; LEAF_BLINDING_NONCE_LEN];
        blinding_nonce.copy_from_slice(nonce_slice);

        let proof_count = usize::from(r.read_u8()?);
        if proof_count > MAX_PROOF_NODES {
            return Err(ShiftLeafError::CapacityExceeded(
                "wire proof_count exceeds MAX_PROOF_NODES",
            ));
        }
        let required_proof_bytes = proof_count
            .checked_mul(dlen)
            .ok_or(ShiftLeafError::MalformedWireToken("proof byte size overflow"))?;
        if r.remaining() != required_proof_bytes {
            return Err(ShiftLeafError::MalformedWireToken(
                "wire remaining bytes do not match proof_count * digest_len",
            ));
        }

        let mut inclusion_proof = Vec::with_capacity(proof_count);
        for _ in 0..proof_count {
            inclusion_proof.push(r.read_exact(dlen)?.to_vec());
        }
        r.ensure_exhausted()?;

        let tok = Self {
            hash_suite,
            claims: LeafClaims {
                authority_id,
                subject,
                role,
                scope,
                epoch_id,
                leaf_index,
                issued_at_unix,
                not_before_unix,
                expires_at_unix,
                pop_key_commitment,
            },
            proof_tree_size,
            blinding_nonce,
            inclusion_proof,
        };
        tok.validate_structure()?;
        Ok(tok)
    }

    /// @notice Encodes the token as an unpadded URL-safe Base64 string guaranteed to fit inside an RFC 6265 `4,096 B` `HttpOnly` cookie.
    pub fn to_cookie_value(&self) -> Result<String, ShiftLeafError> {
        let wire = self.to_wire_bytes()?;
        let b64 = encode_base64url(&wire);
        if b64.len() > MAX_COOKIE_TOKEN_CHARS {
            return Err(ShiftLeafError::CapacityExceeded(
                "encoded cookie exceeds RFC 6265 4KB safety budget",
            ));
        }
        Ok(b64)
    }

    /// @notice Decodes an unpadded Base64url cookie value back into a validated `ShiftLeafToken`.
    pub fn from_cookie_value(cookie_val: &str) -> Result<Self, ShiftLeafError> {
        let trimmed = cookie_val.trim();
        if trimmed.is_empty() {
            return Err(ShiftLeafError::MalformedWireToken("empty cookie token"));
        }
        if trimmed.len() > MAX_COOKIE_TOKEN_CHARS {
            return Err(ShiftLeafError::CapacityExceeded(
                "cookie token exceeds MAX_COOKIE_TOKEN_CHARS",
            ));
        }
        let wire = decode_base64url(trimmed)
            .map_err(|_| ShiftLeafError::MalformedWireToken("invalid base64url cookie encoding"))?;
        Self::from_wire_bytes(&wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sth::build_cat5_hybrid_engine;

    /// @notice Verifies `SLT1` wire and cookie roundtrip, `< 1 KB` size for `1,024`-leaf proofs, and strict reserved-flag/trailing-byte rejection.
    #[test]
    fn slt1_cookie_roundtrip_and_sub_kilobyte_budget() {
        let engine = build_cat5_hybrid_engine().expect("engine");
        let mut client_sks = SigningKeySet::new();
        let _ = client_sks.generate_and_set_primary(&engine).expect("keygen");
        let commit =
            compute_pop_key_commitment(&client_sks.export_public_trust_bundle()).expect("commit");

        let tok = ShiftLeafToken {
            hash_suite: HashSuite::Sha256,
            claims: LeafClaims {
                authority_id: "auth.quantumnode.internal".to_owned(),
                subject: "usr_9948102".to_owned(),
                role: "customer".to_owned(),
                scope: "payments:read payments:create".to_owned(),
                epoch_id: 2026122801,
                leaf_index: 511,
                issued_at_unix: 1_900_000_000,
                not_before_unix: 1_900_000_000,
                expires_at_unix: 1_900_003_600,
                pop_key_commitment: Some(commit),
            },
            proof_tree_size: 1_024,
            blinding_nonce: [0x33u8; 16],
            inclusion_proof: vec![vec![0xABu8; 32]; 10],
        };

        let cookie = tok.to_cookie_value().expect("cookie");
        assert!(
            cookie.len() < 760,
            "1,024-session PoP cookie was {} bytes (expected < 760 B)",
            cookie.len()
        );
        let parsed = ShiftLeafToken::from_cookie_value(&cookie).expect("parse");
        assert_eq!(parsed, tok);

        // Reserved flag bit must fail decoding
        let mut bad_wire = tok.to_wire_bytes().expect("wire");
        bad_wire[4] |= 0b1000_0000;
        assert!(ShiftLeafToken::from_wire_bytes(&bad_wire).is_err());

        // Trailing garbage byte must fail decoding
        let mut trailing = tok.to_wire_bytes().expect("wire");
        trailing.push(0x00);
        assert!(ShiftLeafToken::from_wire_bytes(&trailing).is_err());
    }

    /// @notice Verifies asymmetric `Ed25519 + ML-DSA-87` `ShiftLeafPopProof` requires zero client secrets on the verifier and rejects key substitution or HTTP tampering.
    #[test]
    fn asymmetric_pop_request_proof_detects_key_substitution_and_tampering() {
        let engine = build_cat5_hybrid_engine().expect("engine");
        let mut client_sks = SigningKeySet::new();
        let _ = client_sks.generate_and_set_primary(&engine).expect("client key");
        let commit =
            compute_pop_key_commitment(&client_sks.export_public_trust_bundle()).expect("commit");
        let ts = 1_900_000_100u64;

        let proof = ShiftLeafPopProof::sign_request(
            &engine,
            &client_sks,
            "auth.quantumnode.internal",
            42,
            7,
            ts,
            "POST",
            "/v1/transfer",
            br#"{"amount":100}"#,
        )
        .expect("sign pop");

        proof
            .verify_request(
                &engine,
                &commit,
                "auth.quantumnode.internal",
                42,
                7,
                "POST",
                "/v1/transfer",
                br#"{"amount":100}"#,
                ts + 2,
                10,
            )
            .expect("valid asymmetric pop");

        // Attacker with a DIFFERENT valid Ed25519 + ML-DSA-87 keypair fails commitment check!
        let mut attacker_sks = SigningKeySet::new();
        let _ = attacker_sks
            .generate_and_set_primary(&engine)
            .expect("attacker key");
        let forged_proof = ShiftLeafPopProof::sign_request(
            &engine,
            &attacker_sks,
            "auth.quantumnode.internal",
            42,
            7,
            ts,
            "POST",
            "/v1/transfer",
            br#"{"amount":100}"#,
        )
        .expect("sign forged");
        assert!(forged_proof
            .verify_request(
                &engine,
                &commit,
                "auth.quantumnode.internal",
                42,
                7,
                "POST",
                "/v1/transfer",
                br#"{"amount":100}"#,
                ts + 2,
                10,
            )
            .is_err());

        // Modified body fails
        assert!(proof
            .verify_request(
                &engine,
                &commit,
                "auth.quantumnode.internal",
                42,
                7,
                "POST",
                "/v1/transfer",
                br#"{"amount":999999}"#,
                ts + 2,
                10,
            )
            .is_err());

        // Wrong authority_id fails
        assert!(proof
            .verify_request(
                &engine,
                &commit,
                "other.quantumnode.internal",
                42,
                7,
                "POST",
                "/v1/transfer",
                br#"{"amount":100}"#,
                ts + 2,
                10,
            )
            .is_err());

        // Malformed HTTP method or path without leading '/' fails
        assert!(ShiftLeafPopProof::sign_request(
            &engine,
            &client_sks,
            "auth.quantumnode.internal",
            42,
            7,
            ts,
            "POST\r\n",
            "/v1/transfer",
            b"",
        )
        .is_err());
        assert!(ShiftLeafPopProof::sign_request(
            &engine,
            &client_sks,
            "auth.quantumnode.internal",
            42,
            7,
            ts,
            "POST",
            "v1/no-leading-slash",
            b"",
        )
        .is_err());

        // Deeply nested JSON bomb in client_trust_bundle_json is rejected by SHA-256 pre-check before JSON parsing
        let mut bomb_proof = proof.clone();
        bomb_proof.client_trust_bundle_json =
            format!("{}{}", "[".repeat(3_500), "]".repeat(3_500));
        assert_eq!(
            bomb_proof.verify_request(
                &engine,
                &commit,
                "auth.quantumnode.internal",
                42,
                7,
                "POST",
                "/v1/transfer",
                br#"{"amount":100}"#,
                ts + 2,
                10,
            ),
            Err(ShiftLeafError::PopVerificationFailed(
                "client public key does not match leaf pop_key_commitment"
            ))
        );
    }
}
