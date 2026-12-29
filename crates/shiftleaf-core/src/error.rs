//! @title ShiftLeaf Domain Error Taxonomy
//! @author QuantumNode-Labs
//! @notice Defines exhaustive, allocation-light error variants across Merkle verification, wire decoding, revocation, and post-quantum tree-head validation.
//! @dev Compiles under `#![forbid(unsafe_code)]` with deterministic `PartialEq` comparison for unit and differential testing.

use core::fmt;

/// @notice Exhaustive error taxonomy returned by ShiftLeaf cryptographic and wire operations.
/// @dev Avoids opaque string panics so every rejection path is explicitly testable and auditable.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShiftLeafError {
    /// @notice Caller supplied an out-of-range configuration or empty batch.
    InvalidParameter(&'static str),
    /// @notice Input or batch exceeded a hard protocol safety bound.
    CapacityExceeded(&'static str),
    /// @notice Binary wire frame or Base64url cookie was truncated, had trailing bytes, or failed structural parsing.
    MalformedWireToken(&'static str),
    /// @notice Wire magic or protocol version is unsupported.
    UnsupportedVersion,
    /// @notice Domain separator, issuer, or hash suite did not match the active verifier context.
    DomainViolation(&'static str),
    /// @notice RFC 6962 Merkle inclusion path failed constant-time root comparison or bit-routing checks.
    MerkleInclusionFailed(&'static str),
    /// @notice RFC 6962 Merkle consistency proof failed prefix monotonicity verification.
    MerkleConsistencyFailed(&'static str),
    /// @notice Token `expires_at_unix` (plus configured clock skew) has elapsed.
    TokenExpired,
    /// @notice Token `not_before_unix` or `issued_at_unix` lies unreasonably in the future.
    TokenNotYetValid,
    /// @notice Token `leaf_index` is marked revoked in the signed epoch revocation bitset.
    TokenRevoked,
    /// @notice Verifier has no pinned `SignedTreeHead` for the token's `epoch_id`.
    UnknownEpoch(u64),
    /// @notice `SignedTreeHead` failed hybrid `Ed25519 + ML-DSA-87` signature or revocation digest verification.
    UntrustedTreeHead(String),
    /// @notice An incoming `SignedTreeHead` attempted to shrink `tree_size` or regress `revocation_version`.
    RollbackDetected(&'static str),
    /// @notice Sender-constrained Proof-of-Possession (`PoP`) request tag failed constant-time verification.
    PopVerificationFailed(&'static str),
    /// @notice Underlying `CrypShift` policy engine returned a cryptographic error.
    CryptoPolicyFailure(String),
    /// @notice Operating system or WebAssembly CSPRNG failed to produce entropy.
    CsprngFailure,
    /// @notice JSON or file serialization failed.
    SerializationFailure(String),
}

impl fmt::Display for ShiftLeafError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidParameter(msg) => write!(f, "invalid parameter: {msg}"),
            Self::CapacityExceeded(msg) => write!(f, "capacity exceeded: {msg}"),
            Self::MalformedWireToken(msg) => write!(f, "malformed wire token: {msg}"),
            Self::UnsupportedVersion => write!(f, "unsupported protocol version"),
            Self::DomainViolation(msg) => write!(f, "domain violation: {msg}"),
            Self::MerkleInclusionFailed(msg) => write!(f, "merkle inclusion failed: {msg}"),
            Self::MerkleConsistencyFailed(msg) => write!(f, "merkle consistency failed: {msg}"),
            Self::TokenExpired => write!(f, "token expired"),
            Self::TokenNotYetValid => write!(f, "token not yet valid"),
            Self::TokenRevoked => write!(f, "token revoked in epoch bitset"),
            Self::UnknownEpoch(ep) => write!(f, "unknown epoch_id: {ep}"),
            Self::UntrustedTreeHead(msg) => write!(f, "untrusted signed tree head: {msg}"),
            Self::RollbackDetected(msg) => write!(f, "tree head rollback detected: {msg}"),
            Self::PopVerificationFailed(msg) => write!(f, "proof-of-possession failed: {msg}"),
            Self::CryptoPolicyFailure(msg) => write!(f, "crypshift policy failure: {msg}"),
            Self::CsprngFailure => write!(f, "csprng entropy failure"),
            Self::SerializationFailure(msg) => write!(f, "serialization failure: {msg}"),
        }
    }
}

impl std::error::Error for ShiftLeafError {}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies every `ShiftLeafError` variant formats deterministically without panicking.
    #[test]
    fn error_display_formatting_covers_all_variants() {
        let samples = [
            ShiftLeafError::InvalidParameter("empty"),
            ShiftLeafError::CapacityExceeded("limit"),
            ShiftLeafError::MalformedWireToken("truncated"),
            ShiftLeafError::UnsupportedVersion,
            ShiftLeafError::DomainViolation("suite"),
            ShiftLeafError::MerkleInclusionFailed("root"),
            ShiftLeafError::MerkleConsistencyFailed("prefix"),
            ShiftLeafError::TokenExpired,
            ShiftLeafError::TokenNotYetValid,
            ShiftLeafError::TokenRevoked,
            ShiftLeafError::UnknownEpoch(7),
            ShiftLeafError::UntrustedTreeHead("bad sig".to_owned()),
            ShiftLeafError::RollbackDetected("regressed"),
            ShiftLeafError::PopVerificationFailed("mac"),
            ShiftLeafError::CryptoPolicyFailure("policy".to_owned()),
            ShiftLeafError::CsprngFailure,
            ShiftLeafError::SerializationFailure("io".to_owned()),
        ];
        for err in samples {
            let text = err.to_string();
            assert!(!text.is_empty());
        }
    }
}

