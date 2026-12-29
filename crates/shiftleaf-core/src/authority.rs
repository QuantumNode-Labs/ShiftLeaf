//! @title ShiftLeaf Authority Issuer & Stateful Anti-Rollback Verifier
//! @author QuantumNode-Labs
//! @notice Provides high-throughput epoch batch issuance, transactional append-only epoch growth with RFC 6962 consistency proofs, irreversible 1-bit revocation updates, and microsecond stateless-DB verification.
//! @dev Separates heavy `Ed25519 + ML-DSA-87` lattice math (executed once per `SignedTreeHead`) from per-request token verification (`10..20` `SHA-256`/`SHA-384` hashes + `1-bit` bitset lookup).

use crate::bitset::RevocationBitset;
use crate::error::ShiftLeafError;
use crate::merkle::{
    hash_blinded_leaf, verify_consistency_proof, verify_inclusion_proof, HashSuite, MerkleTree,
    LEAF_BLINDING_NONCE_LEN, MAX_TREE_LEAVES,
};
use crate::sth::{build_cat5_hybrid_engine, validate_authority_id, SignedTreeHead};
use crate::token::{LeafClaims, ShiftLeafPopProof, ShiftLeafToken};
use crypshift_policy::{PolicyEngine, PublicTrustBundle, SigningKeySet};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use subtle::ConstantTimeEq;

/// @notice Hard ceiling on active managed epochs held in `ShiftLeafAuthority` RAM (`anti-DoS`).
pub const MAX_MANAGED_EPOCHS: usize = 1_024;

/// @notice Hard ceiling on active verified epochs cached in `ShiftLeafVerifier` RAM (`anti-DoS`).
pub const MAX_CACHED_EPOCHS: usize = 1_024;

/// @notice Maximum historical consistency-verified tree snapshots retained per epoch in `ShiftLeafVerifier` so pre-expansion browser cookies remain valid across `append_to_epoch`.
pub const MAX_SNAPSHOTS_PER_EPOCH: usize = 64;

/// @notice Input claim specification for issuing a single leaf inside an epoch batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClaimSpec {
    /// @notice Principal identifier (`1..=128` printable UTF-8 bytes).
    pub subject: String,
    /// @notice Role label (`1..=128` printable UTF-8 bytes).
    pub role: String,
    /// @notice Permission scope (`0..=128` printable UTF-8 bytes).
    pub scope: String,
    /// @notice Optional 32-byte `SHA-256` commitment to a client's hybrid `Ed25519 + ML-DSA-87` `PublicTrustBundle`.
    pub pop_key_commitment: Option<[u8; 32]>,
}

/// @notice Complete artifacts produced when minting or expanding an epoch.
#[derive(Clone, Debug)]
pub struct IssuedEpochBundle {
    /// @notice Post-quantum `Ed25519 + ML-DSA-87` signed checkpoint.
    pub sth: SignedTreeHead,
    /// @notice Canonical 1-bit revocation bitmap committed inside `sth`.
    pub revocation_bitset: RevocationBitset,
    /// @notice Sub-kilobyte `SLT1` tokens ready for `HttpOnly` cookie or `Authorization` delivery.
    pub tokens: Vec<ShiftLeafToken>,
}

/// @notice Internal mutable state of a managed epoch held by `ShiftLeafAuthority`.
struct ManagedEpoch {
    hash_suite: HashSuite,
    expires_at_unix: u64,
    revocation_version: u64,
    claims_list: Vec<LeafClaims>,
    nonces: Vec<[u8; LEAF_BLINDING_NONCE_LEN]>,
    leaf_hashes: Vec<Vec<u8>>,
    merkle_root: Vec<u8>,
    bitset: RevocationBitset,
    last_sth: SignedTreeHead,
}

/// @notice Post-Quantum Merkle Credential Authority backed by `CrypShift` (`Ed25519 + ML-DSA-87`).
pub struct ShiftLeafAuthority {
    authority_id: String,
    hash_suite: HashSuite,
    engine: PolicyEngine,
    signing_keyset: SigningKeySet,
    epochs: HashMap<u64, ManagedEpoch>,
}

impl ShiftLeafAuthority {
    /// @notice Creates a new `ShiftLeafAuthority` with an active `SigningKeySet`.
    /// @param authority_id Logical issuer identifier (`1..=128` printable non-whitespace ASCII).
    /// @param hash_suite Merkle tree hash suite (`Sha256` or `Sha384`).
    /// @param signing_keyset `CrypShift` signing keyset holding a primary `Ed25519 + ML-DSA-87` key.
    /// @return Initialized `ShiftLeafAuthority`.
    pub fn new(
        authority_id: &str,
        hash_suite: HashSuite,
        signing_keyset: SigningKeySet,
    ) -> Result<Self, ShiftLeafError> {
        validate_authority_id(authority_id)?;
        let engine = build_cat5_hybrid_engine()?;
        if signing_keyset.primary_key_id().is_none() {
            return Err(ShiftLeafError::InvalidParameter(
                "signing_keyset must contain an active primary key",
            ));
        }
        Ok(Self {
            authority_id: authority_id.to_owned(),
            hash_suite,
            engine,
            signing_keyset,
            epochs: HashMap::new(),
        })
    }

    /// @notice Exports the authority's `PublicTrustBundle` for distribution to verifiers.
    pub fn export_trust_bundle(&self) -> PublicTrustBundle {
        self.signing_keyset.export_public_trust_bundle()
    }

    /// @notice Returns a reference to the underlying `PolicyEngine`.
    pub const fn engine(&self) -> &PolicyEngine {
        &self.engine
    }

    /// @notice Returns the authority identifier string.
    pub fn authority_id(&self) -> &str {
        &self.authority_id
    }

    /// @notice Mints a new epoch batch of `1..=MAX_TREE_LEAVES` tokens with a single `Ed25519 + ML-DSA-87` signature.
    /// @param epoch_id Unique epoch identifier (must not already exist).
    /// @param specs Non-empty slice of `ClaimSpec` entries.
    /// @param now_unix Current UNIX timestamp in seconds.
    /// @param ttl_secs Token and epoch lifetime in seconds (`>= 1`).
    /// @return `IssuedEpochBundle` containing the signed `STH`, `RevocationBitset`, and all compact `ShiftLeafToken`s.
    pub fn issue_epoch_batch(
        &mut self,
        epoch_id: u64,
        specs: &[ClaimSpec],
        now_unix: u64,
        ttl_secs: u64,
    ) -> Result<IssuedEpochBundle, ShiftLeafError> {
        if self.epochs.contains_key(&epoch_id) {
            return Err(ShiftLeafError::InvalidParameter(
                "epoch_id already exists; use append_to_epoch or a fresh epoch_id",
            ));
        }
        if self.epochs.len() >= MAX_MANAGED_EPOCHS {
            self.epochs.retain(|_, ep| now_unix < ep.expires_at_unix);
            if self.epochs.len() >= MAX_MANAGED_EPOCHS {
                return Err(ShiftLeafError::CapacityExceeded(
                    "authority active epoch table reached MAX_MANAGED_EPOCHS",
                ));
            }
        }
        if specs.is_empty() {
            return Err(ShiftLeafError::InvalidParameter("specs batch cannot be empty"));
        }
        if specs.len() > MAX_TREE_LEAVES {
            return Err(ShiftLeafError::CapacityExceeded(
                "batch size exceeds MAX_TREE_LEAVES",
            ));
        }
        if ttl_secs == 0 {
            return Err(ShiftLeafError::InvalidParameter("ttl_secs must be >= 1"));
        }
        let expires_at_unix = now_unix
            .checked_add(ttl_secs)
            .ok_or(ShiftLeafError::InvalidParameter("timestamp + ttl overflow"))?;

        let count = specs.len();
        let mut claims_list = Vec::with_capacity(count);
        let mut nonces = Vec::with_capacity(count);
        let mut leaf_hashes = Vec::with_capacity(count);

        for (i, spec) in specs.iter().enumerate() {
            let mut nonce = [0u8; LEAF_BLINDING_NONCE_LEN];
            getrandom::getrandom(&mut nonce).map_err(|_| ShiftLeafError::CsprngFailure)?;

            let claims = LeafClaims {
                authority_id: self.authority_id.clone(),
                subject: spec.subject.clone(),
                role: spec.role.clone(),
                scope: spec.scope.clone(),
                epoch_id,
                leaf_index: i as u64,
                issued_at_unix: now_unix,
                not_before_unix: now_unix,
                expires_at_unix,
                pop_key_commitment: spec.pop_key_commitment,
            };
            let canonical = claims.to_canonical_bytes()?;
            let lh = hash_blinded_leaf(self.hash_suite, &nonce, &canonical)?;

            claims_list.push(claims);
            nonces.push(nonce);
            leaf_hashes.push(lh);
        }

        let tree = MerkleTree::build(self.hash_suite, leaf_hashes.clone())?;
        let tree_sz = tree.tree_size();
        let merkle_root = tree.root().to_vec();
        let bitset = RevocationBitset::new(tree_sz)?;
        let sth = SignedTreeHead::sign(
            &self.engine,
            &self.signing_keyset,
            self.hash_suite,
            &self.authority_id,
            epoch_id,
            tree_sz,
            &merkle_root,
            &bitset,
            0,
            now_unix,
            expires_at_unix,
        )?;

        let mut tokens = Vec::with_capacity(count);
        for i in 0..count {
            let proof = tree.inclusion_proof(i as u64)?;
            let claims = claims_list
                .get(i)
                .ok_or(ShiftLeafError::InvalidParameter("claims index"))?
                .clone();
            let blinding_nonce = *nonces
                .get(i)
                .ok_or(ShiftLeafError::InvalidParameter("nonce index"))?;
            tokens.push(ShiftLeafToken {
                hash_suite: self.hash_suite,
                claims,
                proof_tree_size: tree_sz,
                blinding_nonce,
                inclusion_proof: proof,
            });
        }

        self.epochs.insert(
            epoch_id,
            ManagedEpoch {
                hash_suite: self.hash_suite,
                expires_at_unix,
                revocation_version: 0,
                claims_list,
                nonces,
                leaf_hashes,
                merkle_root,
                bitset: bitset.clone(),
                last_sth: sth.clone(),
            },
        );

        Ok(IssuedEpochBundle {
            sth,
            revocation_bitset: bitset,
            tokens,
        })
    }

    /// @notice Transactionally appends new leaves to an existing epoch, producing an updated `SignedTreeHead`, an RFC 6962 consistency proof from the previous `tree_size`, and refreshed tokens.
    /// @dev Stages all candidate leaves locally before mutating `ManagedEpoch` so an invalid `ClaimSpec` never corrupts existing epoch state.
    /// @param epoch_id Target epoch identifier.
    /// @param new_specs Non-empty slice of additional `ClaimSpec` entries.
    /// @param now_unix Current UNIX timestamp in seconds (`< epoch.expires_at_unix`).
    /// @return `(IssuedEpochBundle, consistency_proof_from_old_size)`.
    pub fn append_to_epoch(
        &mut self,
        epoch_id: u64,
        new_specs: &[ClaimSpec],
        now_unix: u64,
    ) -> Result<(IssuedEpochBundle, Vec<Vec<u8>>), ShiftLeafError> {
        if new_specs.is_empty() {
            return Err(ShiftLeafError::InvalidParameter("new_specs cannot be empty"));
        }
        let ep = self
            .epochs
            .get_mut(&epoch_id)
            .ok_or(ShiftLeafError::UnknownEpoch(epoch_id))?;

        let old_size = ep.leaf_hashes.len();
        let total_size = old_size
            .checked_add(new_specs.len())
            .ok_or(ShiftLeafError::CapacityExceeded("epoch size overflow"))?;
        if total_size > MAX_TREE_LEAVES {
            return Err(ShiftLeafError::CapacityExceeded(
                "expanded epoch exceeds MAX_TREE_LEAVES",
            ));
        }
        let next_iat = now_unix.max(ep.last_sth.issued_at_unix);
        if next_iat >= ep.expires_at_unix {
            return Err(ShiftLeafError::TokenExpired);
        }
        let next_rver = ep
            .revocation_version
            .checked_add(1)
            .ok_or(ShiftLeafError::CapacityExceeded("revocation_version overflow"))?;

        // Stage candidate leaves without mutating `ep` until validation + signing succeed!
        let mut staged_claims = Vec::with_capacity(new_specs.len());
        let mut staged_nonces = Vec::with_capacity(new_specs.len());
        let mut combined_hashes = Vec::with_capacity(total_size);
        combined_hashes.extend_from_slice(&ep.leaf_hashes);

        for (offset, spec) in new_specs.iter().enumerate() {
            let idx = (old_size + offset) as u64;
            let mut nonce = [0u8; LEAF_BLINDING_NONCE_LEN];
            getrandom::getrandom(&mut nonce).map_err(|_| ShiftLeafError::CsprngFailure)?;
            let claims = LeafClaims {
                authority_id: self.authority_id.clone(),
                subject: spec.subject.clone(),
                role: spec.role.clone(),
                scope: spec.scope.clone(),
                epoch_id,
                leaf_index: idx,
                issued_at_unix: next_iat,
                not_before_unix: next_iat,
                expires_at_unix: ep.expires_at_unix,
                pop_key_commitment: spec.pop_key_commitment,
            };
            let canonical = claims.to_canonical_bytes()?;
            let lh = hash_blinded_leaf(ep.hash_suite, &nonce, &canonical)?;
            staged_claims.push(claims);
            staged_nonces.push(nonce);
            combined_hashes.push(lh);
        }

        let tree = MerkleTree::build(ep.hash_suite, combined_hashes.clone())?;
        let tree_sz = tree.tree_size();
        let new_root = tree.root().to_vec();
        let consistency_proof = tree.consistency_proof(old_size as u64)?;

        let mut next_bitset = ep.bitset.clone();
        next_bitset.extend_to(tree_sz)?;

        let sth = SignedTreeHead::sign(
            &self.engine,
            &self.signing_keyset,
            ep.hash_suite,
            &self.authority_id,
            epoch_id,
            tree_sz,
            &new_root,
            &next_bitset,
            next_rver,
            next_iat,
            ep.expires_at_unix,
        )?;

        // Commit transactionally to `ep` now that all validation and signing succeeded
        ep.claims_list.extend(staged_claims);
        ep.nonces.extend(staged_nonces);
        ep.leaf_hashes = combined_hashes;
        ep.merkle_root = new_root;
        ep.bitset = next_bitset.clone();
        ep.revocation_version = next_rver;
        ep.last_sth = sth.clone();

        let mut tokens = Vec::with_capacity(total_size);
        for i in 0..total_size {
            let proof = tree.inclusion_proof(i as u64)?;
            let claims = ep
                .claims_list
                .get(i)
                .ok_or(ShiftLeafError::InvalidParameter("claims index"))?
                .clone();
            let blinding_nonce = *ep
                .nonces
                .get(i)
                .ok_or(ShiftLeafError::InvalidParameter("nonce index"))?;
            tokens.push(ShiftLeafToken {
                hash_suite: ep.hash_suite,
                claims,
                proof_tree_size: tree_sz,
                blinding_nonce,
                inclusion_proof: proof,
            });
        }

        Ok((
            IssuedEpochBundle {
                sth,
                revocation_bitset: next_bitset,
                tokens,
            },
            consistency_proof,
        ))
    }

    /// @notice Transactionally revokes `leaf_index` in `O(1)` (`1 bit`), bumps `revocation_version`, and signs an updated `SignedTreeHead` without rebuilding the Merkle tree.
    /// @param epoch_id Target epoch identifier.
    /// @param leaf_index Zero-based index of the leaf to revoke.
    /// @param now_unix Current UNIX timestamp in seconds.
    /// @return `(Updated SignedTreeHead, Updated RevocationBitset)`.
    pub fn revoke_leaf(
        &mut self,
        epoch_id: u64,
        leaf_index: u64,
        now_unix: u64,
    ) -> Result<(SignedTreeHead, RevocationBitset), ShiftLeafError> {
        let ep = self
            .epochs
            .get_mut(&epoch_id)
            .ok_or(ShiftLeafError::UnknownEpoch(epoch_id))?;
        let next_iat = now_unix.max(ep.last_sth.issued_at_unix);
        if next_iat >= ep.expires_at_unix {
            return Err(ShiftLeafError::TokenExpired);
        }
        let next_rver = ep
            .revocation_version
            .checked_add(1)
            .ok_or(ShiftLeafError::CapacityExceeded("revocation_version overflow"))?;

        let mut next_bitset = ep.bitset.clone();
        next_bitset.revoke(leaf_index)?;

        let sth = SignedTreeHead::sign(
            &self.engine,
            &self.signing_keyset,
            ep.hash_suite,
            &self.authority_id,
            epoch_id,
            next_bitset.tree_size(),
            &ep.merkle_root,
            &next_bitset,
            next_rver,
            next_iat,
            ep.expires_at_unix,
        )?;

        ep.bitset = next_bitset.clone();
        ep.revocation_version = next_rver;
        ep.last_sth = sth.clone();
        Ok((sth, next_bitset))
    }

    /// @notice Retrieves the latest `(SignedTreeHead, RevocationBitset)` for `epoch_id`.
    pub fn get_epoch_checkpoint(
        &self,
        epoch_id: u64,
    ) -> Result<(SignedTreeHead, RevocationBitset), ShiftLeafError> {
        let ep = self
            .epochs
            .get(&epoch_id)
            .ok_or(ShiftLeafError::UnknownEpoch(epoch_id))?;
        Ok((ep.last_sth.clone(), ep.bitset.clone()))
    }
}

/// @notice Verified in-memory epoch state cached by `ShiftLeafVerifier` (`32/48 B` snapshot roots + `1-bit/token` monotonic bitset).
#[derive(Clone, Debug)]
struct CachedEpoch {
    hash_suite: HashSuite,
    latest_tree_size: u64,
    revocation_version: u64,
    latest_issued_at_unix: u64,
    expires_at_unix: u64,
    latest_root: Vec<u8>,
    verified_roots: BTreeMap<u64, Vec<u8>>,
    latest_bitset: RevocationBitset,
}

/// @notice Microsecond stateless-DB verifier pinning an authority `PublicTrustBundle` and consistency-verified `SignedTreeHead` snapshot roots.
pub struct ShiftLeafVerifier {
    expected_authority_id: String,
    clock_skew_secs: u64,
    engine: PolicyEngine,
    trust_bundle: PublicTrustBundle,
    epochs: HashMap<u64, CachedEpoch>,
}

impl ShiftLeafVerifier {
    /// @notice Initializes a `ShiftLeafVerifier` pinned to `expected_authority_id` and `trust_bundle`.
    pub fn new(
        expected_authority_id: &str,
        trust_bundle: PublicTrustBundle,
        clock_skew_secs: u64,
    ) -> Result<Self, ShiftLeafError> {
        validate_authority_id(expected_authority_id)?;
        let engine = build_cat5_hybrid_engine()?;
        Ok(Self {
            expected_authority_id: expected_authority_id.to_owned(),
            clock_skew_secs,
            engine,
            trust_bundle,
            epochs: HashMap::new(),
        })
    }

    /// @notice Hot-reloads the `PublicTrustBundle` without clearing active verified epoch roots.
    pub fn reload_trust_bundle(&mut self, new_bundle: PublicTrustBundle) {
        self.trust_bundle = new_bundle;
    }

    /// @notice Verifies an incoming `SignedTreeHead` (`Ed25519 + ML-DSA-87`), enforces anti-rollback, irreversible revocation monotonicity, and RFC 6962 append-only consistency, and retains up to `MAX_SNAPSHOTS_PER_EPOCH` verified roots so pre-expansion browser cookies continue verifying seamlessly.
    /// @param sth Incoming `SignedTreeHead`.
    /// @param bitset Companion `RevocationBitset`.
    /// @param consistency_proof Optional RFC 6962 consistency proof required whenever `sth.tree_size > cached.latest_tree_size`.
    /// @param now_unix Current UNIX timestamp in seconds.
    /// @return `Ok(())` upon successful post-quantum and consistency verification.
    pub fn sync_tree_head(
        &mut self,
        sth: &SignedTreeHead,
        bitset: &RevocationBitset,
        consistency_proof: Option<&[Vec<u8>]>,
        now_unix: u64,
    ) -> Result<(), ShiftLeafError> {
        let new_root = sth.verify(
            &self.engine,
            &self.trust_bundle,
            &self.expected_authority_id,
            bitset,
            now_unix,
            self.clock_skew_secs,
        )?;

        let updated_entry = if let Some(existing) = self.epochs.get(&sth.epoch_id) {
            if sth.hash_suite != existing.hash_suite {
                return Err(ShiftLeafError::DomainViolation(
                    "epoch hash_suite cannot change after initialization",
                ));
            }
            if sth.expires_at_unix != existing.expires_at_unix {
                return Err(ShiftLeafError::DomainViolation(
                    "epoch expires_at_unix is immutable after initialization",
                ));
            }
            if sth.tree_size < existing.latest_tree_size {
                return Err(ShiftLeafError::RollbackDetected(
                    "incoming STH tree_size is smaller than cached tree_size",
                ));
            }
            if sth.revocation_version < existing.revocation_version {
                return Err(ShiftLeafError::RollbackDetected(
                    "incoming STH revocation_version regressed",
                ));
            }
            if sth.issued_at_unix < existing.latest_issued_at_unix {
                return Err(ShiftLeafError::RollbackDetected(
                    "incoming STH issued_at_unix regressed",
                ));
            }
            if !bitset.is_monotonic_superset_of(&existing.latest_bitset) {
                return Err(ShiftLeafError::RollbackDetected(
                    "revoked leaf bit cleared in incoming STH",
                ));
            }
            if sth.revocation_version == existing.revocation_version {
                let same_size = sth.tree_size == existing.latest_tree_size;
                let same_root = bool::from(new_root.ct_eq(&existing.latest_root));
                let same_bitset =
                    bool::from(bitset.as_bytes().ct_eq(existing.latest_bitset.as_bytes()));
                if !same_size || !same_root || !same_bitset {
                    return Err(ShiftLeafError::RollbackDetected(
                        "equivocating STH with identical revocation_version",
                    ));
                }
            }

            let empty_slice: &[Vec<u8>] = &[];
            let cproof = consistency_proof.unwrap_or(empty_slice);
            verify_consistency_proof(
                sth.hash_suite,
                existing.latest_tree_size,
                sth.tree_size,
                &existing.latest_root,
                &new_root,
                cproof,
            )?;

            let mut verified_roots = existing.verified_roots.clone();
            verified_roots.insert(sth.tree_size, new_root.clone());
            while verified_roots.len() > MAX_SNAPSHOTS_PER_EPOCH {
                let _ = verified_roots.pop_first();
            }

            CachedEpoch {
                hash_suite: sth.hash_suite,
                latest_tree_size: sth.tree_size,
                revocation_version: sth.revocation_version,
                latest_issued_at_unix: sth.issued_at_unix,
                expires_at_unix: sth.expires_at_unix,
                latest_root: new_root,
                verified_roots,
                latest_bitset: bitset.clone(),
            }
        } else {
            if let Some(cp) = consistency_proof {
                if !cp.is_empty() {
                    return Err(ShiftLeafError::MerkleConsistencyFailed(
                        "unexpected consistency proof on initial epoch sync",
                    ));
                }
            }
            // Prune expired epochs before enforcing MAX_CACHED_EPOCHS capacity
            self.epochs.retain(|_, ep| {
                u128::from(now_unix)
                    <= u128::from(ep.expires_at_unix) + u128::from(self.clock_skew_secs)
            });
            if self.epochs.len() >= MAX_CACHED_EPOCHS {
                return Err(ShiftLeafError::CapacityExceeded(
                    "verifier active epoch cache reached MAX_CACHED_EPOCHS",
                ));
            }

            let mut verified_roots = BTreeMap::new();
            verified_roots.insert(sth.tree_size, new_root.clone());
            CachedEpoch {
                hash_suite: sth.hash_suite,
                latest_tree_size: sth.tree_size,
                revocation_version: sth.revocation_version,
                latest_issued_at_unix: sth.issued_at_unix,
                expires_at_unix: sth.expires_at_unix,
                latest_root: new_root,
                verified_roots,
                latest_bitset: bitset.clone(),
            }
        };

        self.epochs.retain(|_, ep| {
            u128::from(now_unix) <= u128::from(ep.expires_at_unix) + u128::from(self.clock_skew_secs)
        });
        self.epochs.insert(sth.epoch_id, updated_entry);
        Ok(())
    }

    /// @notice Verifies a bearer `ShiftLeafToken` in microseconds (`O(log N)` hashes + `O(1)` bitset check, zero lattice math).
    /// @dev Rejects tokens carrying a `pop_key_commitment` unless verified via `verify_token_with_pop` (preventing downgrade of sender-constrained tokens to bearer cookies!).
    /// @param token Parsed `ShiftLeafToken`.
    /// @param now_unix Current UNIX timestamp in seconds.
    /// @return Verified `&LeafClaims` reference.
    pub fn verify_bearer_token<'a>(
        &self,
        token: &'a ShiftLeafToken,
        now_unix: u64,
    ) -> Result<&'a LeafClaims, ShiftLeafError> {
        if token.claims.pop_key_commitment.is_some() {
            return Err(ShiftLeafError::PopVerificationFailed(
                "sender-constrained PoP token requires ShiftLeafPopProof",
            ));
        }
        self.verify_core(token, now_unix)
    }

    /// @notice Verifies a Base64url cookie string directly as a bearer `ShiftLeafToken`.
    pub fn verify_bearer_cookie(
        &self,
        cookie_val: &str,
        now_unix: u64,
    ) -> Result<LeafClaims, ShiftLeafError> {
        let tok = ShiftLeafToken::from_cookie_value(cookie_val)?;
        let _ = self.verify_bearer_token(&tok, now_unix)?;
        Ok(tok.claims)
    }

    /// @notice Verifies a sender-constrained `ShiftLeafToken` together with its asymmetric `Ed25519 + ML-DSA-87` `ShiftLeafPopProof` using zero client secrets on the verifier.
    #[allow(clippy::too_many_arguments)]
    pub fn verify_token_with_pop<'a>(
        &self,
        token: &'a ShiftLeafToken,
        pop_proof: &ShiftLeafPopProof,
        http_method: &str,
        http_path: &str,
        body_bytes: &[u8],
        now_unix: u64,
    ) -> Result<&'a LeafClaims, ShiftLeafError> {
        let commit = token.claims.pop_key_commitment.as_ref().ok_or(
            ShiftLeafError::PopVerificationFailed("token has no pop_key_commitment"),
        )?;
        let claims = self.verify_core(token, now_unix)?;
        pop_proof.verify_request(
            &self.engine,
            commit,
            &claims.authority_id,
            claims.epoch_id,
            claims.leaf_index,
            http_method,
            http_path,
            body_bytes,
            now_unix,
            self.clock_skew_secs,
        )?;
        Ok(claims)
    }

    /// @notice Verifies a Base64url cookie string together with an asymmetric `Ed25519 + ML-DSA-87` `ShiftLeafPopProof`.
    pub fn verify_cookie_with_pop(
        &self,
        cookie_val: &str,
        pop_proof: &ShiftLeafPopProof,
        http_method: &str,
        http_path: &str,
        body_bytes: &[u8],
        now_unix: u64,
    ) -> Result<LeafClaims, ShiftLeafError> {
        let tok = ShiftLeafToken::from_cookie_value(cookie_val)?;
        let _ = self.verify_token_with_pop(
            &tok,
            pop_proof,
            http_method,
            http_path,
            body_bytes,
            now_unix,
        )?;
        Ok(tok.claims)
    }

    fn verify_core<'a>(
        &self,
        token: &'a ShiftLeafToken,
        now_unix: u64,
    ) -> Result<&'a LeafClaims, ShiftLeafError> {
        token.validate_structure()?;
        if token.claims.authority_id != self.expected_authority_id {
            return Err(ShiftLeafError::DomainViolation(
                "token authority_id does not match verifier expected_authority_id",
            ));
        }
        let cached = self
            .epochs
            .get(&token.claims.epoch_id)
            .ok_or(ShiftLeafError::UnknownEpoch(token.claims.epoch_id))?;

        if token.hash_suite != cached.hash_suite {
            return Err(ShiftLeafError::DomainViolation(
                "token hash_suite does not match pinned epoch STH",
            ));
        }

        // Temporal checks against both token claims and epoch STH ceiling
        let effective_exp = token.claims.expires_at_unix.min(cached.expires_at_unix);
        if u128::from(token.claims.not_before_unix)
            > u128::from(now_unix) + u128::from(self.clock_skew_secs)
            || u128::from(token.claims.issued_at_unix)
                > u128::from(now_unix) + u128::from(self.clock_skew_secs)
        {
            return Err(ShiftLeafError::TokenNotYetValid);
        }
        if u128::from(now_unix) > u128::from(effective_exp) + u128::from(self.clock_skew_secs) {
            return Err(ShiftLeafError::TokenExpired);
        }

        if token.proof_tree_size > cached.latest_tree_size
            || token.claims.leaf_index >= cached.latest_tree_size
        {
            return Err(ShiftLeafError::MerkleInclusionFailed(
                "token proof_tree_size or leaf_index exceeds pinned STH tree_size",
            ));
        }

        // O(1) 1-bit revocation check against the NEWEST epoch bitset BEFORE hashing!
        if cached.latest_bitset.is_revoked(token.claims.leaf_index)? {
            return Err(ShiftLeafError::TokenRevoked);
        }

        let snapshot_root = cached
            .verified_roots
            .get(&token.proof_tree_size)
            .ok_or(ShiftLeafError::MerkleInclusionFailed(
                "token proof_tree_size is not a verified STH snapshot",
            ))?;

        let leaf_hash = token.compute_leaf_hash()?;
        verify_inclusion_proof(
            cached.hash_suite,
            token.claims.leaf_index,
            token.proof_tree_size,
            &leaf_hash,
            &token.inclusion_proof,
            snapshot_root,
        )?;

        Ok(&token.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies full lifecycle: batch minting, pre-expansion browser cookie continuity after `append_to_epoch`, 1-bit revocation across old and new snapshots, and anti-rollback rejection.
    #[test]
    fn full_authority_and_verifier_lifecycle_with_pre_expansion_cookie_continuity() {
        let engine = build_cat5_hybrid_engine().expect("engine");
        let mut sks = SigningKeySet::new();
        let _ = sks.generate_and_set_primary(&engine).expect("keygen");

        let mut authority =
            ShiftLeafAuthority::new("auth.quantumnode.co", HashSuite::Sha384, sks).expect("auth");
        let mut verifier =
            ShiftLeafVerifier::new("auth.quantumnode.co", authority.export_trust_bundle(), 10)
                .expect("verifier");

        let now = 1_900_000_000u64;
        let specs: Vec<ClaimSpec> = (0..12)
            .map(|i| ClaimSpec {
                subject: format!("user_{i}"),
                role: "member".to_owned(),
                scope: "vault:read".to_owned(),
                pop_key_commitment: None,
            })
            .collect();

        let bundle1 = authority
            .issue_epoch_batch(100, &specs, now, 3600)
            .expect("issue 12");
        verifier
            .sync_tree_head(&bundle1.sth, &bundle1.revocation_bitset, None, now)
            .expect("sync 1");

        // Save original browser cookies minted at `proof_tree_size = 12`
        let original_cookie_0 = bundle1.tokens[0].to_cookie_value().expect("cookie 0");
        let original_cookie_4 = bundle1.tokens[4].to_cookie_value().expect("cookie 4");

        for tok in &bundle1.tokens {
            let cookie = tok.to_cookie_value().expect("cookie");
            assert!(cookie.len() < 960);
            let claims = verifier
                .verify_bearer_cookie(&cookie, now + 5)
                .expect("verify cookie");
            assert_eq!(claims.subject, tok.claims.subject);
        }

        // Regression test: failed `append_to_epoch` (invalid control char in 2nd spec) must leave authority uncorrupted!
        let bad_specs = vec![
            ClaimSpec {
                subject: "valid_12".to_owned(),
                role: "auditor".to_owned(),
                scope: "vault:audit".to_owned(),
                pop_key_commitment: None,
            },
            ClaimSpec {
                subject: "bad\0spec".to_owned(),
                role: "auditor".to_owned(),
                scope: "vault:audit".to_owned(),
                pop_key_commitment: None,
            },
        ];
        assert!(authority.append_to_epoch(100, &bad_specs, now + 8).is_err());
        let (chk_sth, chk_bs) = authority.get_epoch_checkpoint(100).expect("chk");
        assert_eq!(chk_sth.tree_size, 12);
        assert_eq!(chk_bs.tree_size(), 12);

        // Append 7 valid users -> requires valid RFC 6962 consistency proof!
        let more_specs: Vec<ClaimSpec> = (12..19)
            .map(|i| ClaimSpec {
                subject: format!("user_{i}"),
                role: "auditor".to_owned(),
                scope: "vault:audit".to_owned(),
                pop_key_commitment: None,
            })
            .collect();
        let (bundle2, cproof) = authority
            .append_to_epoch(100, &more_specs, now + 10)
            .expect("append");

        assert!(verifier
            .sync_tree_head(&bundle2.sth, &bundle2.revocation_bitset, None, now + 10)
            .is_err());

        verifier
            .sync_tree_head(
                &bundle2.sth,
                &bundle2.revocation_bitset,
                Some(&cproof),
                now + 10,
            )
            .expect("sync 2");

        // Regression test: User #0's and User #4's ORIGINAL pre-expansion browser cookies (`proof_tree_size = 12`) STILL verify seamlessly at `tree_size = 19`!
        assert_eq!(
            verifier
                .verify_bearer_cookie(&original_cookie_0, now + 11)
                .expect("pre-expansion cookie 0 valid")
                .subject,
            "user_0"
        );
        assert_eq!(
            verifier
                .verify_bearer_cookie(&original_cookie_4, now + 11)
                .expect("pre-expansion cookie 4 valid")
                .subject,
            "user_4"
        );

        // Attempting to roll back to old STH (`bundle1.sth`) must be rejected!
        assert_eq!(
            verifier.sync_tree_head(&bundle1.sth, &bundle1.revocation_bitset, None, now + 12),
            Err(ShiftLeafError::RollbackDetected(
                "incoming STH tree_size is smaller than cached tree_size"
            ))
        );

        // Revoke leaf #4 -> BOTH the old `proof_tree_size = 12` cookie AND the new `proof_tree_size = 19` token for leaf #4 are immediately rejected!
        let (rev_sth, rev_bs) = authority.revoke_leaf(100, 4, now + 15).expect("revoke 4");
        verifier
            .sync_tree_head(&rev_sth, &rev_bs, None, now + 15)
            .expect("sync rev");

        assert_eq!(
            verifier.verify_bearer_cookie(&original_cookie_4, now + 16),
            Err(ShiftLeafError::TokenRevoked)
        );
        assert_eq!(
            verifier.verify_bearer_token(&bundle2.tokens[4], now + 16),
            Err(ShiftLeafError::TokenRevoked)
        );
        assert!(verifier
            .verify_bearer_cookie(&original_cookie_0, now + 16)
            .is_ok());
        assert!(verifier
            .verify_bearer_token(&bundle2.tokens[18], now + 16)
            .is_ok());
    }

    /// @notice Verifies that a compromised authority key cannot un-revoke (`1 -> 0`) a previously revoked leaf even if it bumps `revocation_version`.
    #[test]
    fn compromised_authority_cannot_unrevoke_leaf_bit() {
        let engine = build_cat5_hybrid_engine().expect("engine");
        let mut sks = SigningKeySet::new();
        let _ = sks.generate_and_set_primary(&engine).expect("keygen");
        let tb = sks.export_public_trust_bundle();

        let now = 1_900_000_000u64;
        let root = [0x33u8; 32];
        let mut bs_revoked = RevocationBitset::new(8).expect("bs");
        bs_revoked.revoke(2).expect("rev 2");

        let sth1 = SignedTreeHead::sign(
            &engine,
            &sks,
            HashSuite::Sha256,
            "auth.quantumnode.co",
            55,
            8,
            &root,
            &bs_revoked,
            1,
            now,
            now + 3600,
        )
        .expect("sth1");

        let mut verifier =
            ShiftLeafVerifier::new("auth.quantumnode.co", tb, 5).expect("verifier");
        verifier
            .sync_tree_head(&sth1, &bs_revoked, None, now)
            .expect("sync 1");

        // Compromised authority signs a higher revocation_version (2) with bit #2 cleared back to 0!
        let bs_cleared = RevocationBitset::new(8).expect("cleared");
        let sth_unrevoked = SignedTreeHead::sign(
            &engine,
            &sks,
            HashSuite::Sha256,
            "auth.quantumnode.co",
            55,
            8,
            &root,
            &bs_cleared,
            2,
            now + 5,
            now + 3600,
        )
        .expect("forged unrevoke sth");

        assert_eq!(
            verifier.sync_tree_head(&sth_unrevoked, &bs_cleared, None, now + 5),
            Err(ShiftLeafError::RollbackDetected(
                "revoked leaf bit cleared in incoming STH"
            ))
        );

        // Regression test: incoming STH with higher revocation_version (2) and valid superset bitset,
        // but regressed issued_at_unix (now - 1 < now) MUST also be rejected!
        let sth_time_regressed = SignedTreeHead::sign(
            &engine,
            &sks,
            HashSuite::Sha256,
            "auth.quantumnode.co",
            55,
            8,
            &root,
            &bs_revoked,
            2,
            now - 1,
            now + 3600,
        )
        .expect("forged time-regressed sth");
        assert_eq!(
            verifier.sync_tree_head(&sth_time_regressed, &bs_revoked, None, now),
            Err(ShiftLeafError::RollbackDetected(
                "incoming STH issued_at_unix regressed"
            ))
        );
    }
}
