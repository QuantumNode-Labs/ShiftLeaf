//! @title RFC 6962 Post-Quantum Binary Merkle Tree Engine
//! @author QuantumNode-Labs
//! @notice Implements domain-separated binary Merkle trees (`SHA-256` and `SHA-384`), blinded leaf hashing, `O(log N)` inclusion proofs, and append-only consistency proofs.
//! @dev Follows RFC 6962 Section 2.1 canonical left-heavy binary splitting (never duplicating odd leaves, eliminating `CVE-2012-2459` malleability) and iterative bit-routed proof verification.
//! @custom:security Enforces `0x00` leaf and `0x01` interior node domain prefixes, suite-ID binding, 16-byte CSPRNG leaf blinding nonces, and `subtle::ConstantTimeEq` root comparisons.

use crate::error::ShiftLeafError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use subtle::ConstantTimeEq;

/// @notice Hard ceiling on leaves per epoch (`1,048,576` leaves, maximum proof depth `20`).
pub const MAX_TREE_LEAVES: usize = 1 << 20;

/// @notice Maximum allowed Merkle proof path length (`20` levels for `MAX_TREE_LEAVES`, plus safety margin `4`).
pub const MAX_PROOF_NODES: usize = 24;

/// @notice Byte length of the per-leaf CSPRNG privacy blinding nonce (`128 bits`).
pub const LEAF_BLINDING_NONCE_LEN: usize = 16;

const LEAF_DOMAIN_PREFIX: u8 = 0x00;
const NODE_DOMAIN_PREFIX: u8 = 0x01;

/// @notice Cryptographic hash function governing a ShiftLeaf Merkle tree and its proofs.
/// @dev `Sha256` (`32 B` digests) offers `128-bit` quantum preimage resistance (Grover); `Sha384` (`48 B` digests) raises quantum collision resistance (`BHT`) to `>= 128-bit` (`192-bit` Grover preimage).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum HashSuite {
    /// @notice FIPS 180-4 `SHA-256` (`32-byte` digest, wire ID `0x01`).
    #[serde(rename = "sha-256")]
    Sha256,
    /// @notice FIPS 180-4 `SHA-384` (`48-byte` digest, wire ID `0x02`).
    #[serde(rename = "sha-384")]
    Sha384,
}

impl HashSuite {
    /// @notice Returns the 1-byte wire identifier bound into every leaf, interior node, and `SLT1` header.
    /// @return `0x01` for `Sha256`, `0x02` for `Sha384`.
    pub const fn wire_id(self) -> u8 {
        match self {
            Self::Sha256 => 0x01,
            Self::Sha384 => 0x02,
        }
    }

    /// @notice Parses a 1-byte wire identifier into a `HashSuite`.
    /// @param id Wire identifier byte.
    /// @return `Ok(HashSuite)` or `ShiftLeafError::DomainViolation`.
    pub const fn from_wire_id(id: u8) -> Result<Self, ShiftLeafError> {
        match id {
            0x01 => Ok(Self::Sha256),
            0x02 => Ok(Self::Sha384),
            _ => Err(ShiftLeafError::DomainViolation("unknown hash suite wire id")),
        }
    }

    /// @notice Returns the exact digest output length in bytes (`32` or `48`).
    /// @return Digest byte length.
    pub const fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    /// @notice Computes a raw unprefixed digest over `data` under this suite.
    /// @param data Input bytes.
    /// @return Digest byte vector of length `self.digest_len()`.
    pub fn digest(self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => Sha256::digest(data).to_vec(),
            Self::Sha384 => Sha384::digest(data).to_vec(),
        }
    }
}

/// @notice Computes a domain-separated, suite-bound, blinded RFC 6962 leaf digest.
/// @dev Formula: `H(0x00 || suite_wire_id || blinding_nonce_16B || u32_be(len) || canonical_payload)`.
/// @param suite Active `HashSuite`.
/// @param blinding_nonce 16-byte random nonce preventing sibling-claim brute-force enumeration.
/// @param canonical_payload Canonical length-prefixed serialized leaf claims.
/// @return Leaf digest bytes (`32` or `48` bytes).
pub fn hash_blinded_leaf(
    suite: HashSuite,
    blinding_nonce: &[u8; LEAF_BLINDING_NONCE_LEN],
    canonical_payload: &[u8],
) -> Result<Vec<u8>, ShiftLeafError> {
    let len_u32 = u32::try_from(canonical_payload.len())
        .map_err(|_| ShiftLeafError::CapacityExceeded("leaf payload exceeds u32::MAX"))?;
    match suite {
        HashSuite::Sha256 => {
            let mut h = Sha256::new();
            h.update([LEAF_DOMAIN_PREFIX, suite.wire_id()]);
            h.update(blinding_nonce);
            h.update(len_u32.to_be_bytes());
            h.update(canonical_payload);
            Ok(h.finalize().to_vec())
        }
        HashSuite::Sha384 => {
            let mut h = Sha384::new();
            h.update([LEAF_DOMAIN_PREFIX, suite.wire_id()]);
            h.update(blinding_nonce);
            h.update(len_u32.to_be_bytes());
            h.update(canonical_payload);
            Ok(h.finalize().to_vec())
        }
    }
}

/// @notice Computes a domain-separated RFC 6962 interior node digest over `(left, right)`.
/// @dev Formula: `H(0x01 || suite_wire_id || left || right)`. Both children must have exact `suite.digest_len()`.
/// @param suite Active `HashSuite`.
/// @param left Left child digest.
/// @param right Right child digest.
/// @return Interior node digest bytes.
pub fn hash_interior_node(
    suite: HashSuite,
    left: &[u8],
    right: &[u8],
) -> Result<Vec<u8>, ShiftLeafError> {
    let dlen = suite.digest_len();
    if left.len() != dlen || right.len() != dlen {
        return Err(ShiftLeafError::InvalidParameter(
            "interior node child length does not match hash suite",
        ));
    }
    match suite {
        HashSuite::Sha256 => {
            let mut h = Sha256::new();
            h.update([NODE_DOMAIN_PREFIX, suite.wire_id()]);
            h.update(left);
            h.update(right);
            Ok(h.finalize().to_vec())
        }
        HashSuite::Sha384 => {
            let mut h = Sha384::new();
            h.update([NODE_DOMAIN_PREFIX, suite.wire_id()]);
            h.update(left);
            h.update(right);
            Ok(h.finalize().to_vec())
        }
    }
}

/// @notice Returns the largest power of two strictly less than `n` (for `n >= 2`).
/// @dev Required by RFC 6962 Section 2.1 canonical tree splitting (`k < n <= 2k`).
/// @param n Subtree leaf count (`n >= 2`).
/// @return Largest power of two `< n`.
pub const fn largest_pow2_lt(n: usize) -> usize {
    if n <= 1 {
        return 0;
    }
    let prev = n - 1;
    let shift = (usize::BITS - 1) - prev.leading_zeros();
    1usize << shift
}

/// @notice Computes the canonical RFC 6962 Merkle Tree Hash (`MTH`) over a non-empty slice of pre-hashed leaves using an iterative power-of-two stack reducer.
/// @dev Zero recursion: uses a bounded `24`-slot subroot stack (`O(log N)` space, `O(N)` hashes) and produces bit-identical roots to the recursive RFC 6962 definition.
/// @param suite Active `HashSuite`.
/// @param leaves Non-empty slice of leaf digests (`1..=MAX_TREE_LEAVES`).
/// @return Root digest bytes (`32` or `48` bytes).
pub fn compute_merkle_root(suite: HashSuite, leaves: &[Vec<u8>]) -> Result<Vec<u8>, ShiftLeafError> {
    if leaves.is_empty() {
        return Err(ShiftLeafError::InvalidParameter(
            "merkle tree requires at least 1 leaf",
        ));
    }
    if leaves.len() > MAX_TREE_LEAVES {
        return Err(ShiftLeafError::CapacityExceeded(
            "leaf count exceeds MAX_TREE_LEAVES",
        ));
    }
    let dlen = suite.digest_len();

    // Stack of `(subtree_power_of_two_height, digest)` for completed dyadic blocks.
    let mut stack: Vec<(u32, Vec<u8>)> = Vec::with_capacity(22);

    for leaf in leaves {
        if leaf.len() != dlen {
            return Err(ShiftLeafError::InvalidParameter(
                "leaf digest length mismatch",
            ));
        }
        let mut cur_height = 0u32;
        let mut cur_hash = leaf.clone();

        while let Some(&(top_height, _)) = stack.last() {
            if top_height != cur_height {
                break;
            }
            let Some((_, left_hash)) = stack.pop() else {
                break;
            };
            cur_hash = hash_interior_node(suite, &left_hash, &cur_hash)?;
            cur_height = cur_height.saturating_add(1);
        }
        stack.push((cur_height, cur_hash));
    }

    // Fold remaining right-leaning dyadic subroots from right to left (exact RFC 6962 odd-tree fold).
    let Some((_, mut acc)) = stack.pop() else {
        return Err(ShiftLeafError::InvalidParameter("empty merkle stack"));
    };
    while let Some((_, left_hash)) = stack.pop() {
        acc = hash_interior_node(suite, &left_hash, &acc)?;
    }
    Ok(acc)
}

/// @notice Precomputed node inside a flat `2N - 1` canonical RFC 6962 arena (`0` duplicate subtree hashes during batch proof extraction).
#[derive(Clone, Debug)]
struct ArenaNode {
    hash: Vec<u8>,
    subtree_len: usize,
    children: Option<(usize, usize)>,
}

/// @notice Materialized `O(N)` arena-backed RFC 6962 append-only Merkle tree supporting `O(log N)` zero-rehash inclusion proofs and consistency proofs.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    suite: HashSuite,
    leaves: Vec<Vec<u8>>,
    arena: Vec<ArenaNode>,
    root_idx: usize,
}

impl MerkleTree {
    /// @notice Builds a validated `O(N)` arena-indexed `MerkleTree` from pre-hashed leaf digests (`N - 1` interior hashes total).
    /// @param suite Active `HashSuite`.
    /// @param leaves Vector of `1..=MAX_TREE_LEAVES` leaf digests.
    /// @return Constructed `MerkleTree`.
    pub fn build(suite: HashSuite, leaves: Vec<Vec<u8>>) -> Result<Self, ShiftLeafError> {
        if leaves.is_empty() {
            return Err(ShiftLeafError::InvalidParameter(
                "merkle tree requires at least 1 leaf",
            ));
        }
        if leaves.len() > MAX_TREE_LEAVES {
            return Err(ShiftLeafError::CapacityExceeded(
                "leaf count exceeds MAX_TREE_LEAVES",
            ));
        }
        let cap = leaves
            .len()
            .saturating_mul(2)
            .saturating_sub(1);
        let mut arena = Vec::with_capacity(cap);
        let root_idx = build_arena_subtree(suite, &leaves, &mut arena)?;
        Ok(Self {
            suite,
            leaves,
            arena,
            root_idx,
        })
    }

    /// @notice Returns the tree's `HashSuite`.
    pub const fn suite(&self) -> HashSuite {
        self.suite
    }

    /// @notice Returns the number of leaves in the tree (`>= 1`).
    pub fn tree_size(&self) -> u64 {
        self.leaves.len() as u64
    }

    /// @notice Returns the canonical root digest slice in `O(1)`.
    pub fn root(&self) -> &[u8] {
        self.arena
            .get(self.root_idx)
            .map_or(&[], |n| n.hash.as_slice())
    }

    /// @notice Extracts the RFC 6962 `PATH(leaf_index, D[0..n])` inclusion proof in `O(log N)` memory copies (`0` hashes recomputed).
    /// @param leaf_index Zero-based index of the target leaf (`0..tree_size`).
    /// @return Ordered vector of sibling digests (`0..=20` elements, bottom-up order).
    pub fn inclusion_proof(&self, leaf_index: u64) -> Result<Vec<Vec<u8>>, ShiftLeafError> {
        let idx = usize::try_from(leaf_index)
            .map_err(|_| ShiftLeafError::InvalidParameter("leaf_index overflow"))?;
        if idx >= self.leaves.len() {
            return Err(ShiftLeafError::InvalidParameter(
                "leaf_index out of bounds for tree_size",
            ));
        }

        let mut siblings_top_down: Vec<Vec<u8>> = Vec::with_capacity(20);
        let mut cur_idx = self.root_idx;
        let mut rel = idx;

        while let Some(node) = self.arena.get(cur_idx) {
            let Some((left_idx, right_idx)) = node.children else {
                break;
            };
            let k = largest_pow2_lt(node.subtree_len);
            if rel < k {
                let right_node = self
                    .arena
                    .get(right_idx)
                    .ok_or(ShiftLeafError::InvalidParameter("arena right child bounds"))?;
                siblings_top_down.push(right_node.hash.clone());
                cur_idx = left_idx;
            } else {
                let left_node = self
                    .arena
                    .get(left_idx)
                    .ok_or(ShiftLeafError::InvalidParameter("arena left child bounds"))?;
                siblings_top_down.push(left_node.hash.clone());
                cur_idx = right_idx;
                rel = rel.saturating_sub(k);
            }
        }

        siblings_top_down.reverse();
        Ok(siblings_top_down)
    }

    /// @notice Generates an RFC 6962 Section 2.1.2 `PROOF(first_size, D[0..second_size])` append-only consistency proof.
    /// @dev Depth is strictly bounded by `ceil(log2(MAX_TREE_LEAVES)) + 1 <= 21`.
    /// @param first_size Historical prefix tree size (`1 <= first_size <= tree_size`).
    /// @return Consistency proof node vector (`empty` when `first_size == tree_size`).
    pub fn consistency_proof(&self, first_size: u64) -> Result<Vec<Vec<u8>>, ShiftLeafError> {
        let m = usize::try_from(first_size)
            .map_err(|_| ShiftLeafError::InvalidParameter("first_size overflow"))?;
        let n = self.leaves.len();
        if m == 0 || m > n {
            return Err(ShiftLeafError::InvalidParameter(
                "first_size must satisfy 1 <= first_size <= tree_size",
            ));
        }
        let mut out = Vec::with_capacity(22);
        build_subproof(self.suite, m, &self.leaves, true, &mut out)?;
        Ok(out)
    }
}

fn build_arena_subtree(
    suite: HashSuite,
    sub: &[Vec<u8>],
    arena: &mut Vec<ArenaNode>,
) -> Result<usize, ShiftLeafError> {
    let dlen = suite.digest_len();
    if sub.len() == 1 {
        let leaf = sub
            .first()
            .ok_or(ShiftLeafError::InvalidParameter("empty leaf slice"))?;
        if leaf.len() != dlen {
            return Err(ShiftLeafError::InvalidParameter(
                "leaf digest length mismatch",
            ));
        }
        let idx = arena.len();
        arena.push(ArenaNode {
            hash: leaf.clone(),
            subtree_len: 1,
            children: None,
        });
        return Ok(idx);
    }
    let k = largest_pow2_lt(sub.len());
    let (left, right) = sub.split_at(k);
    let left_idx = build_arena_subtree(suite, left, arena)?;
    let right_idx = build_arena_subtree(suite, right, arena)?;
    let left_hash = arena
        .get(left_idx)
        .ok_or(ShiftLeafError::InvalidParameter("arena left lookup"))?
        .hash
        .clone();
    let right_hash = arena
        .get(right_idx)
        .ok_or(ShiftLeafError::InvalidParameter("arena right lookup"))?
        .hash
        .clone();
    let parent_hash = hash_interior_node(suite, &left_hash, &right_hash)?;
    let idx = arena.len();
    arena.push(ArenaNode {
        hash: parent_hash,
        subtree_len: sub.len(),
        children: Some((left_idx, right_idx)),
    });
    Ok(idx)
}

fn build_subproof(
    suite: HashSuite,
    m: usize,
    sub: &[Vec<u8>],
    start_from_old_root: bool,
    out: &mut Vec<Vec<u8>>,
) -> Result<(), ShiftLeafError> {
    let n = sub.len();
    if m == n {
        if !start_from_old_root {
            out.push(compute_merkle_root(suite, sub)?);
        }
        return Ok(());
    }
    let k = largest_pow2_lt(n);
    let (left, right) = sub.split_at(k);
    if m <= k {
        build_subproof(suite, m, left, start_from_old_root, out)?;
        out.push(compute_merkle_root(suite, right)?);
    } else {
        build_subproof(suite, m.saturating_sub(k), right, false, out)?;
        out.push(compute_merkle_root(suite, left)?);
    }
    Ok(())
}

/// @notice Iteratively verifies an RFC 6962 Section 2.1.4.1 Merkle inclusion proof in `O(log N)` hashes and constant-time root comparison.
/// @param suite Expected `HashSuite`.
/// @param leaf_index Zero-based index of the leaf (`0 <= leaf_index < tree_size`).
/// @param tree_size Total leaves committed in the `SignedTreeHead` (`1 <= tree_size <= MAX_TREE_LEAVES`).
/// @param leaf_hash Pre-computed `hash_blinded_leaf` digest.
/// @param proof Sibling digests ordered from leaf to root.
/// @param expected_root Trusted root digest from the `SignedTreeHead`.
/// @return `Ok(())` if and only if the proof reconstructs `expected_root` and consumes all bit levels cleanly.
/// @custom:security Rejects extra/unused proof nodes (`sn_val == 0` mid-loop or `sn_val != 0` post-loop) and uses `subtle::ConstantTimeEq`.
pub fn verify_inclusion_proof(
    suite: HashSuite,
    leaf_index: u64,
    tree_size: u64,
    leaf_hash: &[u8],
    proof: &[Vec<u8>],
    expected_root: &[u8],
) -> Result<(), ShiftLeafError> {
    let dlen = suite.digest_len();
    if tree_size == 0 || tree_size > (MAX_TREE_LEAVES as u64) {
        return Err(ShiftLeafError::MerkleInclusionFailed("invalid tree_size"));
    }
    if leaf_index >= tree_size {
        return Err(ShiftLeafError::MerkleInclusionFailed(
            "leaf_index >= tree_size",
        ));
    }
    if proof.len() > MAX_PROOF_NODES {
        return Err(ShiftLeafError::CapacityExceeded(
            "inclusion proof exceeds MAX_PROOF_NODES",
        ));
    }
    if leaf_hash.len() != dlen || expected_root.len() != dlen {
        return Err(ShiftLeafError::MerkleInclusionFailed(
            "digest length mismatch",
        ));
    }

    let mut fn_val = leaf_index;
    let mut sn_val = tree_size.saturating_sub(1);
    let mut r = leaf_hash.to_vec();

    for p in proof {
        if p.len() != dlen {
            return Err(ShiftLeafError::MerkleInclusionFailed(
                "sibling node digest length mismatch",
            ));
        }
        if sn_val == 0 {
            return Err(ShiftLeafError::MerkleInclusionFailed(
                "extraneous sibling nodes in inclusion proof",
            ));
        }
        if (fn_val & 1) == 1 || fn_val == sn_val {
            r = hash_interior_node(suite, p, &r)?;
            while (fn_val & 1) == 0 && fn_val != 0 {
                fn_val >>= 1;
                sn_val >>= 1;
            }
        } else {
            r = hash_interior_node(suite, &r, p)?;
        }
        fn_val >>= 1;
        sn_val >>= 1;
    }

    if sn_val != 0 {
        return Err(ShiftLeafError::MerkleInclusionFailed(
            "truncated inclusion proof",
        ));
    }
    if bool::from(r.ct_eq(expected_root)) {
        Ok(())
    } else {
        Err(ShiftLeafError::MerkleInclusionFailed(
            "reconstructed root does not match SignedTreeHead",
        ))
    }
}

/// @notice Iteratively verifies an RFC 6962 Section 2.1.4.2 append-only consistency proof between two `SignedTreeHead` snapshots.
/// @param suite Active `HashSuite`.
/// @param first_size Historical tree size (`1 <= first_size <= second_size`).
/// @param second_size Newer tree size (`first_size <= second_size <= MAX_TREE_LEAVES`).
/// @param first_root Trusted root digest of size `first_size`.
/// @param second_root Candidate root digest of size `second_size`.
/// @param proof RFC 6962 consistency proof nodes.
/// @return `Ok(())` if and only if `first_root` is an exact append-only prefix of `second_root`.
pub fn verify_consistency_proof(
    suite: HashSuite,
    first_size: u64,
    second_size: u64,
    first_root: &[u8],
    second_root: &[u8],
    proof: &[Vec<u8>],
) -> Result<(), ShiftLeafError> {
    let dlen = suite.digest_len();
    if first_size == 0
        || first_size > second_size
        || second_size > (MAX_TREE_LEAVES as u64)
    {
        return Err(ShiftLeafError::MerkleConsistencyFailed(
            "invalid tree size ordering",
        ));
    }
    if first_root.len() != dlen || second_root.len() != dlen {
        return Err(ShiftLeafError::MerkleConsistencyFailed(
            "root digest length mismatch",
        ));
    }
    if proof.len() > MAX_PROOF_NODES {
        return Err(ShiftLeafError::CapacityExceeded(
            "consistency proof exceeds MAX_PROOF_NODES",
        ));
    }

    if first_size == second_size {
        if !proof.is_empty() {
            return Err(ShiftLeafError::MerkleConsistencyFailed(
                "non-empty proof for equal tree sizes",
            ));
        }
        return if bool::from(first_root.ct_eq(second_root)) {
            Ok(())
        } else {
            Err(ShiftLeafError::MerkleConsistencyFailed(
                "equal-size tree roots differ",
            ))
        };
    }

    for node in proof {
        if node.len() != dlen {
            return Err(ShiftLeafError::MerkleConsistencyFailed(
                "proof node digest length mismatch",
            ));
        }
    }

    let (mut fr, mut sr, slice_rest) = if first_size.is_power_of_two() {
        (first_root.to_vec(), first_root.to_vec(), proof)
    } else {
        let Some((head, tail)) = proof.split_first() else {
            return Err(ShiftLeafError::MerkleConsistencyFailed(
                "empty consistency proof for distinct sizes",
            ));
        };
        (head.clone(), head.clone(), tail)
    };

    let mut fn_val = first_size.saturating_sub(1);
    let mut sn_val = second_size.saturating_sub(1);
    while (fn_val & 1) == 1 {
        fn_val >>= 1;
        sn_val >>= 1;
    }

    for c in slice_rest {
        if sn_val == 0 {
            return Err(ShiftLeafError::MerkleConsistencyFailed(
                "extraneous nodes in consistency proof",
            ));
        }
        if (fn_val & 1) == 1 || fn_val == sn_val {
            fr = hash_interior_node(suite, c, &fr)?;
            sr = hash_interior_node(suite, c, &sr)?;
            while (fn_val & 1) == 0 && fn_val != 0 {
                fn_val >>= 1;
                sn_val >>= 1;
            }
        } else {
            sr = hash_interior_node(suite, &sr, c)?;
        }
        fn_val >>= 1;
        sn_val >>= 1;
    }

    if sn_val != 0 {
        return Err(ShiftLeafError::MerkleConsistencyFailed(
            "truncated consistency proof",
        ));
    }

    let first_ok = bool::from(fr.ct_eq(first_root));
    let second_ok = bool::from(sr.ct_eq(second_root));
    if first_ok && second_ok {
        Ok(())
    } else {
        Err(ShiftLeafError::MerkleConsistencyFailed(
            "consistency proof failed root reconstruction",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_leaves(suite: HashSuite, count: usize) -> Vec<Vec<u8>> {
        let mut out = Vec::with_capacity(count);
        for i in 0..count {
            let mut nonce = [0u8; LEAF_BLINDING_NONCE_LEN];
            nonce[..8].copy_from_slice(&(i as u64).to_be_bytes());
            let payload = format!("user:{i}");
            out.push(hash_blinded_leaf(suite, &nonce, payload.as_bytes()).expect("hash leaf"));
        }
        out
    }

    /// @notice Verifies leaf and interior node domain separation (`0x00` vs `0x01`) never collide.
    #[test]
    fn leaf_and_interior_domain_separation_prevents_second_preimage() {
        for suite in [HashSuite::Sha256, HashSuite::Sha384] {
            let d1 = suite.digest(b"left");
            let d2 = suite.digest(b"right");
            let interior = hash_interior_node(suite, &d1, &d2).expect("interior");

            let mut concat = d1.clone();
            concat.extend_from_slice(&d2);
            let fake_leaf = hash_blinded_leaf(suite, &[0u8; 16], &concat).expect("leaf");
            assert_ne!(interior, fake_leaf);
        }
    }

    /// @notice Regression test for `CVE-2012-2459`: duplicating the trailing odd leaf must produce a strictly different root.
    #[test]
    fn odd_tree_never_duplicates_trailing_leaf() {
        let mut leaves5 = sample_leaves(HashSuite::Sha256, 5);
        let root5 = compute_merkle_root(HashSuite::Sha256, &leaves5).expect("root5");
        let last = leaves5[4].clone();
        leaves5.push(last);
        let root6_dup = compute_merkle_root(HashSuite::Sha256, &leaves5).expect("root6");
        assert_ne!(root5, root6_dup);
    }

    /// @notice Exhaustively verifies inclusion proofs for every leaf across sizes `1..=33` in both `Sha256` and `Sha384`.
    #[test]
    fn inclusion_proof_roundtrip_and_tamper_rejection_across_tree_shapes() {
        for suite in [HashSuite::Sha256, HashSuite::Sha384] {
            for n in 1..=33 {
                let leaves = sample_leaves(suite, n);
                let tree = MerkleTree::build(suite, leaves.clone()).expect("build");
                for idx in 0..(n as u64) {
                    let proof = tree.inclusion_proof(idx).expect("proof");
                    verify_inclusion_proof(
                        suite,
                        idx,
                        tree.tree_size(),
                        &leaves[idx as usize],
                        &proof,
                        tree.root(),
                    )
                    .expect("valid inclusion");

                    // Wrong index must fail when n > 1
                    if n > 1 {
                        let wrong_idx = (idx + 1) % (n as u64);
                        assert!(verify_inclusion_proof(
                            suite,
                            wrong_idx,
                            tree.tree_size(),
                            &leaves[idx as usize],
                            &proof,
                            tree.root(),
                        )
                        .is_err());
                    }

                    // Extra sibling appended must fail
                    let mut extra = proof.clone();
                    extra.push(vec![0xAA; suite.digest_len()]);
                    assert!(verify_inclusion_proof(
                        suite,
                        idx,
                        tree.tree_size(),
                        &leaves[idx as usize],
                        &extra,
                        tree.root(),
                    )
                    .is_err());
                }
            }
        }
    }

    /// @notice Exhaustively verifies consistency proofs for every `(m, n)` pair (`1 <= m <= n <= 25`) and rejects history tampering.
    #[test]
    fn consistency_proof_verifies_all_prefixes_and_detects_history_rewrite() {
        let max_n = 25usize;
        let all_leaves = sample_leaves(HashSuite::Sha384, max_n);

        for n in 1..=max_n {
            let new_tree =
                MerkleTree::build(HashSuite::Sha384, all_leaves[..n].to_vec()).expect("new");
            for m in 1..=n {
                let old_tree =
                    MerkleTree::build(HashSuite::Sha384, all_leaves[..m].to_vec()).expect("old");
                let proof = new_tree.consistency_proof(m as u64).expect("cproof");
                verify_consistency_proof(
                    HashSuite::Sha384,
                    m as u64,
                    n as u64,
                    old_tree.root(),
                    new_tree.root(),
                    &proof,
                )
                .expect("valid consistency");

                // Rewriting leaf 0 in old history must break consistency
                let mut rewritten = all_leaves[..m].to_vec();
                rewritten[0][0] ^= 0x01;
                let forged_old =
                    MerkleTree::build(HashSuite::Sha384, rewritten).expect("forged_old");
                assert!(verify_consistency_proof(
                    HashSuite::Sha384,
                    m as u64,
                    n as u64,
                    forged_old.root(),
                    new_tree.root(),
                    &proof,
                )
                .is_err());
            }
        }
    }
}

