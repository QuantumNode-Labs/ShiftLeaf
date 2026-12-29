//! @title Canonical 1-Bit Epoch Revocation Bitset
//! @author QuantumNode-Labs
//! @notice Tracks per-leaf revocation status in `ceil(tree_size / 8)` bytes (`1 bit` per issued token) committed inside the post-quantum `SignedTreeHead`.
//! @dev Enforces canonical zeroed spare high bits in the final byte so every logical revocation state has a unique byte representation and digest.

use crate::error::ShiftLeafError;
use crate::merkle::{HashSuite, MAX_TREE_LEAVES};

const BITSET_DIGEST_DOMAIN: &[u8] = b"SL-REVOCATION-BITSET-V1:";

/// @notice Compact canonical bitset tracking revoked `leaf_index` slots for a single epoch.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationBitset {
    tree_size: u64,
    bytes: Vec<u8>,
}

impl RevocationBitset {
    /// @notice Allocates an all-active (zeroed) `RevocationBitset` for `tree_size` leaves.
    /// @param tree_size Number of leaves in the epoch (`1..=MAX_TREE_LEAVES`).
    /// @return Initialized `RevocationBitset`.
    pub fn new(tree_size: u64) -> Result<Self, ShiftLeafError> {
        if tree_size == 0 || tree_size > (MAX_TREE_LEAVES as u64) {
            return Err(ShiftLeafError::InvalidParameter(
                "bitset tree_size must be in 1..=MAX_TREE_LEAVES",
            ));
        }
        let byte_len = Self::required_byte_len(tree_size)?;
        Ok(Self {
            tree_size,
            bytes: vec![0u8; byte_len],
        })
    }

    /// @notice Reconstructs a `RevocationBitset` from raw wire bytes, rejecting wrong lengths or non-zero unused trailing bits.
    /// @param tree_size Expected number of leaves (`1..=MAX_TREE_LEAVES`).
    /// @param raw Raw bitset bytes.
    /// @return Validated canonical `RevocationBitset`.
    /// @custom:security Prevents bitset representation malleability by rejecting non-zero padding bits above `tree_size - 1`.
    pub fn from_bytes(tree_size: u64, raw: &[u8]) -> Result<Self, ShiftLeafError> {
        if tree_size == 0 || tree_size > (MAX_TREE_LEAVES as u64) {
            return Err(ShiftLeafError::InvalidParameter(
                "bitset tree_size out of bounds",
            ));
        }
        let expected_len = Self::required_byte_len(tree_size)?;
        if raw.len() != expected_len {
            return Err(ShiftLeafError::MalformedWireToken(
                "revocation bitset byte length mismatch",
            ));
        }
        let rem_bits = (tree_size % 8) as u8;
        if rem_bits != 0 {
            if let Some(&last_byte) = raw.last() {
                let valid_mask = (1u8 << rem_bits).wrapping_sub(1);
                if (last_byte & !valid_mask) != 0 {
                    return Err(ShiftLeafError::MalformedWireToken(
                        "non-zero unused padding bits in revocation bitset",
                    ));
                }
            }
        }
        Ok(Self {
            tree_size,
            bytes: raw.to_vec(),
        })
    }

    /// @notice Computes the exact byte vector length `ceil(tree_size / 8)`.
    pub fn required_byte_len(tree_size: u64) -> Result<usize, ShiftLeafError> {
        let padded = tree_size
            .checked_add(7)
            .ok_or(ShiftLeafError::CapacityExceeded("bitset size overflow"))?;
        usize::try_from(padded / 8)
            .map_err(|_| ShiftLeafError::CapacityExceeded("bitset usize overflow"))
    }

    /// @notice Marks `leaf_index` as permanently revoked (`1`).
    /// @param leaf_index Zero-based leaf index (`0..tree_size`).
    /// @return `Ok(())` or `ShiftLeafError::InvalidParameter` if out of range.
    pub fn revoke(&mut self, leaf_index: u64) -> Result<(), ShiftLeafError> {
        if leaf_index >= self.tree_size {
            return Err(ShiftLeafError::InvalidParameter(
                "revoke leaf_index >= tree_size",
            ));
        }
        let byte_idx = usize::try_from(leaf_index / 8)
            .map_err(|_| ShiftLeafError::InvalidParameter("byte index overflow"))?;
        let bit_offset = (leaf_index % 8) as u8;
        let slot = self
            .bytes
            .get_mut(byte_idx)
            .ok_or(ShiftLeafError::InvalidParameter("bitset slot out of bounds"))?;
        *slot |= 1u8 << bit_offset;
        Ok(())
    }

    /// @notice Checks in `O(1)` whether `leaf_index` is revoked.
    /// @param leaf_index Zero-based leaf index (`0..tree_size`).
    /// @return `Ok(true)` if revoked, `Ok(false)` if active.
    pub fn is_revoked(&self, leaf_index: u64) -> Result<bool, ShiftLeafError> {
        if leaf_index >= self.tree_size {
            return Err(ShiftLeafError::InvalidParameter(
                "query leaf_index >= tree_size",
            ));
        }
        let byte_idx = usize::try_from(leaf_index / 8)
            .map_err(|_| ShiftLeafError::InvalidParameter("byte index overflow"))?;
        let bit_offset = (leaf_index % 8) as u8;
        let byte_val = *self
            .bytes
            .get(byte_idx)
            .ok_or(ShiftLeafError::InvalidParameter("bitset slot out of bounds"))?;
        Ok(((byte_val >> bit_offset) & 1) == 1)
    }

    /// @notice Grows the bitset monotonically to `new_tree_size >= self.tree_size`, preserving all existing revocations.
    /// @param new_tree_size Expanded epoch leaf count.
    /// @return `Ok(())` or `ShiftLeafError::RollbackDetected` if `new_tree_size < self.tree_size`.
    pub fn extend_to(&mut self, new_tree_size: u64) -> Result<(), ShiftLeafError> {
        if new_tree_size < self.tree_size {
            return Err(ShiftLeafError::RollbackDetected(
                "cannot shrink revocation bitset",
            ));
        }
        if new_tree_size > (MAX_TREE_LEAVES as u64) {
            return Err(ShiftLeafError::CapacityExceeded(
                "expanded bitset exceeds MAX_TREE_LEAVES",
            ));
        }
        let new_len = Self::required_byte_len(new_tree_size)?;
        if new_len > self.bytes.len() {
            self.bytes.resize(new_len, 0u8);
        }
        self.tree_size = new_tree_size;
        Ok(())
    }

    /// @notice Verifies in branchless byte-wise time that `self` preserves every revocation bit (`1`) present in `older` and has `self.tree_size >= older.tree_size`.
    /// @param older Previously verified `RevocationBitset` for the same epoch.
    /// @return `true` if and only if zero previously revoked leaves were cleared (`1 -> 0`) and `tree_size` did not shrink.
    /// @custom:security Blocks a compromised or buggy authority from silently un-revoking a compromised token in a subsequent `SignedTreeHead`.
    pub fn is_monotonic_superset_of(&self, older: &Self) -> bool {
        if self.tree_size < older.tree_size || self.bytes.len() < older.bytes.len() {
            return false;
        }
        let mut cleared_bits = 0u8;
        for (&old_b, &new_b) in older.bytes.iter().zip(self.bytes.iter()) {
            cleared_bits |= old_b & !new_b;
        }
        cleared_bits == 0
    }

    /// @notice Returns the committed `tree_size`.
    pub const fn tree_size(&self) -> u64 {
        self.tree_size
    }

    /// @notice Returns the canonical raw bytes of the bitset.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// @notice Computes the domain-separated cryptographic digest committed inside `SignedTreeHead`.
    /// @param suite Active `HashSuite`.
    /// @return Digest byte vector (`32` or `48` bytes).
    pub fn digest(&self, suite: HashSuite) -> Vec<u8> {
        let mut preimage = Vec::with_capacity(BITSET_DIGEST_DOMAIN.len() + 8 + self.bytes.len());
        preimage.extend_from_slice(BITSET_DIGEST_DOMAIN);
        preimage.extend_from_slice(&self.tree_size.to_be_bytes());
        preimage.extend_from_slice(&self.bytes);
        suite.digest(&preimage)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies `O(1)` bit revocation, boundary checks, and canonical spare-bit enforcement.
    #[test]
    fn bitset_revocation_and_spare_bit_malleability_rejection() {
        let mut bs = RevocationBitset::new(10).expect("new");
        assert_eq!(bs.as_bytes().len(), 2);
        assert!(!bs.is_revoked(0).expect("0"));
        assert!(!bs.is_revoked(9).expect("9"));
        assert!(bs.is_revoked(10).is_err());

        bs.revoke(0).expect("rev 0");
        bs.revoke(9).expect("rev 9");
        assert!(bs.is_revoked(0).expect("0"));
        assert!(!bs.is_revoked(1).expect("1"));
        assert!(bs.is_revoked(9).expect("9"));

        let decoded = RevocationBitset::from_bytes(10, bs.as_bytes()).expect("canonical");
        assert_eq!(decoded, bs);

        // Flip unused bit 7 in byte 1 (represents index 15 >= 10) -> must be rejected!
        let mut non_canonical = bs.as_bytes().to_vec();
        non_canonical[1] |= 0b1000_0000;
        assert!(matches!(
            RevocationBitset::from_bytes(10, &non_canonical),
            Err(ShiftLeafError::MalformedWireToken(_))
        ));
    }

    /// @notice Verifies monotonic `extend_to` and `is_monotonic_superset_of` preserve prior revocations and block un-revocation.
    #[test]
    fn bitset_extend_and_monotonic_superset_block_unrevocation() {
        let mut bs1 = RevocationBitset::new(5).expect("new");
        bs1.revoke(4).expect("rev 4");
        assert!(bs1.extend_to(4).is_err());

        let mut bs2 = bs1.clone();
        bs2.extend_to(19).expect("extend");
        bs2.revoke(12).expect("rev 12");
        assert!(bs2.is_revoked(4).expect("still revoked"));
        assert!(!bs2.is_revoked(18).expect("new leaf active"));
        assert!(bs2.is_monotonic_superset_of(&bs1));
        assert!(!bs1.is_monotonic_superset_of(&bs2));

        // Clearing bit #4 in a newer bitset of size 19 MUST fail monotonic superset check!
        let mut forged = RevocationBitset::new(19).expect("forged");
        forged.revoke(12).expect("rev 12 only");
        assert!(!forged.is_monotonic_superset_of(&bs1));
    }
}

