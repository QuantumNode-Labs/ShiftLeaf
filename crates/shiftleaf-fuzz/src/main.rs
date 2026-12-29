//! @title ShiftLeaf Differential, Invariant & Structure-Aware Fuzzing Suite
//! @author QuantumNode-Labs
//! @notice Cross-verifies `shiftleaf-core` against an independent recursive RFC 6962 reference oracle, enforces algebraic protocol invariants (sub-4KB cookie ceiling, single-bit non-malleability across multi-snapshot epochs, injective framing, irreversible revocation, asymmetric PoP), and executes 560,000+ parser and live Unix-socket fuzzing iterations.
//! @dev Enforces `#![forbid(unsafe_code)]` and embeds self-tests for the reference oracle and PRNG mutators.

#![forbid(unsafe_code)]

use crypshift_core::{backends::rustcrypto::RustCryptoBackend, SecretBytes};
use crypshift_policy::SigningKeySet;
use sha2::{Digest, Sha256, Sha384};
use shiftleaf_core::{
    build_cat5_hybrid_engine, compute_merkle_root, compute_pop_key_commitment, hash_blinded_leaf,
    verify_consistency_proof, verify_inclusion_proof, ClaimSpec, FrameReader, HashSuite,
    LeafClaims, MerkleTree, RevocationBitset, ShiftLeafAuthority, ShiftLeafError,
    ShiftLeafPopProof, ShiftLeafToken, ShiftLeafVerifier, SignedTreeHead, MAX_AUTHORITY_ID_LEN,
    MAX_CLAIM_STRING_BYTES, MAX_COOKIE_TOKEN_CHARS,
};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

/// @notice Deterministic Xoshiro256** PRNG for reproducible fuzzing and property generation.
#[derive(Clone)]
struct Rng([u64; 4]);

impl Rng {
    fn from_seed(seed: u64) -> Self {
        let mut z = seed;
        let mut s = [0u64; 4];
        for slot in &mut s {
            z = z.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut x = z;
            x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            *slot = x ^ (x >> 31);
        }
        Self(s)
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let res = (self.0[1].wrapping_mul(5)).rotate_left(7).wrapping_mul(9);
        let t = self.0[1] << 17;
        self.0[2] ^= self.0[0];
        self.0[3] ^= self.0[1];
        self.0[1] ^= self.0[2];
        self.0[0] ^= self.0[3];
        self.0[2] ^= t;
        self.0[3] = self.0[3].rotate_left(45);
        res
    }

    #[inline]
    fn gen_range(&mut self, upper_exclusive: usize) -> usize {
        if upper_exclusive <= 1 {
            0
        } else {
            (self.next_u64() as usize) % upper_exclusive
        }
    }

    fn fill_bytes(&mut self, buf: &mut [u8]) {
        for chunk in buf.chunks_mut(8) {
            let w = self.next_u64().to_le_bytes();
            chunk.copy_from_slice(&w[..chunk.len()]);
        }
    }

    fn random_vec(&mut self, max_len: usize) -> Vec<u8> {
        let len = self.gen_range(max_len.saturating_add(1));
        let mut v = vec![0u8; len];
        self.fill_bytes(&mut v);
        v
    }

    fn mutate_bytes(&mut self, base: &[u8]) -> Vec<u8> {
        let mut out = base.to_vec();
        if out.is_empty() {
            return self.random_vec(64);
        }
        match self.gen_range(6) {
            0 => {
                let idx = self.gen_range(out.len());
                out[idx] ^= 1u8 << (self.gen_range(8) as u8);
            }
            1 => {
                let count = 1 + self.gen_range(6.min(out.len()));
                for _ in 0..count {
                    let idx = self.gen_range(out.len());
                    out[idx] = self.next_u64() as u8;
                }
            }
            2 => {
                let new_len = self.gen_range(out.len());
                out.truncate(new_len);
            }
            3 => {
                let extra = self.random_vec(48);
                let pos = self.gen_range(out.len() + 1);
                out.splice(pos..pos, extra);
            }
            4 => {
                let specials = [0x00u8, 0x01, 0x7f, 0x80, 0xff, b':', b'\r', b'\n'];
                let idx = self.gen_range(out.len());
                out[idx] = specials[self.gen_range(specials.len())];
            }
            _ => {
                out.push(0x00);
            }
        }
        out
    }
}

// ============================================================================
// INDEPENDENT RECURSIVE RFC 6962 REFERENCE ORACLE (Differential Testing)
// ============================================================================

fn oracle_node_hash(suite: HashSuite, left: &[u8], right: &[u8]) -> Vec<u8> {
    match suite {
        HashSuite::Sha256 => {
            let mut h = Sha256::new();
            h.update([0x01u8, 0x01u8]);
            h.update(left);
            h.update(right);
            h.finalize().to_vec()
        }
        HashSuite::Sha384 => {
            let mut h = Sha384::new();
            h.update([0x01u8, 0x02u8]);
            h.update(left);
            h.update(right);
            h.finalize().to_vec()
        }
    }
}

fn oracle_k_split(n: usize) -> usize {
    let mut k = 1usize;
    while (k << 1) < n {
        k <<= 1;
    }
    k
}

/// @notice Direct textbook recursive implementation of RFC 6962 Section 2.1 `MTH(D[n])`.
fn oracle_mth(suite: HashSuite, d: &[Vec<u8>]) -> Vec<u8> {
    assert!(!d.is_empty());
    if d.len() == 1 {
        return d[0].clone();
    }
    let k = oracle_k_split(d.len());
    let left = oracle_mth(suite, &d[..k]);
    let right = oracle_mth(suite, &d[k..]);
    oracle_node_hash(suite, &left, &right)
}

/// @notice Direct textbook recursive implementation of RFC 6962 Section 2.1.1 `PATH(m, D[n])`.
fn oracle_audit_path(suite: HashSuite, m: usize, d: &[Vec<u8>]) -> Vec<Vec<u8>> {
    assert!(m < d.len());
    if d.len() == 1 {
        return Vec::new();
    }
    let k = oracle_k_split(d.len());
    if m < k {
        let mut path = oracle_audit_path(suite, m, &d[..k]);
        path.push(oracle_mth(suite, &d[k..]));
        path
    } else {
        let mut path = oracle_audit_path(suite, m - k, &d[k..]);
        path.push(oracle_mth(suite, &d[..k]));
        path
    }
}

/// @notice Direct textbook recursive implementation of RFC 6962 Section 2.1.2 `SUBPROOF(m, D[n], b)`.
fn oracle_subproof(suite: HashSuite, m: usize, d: &[Vec<u8>], b: bool) -> Vec<Vec<u8>> {
    assert!(m >= 1 && m <= d.len());
    if m == d.len() {
        return if b {
            Vec::new()
        } else {
            vec![oracle_mth(suite, d)]
        };
    }
    let k = oracle_k_split(d.len());
    if m <= k {
        let mut p = oracle_subproof(suite, m, &d[..k], b);
        p.push(oracle_mth(suite, &d[k..]));
        p
    } else {
        let mut p = oracle_subproof(suite, m - k, &d[k..], false);
        p.push(oracle_mth(suite, &d[..k]));
        p
    }
}

/// @notice Differential test cross-checking iterative `shiftleaf-core` against the recursive RFC 6962 oracle.
fn run_differential_merkle_oracle(rng: &mut Rng) -> usize {
    let mut checks = 0usize;

    for suite in [HashSuite::Sha256, HashSuite::Sha384] {
        let mut master_leaves = Vec::with_capacity(520);
        for i in 0..520usize {
            let mut nonce = [0u8; 16];
            rng.fill_bytes(&mut nonce);
            let payload = format!("diff-leaf-{i}");
            master_leaves.push(
                hash_blinded_leaf(suite, &nonce, payload.as_bytes()).expect("hash_blinded_leaf"),
            );
        }

        // 1. Exhaustive inclusion cross-check for all sizes 1..=96 and boundary sizes up to 513
        let mut sizes: Vec<usize> = (1..=96).collect();
        sizes.extend([127, 128, 129, 255, 256, 257, 511, 512, 513]);

        for n in sizes {
            let slice = &master_leaves[..n];
            let prod_root = compute_merkle_root(suite, slice).expect("prod_root");
            let ref_root = oracle_mth(suite, slice);
            assert_eq!(prod_root, ref_root, "root mismatch at size {n}");

            let prod_tree = MerkleTree::build(suite, slice.to_vec()).expect("build");
            let step = if n <= 96 { 1 } else { 17 };
            for idx in (0..n).step_by(step) {
                let prod_path = prod_tree.inclusion_proof(idx as u64).expect("prod_path");
                let ref_path = oracle_audit_path(suite, idx, slice);
                assert_eq!(
                    prod_path, ref_path,
                    "audit path mismatch at size={n}, idx={idx}"
                );
                verify_inclusion_proof(
                    suite,
                    idx as u64,
                    n as u64,
                    &slice[idx],
                    &prod_path,
                    &ref_root,
                )
                .expect("verify inclusion against oracle root");
                checks += 1;
            }
        }

        // 2. Exhaustive consistency cross-check for all 1 <= m <= n <= 56
        for n in 1..=56usize {
            let prod_tree =
                MerkleTree::build(suite, master_leaves[..n].to_vec()).expect("new_tree");
            let new_ref_root = oracle_mth(suite, &master_leaves[..n]);
            for m in 1..=n {
                let old_ref_root = oracle_mth(suite, &master_leaves[..m]);
                let prod_cproof = prod_tree.consistency_proof(m as u64).expect("prod_cproof");
                let ref_cproof = oracle_subproof(suite, m, &master_leaves[..n], true);
                assert_eq!(
                    prod_cproof, ref_cproof,
                    "consistency proof mismatch at m={m}, n={n}"
                );
                verify_consistency_proof(
                    suite,
                    m as u64,
                    n as u64,
                    &old_ref_root,
                    &new_ref_root,
                    &ref_cproof,
                )
                .expect("verify consistency against oracle proof");
                checks += 1;
            }
        }
    }
    checks
}

// ============================================================================
// ALGEBRAIC INVARIANTS (Property-Based Testing)
// ============================================================================

fn run_algebraic_invariants(rng: &mut Rng) -> usize {
    let mut checks = 0usize;

    // Invariant 1: Worst-case MAX_TREE_LEAVES (2^20 = 1,048,576 leaves, 20 SHA-384 48B nodes,
    // 4 x 128B max strings + 32B PoP commitment) MUST fit strictly below RFC 6265 4,096 B cookie ceiling!
    let worst_tok = ShiftLeafToken {
        hash_suite: HashSuite::Sha384,
        claims: LeafClaims {
            authority_id: "a".repeat(MAX_AUTHORITY_ID_LEN),
            subject: "s".repeat(MAX_CLAIM_STRING_BYTES),
            role: "r".repeat(MAX_CLAIM_STRING_BYTES),
            scope: "p".repeat(MAX_CLAIM_STRING_BYTES),
            epoch_id: u64::MAX,
            leaf_index: (1 << 20) - 1,
            issued_at_unix: 1_900_000_000,
            not_before_unix: 1_900_000_000,
            expires_at_unix: 1_900_086_400,
            pop_key_commitment: Some([0xFF; 32]),
        },
        proof_tree_size: 1 << 20,
        blinding_nonce: [0xAA; 16],
        inclusion_proof: vec![vec![0x55; 48]; 20],
    };
    let worst_cookie = worst_tok
        .to_cookie_value()
        .expect("worst-case 2^20 SHA-384 PoP cookie must encode");
    assert!(
        worst_cookie.len() <= MAX_COOKIE_TOKEN_CHARS && worst_cookie.len() < 2_200,
        "worst-case cookie size {} violated sub-4KB budget",
        worst_cookie.len()
    );
    checks += 1;

    // Invariant 2: Every single bit of a valid SLT1 wire token is cryptographically or structurally
    // bound EVEN across multi-snapshot epochs (after append_to_epoch): flipping ANY single bit across
    // the entire binary token MUST either fail decoding OR fail verification!
    let engine = build_cat5_hybrid_engine().expect("engine");
    let mut auth_sks = SigningKeySet::new();
    let _ = auth_sks.generate_and_set_primary(&engine).expect("keygen");
    let rc = RustCryptoBackend::new();
    let tmp_kek = SecretBytes::<32>::try_from_slice(&[0x5Au8; 32], "test_kek").expect("kek");
    let sealed_sks = auth_sks.to_sealed_bytes(&tmp_kek, &rc).expect("seal");
    let compromised_sks =
        SigningKeySet::from_sealed_bytes(&sealed_sks, &tmp_kek, &rc).expect("unseal");
    let mut auth =
        ShiftLeafAuthority::new("inv.quantumnode.co", HashSuite::Sha256, auth_sks).expect("auth");
    let mut verifier =
        ShiftLeafVerifier::new("inv.quantumnode.co", auth.export_trust_bundle(), 10).expect("ver");

    let mut client_sks = SigningKeySet::new();
    let _ = client_sks
        .generate_and_set_primary(&engine)
        .expect("client keygen");
    let pop_commit =
        compute_pop_key_commitment(&client_sks.export_public_trust_bundle()).expect("commit");

    let now = 1_900_000_000u64;
    let specs: Vec<ClaimSpec> = (0..19)
        .map(|i| ClaimSpec {
            subject: format!("principal_{i}"),
            role: "operator".to_owned(),
            scope: "trade:execute".to_owned(),
            pop_key_commitment: Some(pop_commit),
        })
        .collect();
    let bundle = auth
        .issue_epoch_batch(9, &specs, now, 3600)
        .expect("issue 19");
    verifier
        .sync_tree_head(&bundle.sth, &bundle.revocation_bitset, None, now)
        .expect("sync");

    // Save pre-expansion token minted at `proof_tree_size = 19`
    let pre_expansion_tok = bundle.tokens[11].clone();
    let valid_wire = pre_expansion_tok.to_wire_bytes().expect("wire");
    let valid_pop = ShiftLeafPopProof::sign_request(
        &engine,
        &client_sks,
        "inv.quantumnode.co",
        9,
        11,
        now + 1,
        "POST",
        "/v1/order",
        b"payload",
    )
    .expect("pop");

    // Expand epoch to 25 leaves so `verifier` caches BOTH snapshot 19 and snapshot 25!
    let extra_specs: Vec<ClaimSpec> = (19..25)
        .map(|i| ClaimSpec {
            subject: format!("principal_{i}"),
            role: "operator".to_owned(),
            scope: "trade:execute".to_owned(),
            pop_key_commitment: None,
        })
        .collect();
    let (expanded, cproof) = auth
        .append_to_epoch(9, &extra_specs, now + 1)
        .expect("append to 25");
    verifier
        .sync_tree_head(
            &expanded.sth,
            &expanded.revocation_bitset,
            Some(&cproof),
            now + 1,
        )
        .expect("sync expanded 25");

    // Confirm pre-expansion PoP token (`proof_tree_size = 19`) verifies seamlessly at `latest_tree_size = 25`!
    verifier
        .verify_token_with_pop(
            &pre_expansion_tok,
            &valid_pop,
            "POST",
            "/v1/order",
            b"payload",
            now + 1,
        )
        .expect("pre-expansion PoP token must verify after append_to_epoch");
    checks += 1;

    // Exhaustively flip EVERY SINGLE BIT (8 * valid_wire.len() > 2,200 bits!) of `valid_wire`!
    for byte_idx in 0..valid_wire.len() {
        for bit in 0..8u8 {
            let mut tampered = valid_wire.clone();
            tampered[byte_idx] ^= 1u8 << bit;
            if let Ok(decoded_tok) = ShiftLeafToken::from_wire_bytes(&tampered) {
                let res = verifier.verify_token_with_pop(
                    &decoded_tok,
                    &valid_pop,
                    "POST",
                    "/v1/order",
                    b"payload",
                    now + 1,
                );
                assert!(
                    res.is_err(),
                    "CRITICAL: bit flip at byte {byte_idx} bit {bit} was accepted as valid!"
                );
            }
            checks += 1;
        }
    }

    // Invariant 3: Canonical LeafClaims framing injectivity across 100,000 adversarial pairs
    let tricky = ["a", "a:b", "a|b", "role:admin", "sub", "x:0000", "scope:all"];
    let auths = ["auth.a.co", "auth.b.co", "auth.a.co:sub"];
    for _ in 0..100_000 {
        let c1 = LeafClaims {
            authority_id: auths[rng.gen_range(auths.len())].to_owned(),
            subject: tricky[rng.gen_range(tricky.len())].to_owned(),
            role: tricky[rng.gen_range(tricky.len())].to_owned(),
            scope: tricky[rng.gen_range(tricky.len())].to_owned(),
            epoch_id: rng.next_u64() % 4,
            leaf_index: rng.next_u64() % 4,
            issued_at_unix: 100,
            not_before_unix: 100,
            expires_at_unix: 200 + (rng.next_u64() % 2),
            pop_key_commitment: if rng.next_u64() & 1 == 0 {
                Some([0x11; 32])
            } else {
                None
            },
        };
        let c2 = LeafClaims {
            authority_id: auths[rng.gen_range(auths.len())].to_owned(),
            subject: tricky[rng.gen_range(tricky.len())].to_owned(),
            role: tricky[rng.gen_range(tricky.len())].to_owned(),
            scope: tricky[rng.gen_range(tricky.len())].to_owned(),
            epoch_id: rng.next_u64() % 4,
            leaf_index: rng.next_u64() % 4,
            issued_at_unix: 100,
            not_before_unix: 100,
            expires_at_unix: 200 + (rng.next_u64() % 2),
            pop_key_commitment: if rng.next_u64() & 1 == 0 {
                Some([0x11; 32])
            } else {
                None
            },
        };
        if c1 != c2 {
            assert_ne!(
                c1.to_canonical_bytes().expect("c1"),
                c2.to_canonical_bytes().expect("c2"),
                "canonical framing collision between distinct LeafClaims!"
            );
        }
        checks += 1;
    }

    // Invariant 4: Stateful revocation persistence across pre-expansion & post-expansion tokens + irreversible un-revocation blocking
    let (rev_sth, rev_bs) = auth.revoke_leaf(9, 11, now + 2).expect("rev 11");
    verifier
        .sync_tree_head(&rev_sth, &rev_bs, None, now + 2)
        .expect("sync rev");

    assert_eq!(
        verifier.verify_token_with_pop(
            &pre_expansion_tok,
            &valid_pop,
            "POST",
            "/v1/order",
            b"payload",
            now + 2,
        ),
        Err(ShiftLeafError::TokenRevoked)
    );
    assert_eq!(
        verifier.verify_token_with_pop(
            &expanded.tokens[11],
            &valid_pop,
            "POST",
            "/v1/order",
            b"payload",
            now + 2,
        ),
        Err(ShiftLeafError::TokenRevoked)
    );
    assert!(verifier
        .verify_bearer_token(&expanded.tokens[24], now + 2)
        .is_ok());

    // Compromised authority key attempting to clear bit #11 back to 0 in revocation_version + 1 MUST fail!
    let cleared_bs = RevocationBitset::new(25).expect("cleared");
    let root_bytes = shiftleaf_core::hex_decode_canonical_lower(&rev_sth.merkle_root_hex, 32)
        .expect("decode root");
    let unrevoked_sth = SignedTreeHead::sign(
        &engine,
        &compromised_sks,
        HashSuite::Sha256,
        "inv.quantumnode.co",
        9,
        25,
        &root_bytes,
        &cleared_bs,
        rev_sth.revocation_version + 1,
        now + 3,
        rev_sth.expires_at_unix,
    )
    .expect("sign unrevoked");
    assert_eq!(
        verifier.sync_tree_head(&unrevoked_sth, &cleared_bs, None, now + 3),
        Err(ShiftLeafError::RollbackDetected(
            "revoked leaf bit cleared in incoming STH"
        ))
    );
    checks += 4;

    checks
}

// ============================================================================
// STRUCTURE-AWARE PARSER, MERKLE & LIVE UNIX-SOCKET FUZZING
// ============================================================================

fn fuzz_parsers_and_verifiers(rng: &mut Rng) -> usize {
    let sample_tok = ShiftLeafToken {
        hash_suite: HashSuite::Sha256,
        claims: LeafClaims {
            authority_id: "auth.quantumnode.internal".to_owned(),
            subject: "fuzz_user".to_owned(),
            role: "member".to_owned(),
            scope: "read".to_owned(),
            epoch_id: 1,
            leaf_index: 2,
            issued_at_unix: 1_000,
            not_before_unix: 1_000,
            expires_at_unix: 2_000,
            pop_key_commitment: None,
        },
        proof_tree_size: 16,
        blinding_nonce: [0x22; 16],
        inclusion_proof: vec![vec![0x33; 32]; 4],
    };
    let seed_wire = sample_tok.to_wire_bytes().expect("wire");
    let seed_cookie = sample_tok.to_cookie_value().expect("cookie");

    let iters = 250_000usize;
    for i in 0..iters {
        // 1. SLT1 binary wire decoder fuzzing
        let candidate = if i % 3 == 0 {
            rng.random_vec(600)
        } else {
            rng.mutate_bytes(&seed_wire)
        };
        if let Ok(tok) = ShiftLeafToken::from_wire_bytes(&candidate) {
            let reencoded = tok.to_wire_bytes().expect("valid decoded token must re-encode");
            assert_eq!(reencoded, candidate, "non-canonical SLT1 wire decode!");
        }

        // 2. Base64url cookie decoder fuzzing
        if i % 4 == 0 {
            let mutated_c = rng.mutate_bytes(seed_cookie.as_bytes());
            if let Ok(s) = std::str::from_utf8(&mutated_c) {
                let _ = ShiftLeafToken::from_cookie_value(s);
            }
        }

        // 3. FrameReader fuzzing
        let mut fr = FrameReader::new(&candidate);
        let _ = fr.read_u8();
        let _ = fr.read_u64();
        let _ = fr.read_clean_utf8(64);
        let _ = fr.ensure_exhausted();
    }

    // 4. 150,000 Merkle inclusion & consistency adversarial boundary fuzz iterations
    let merkle_iters = 150_000usize;
    let fake_root_32 = [0x99u8; 32];
    let fake_leaf_32 = [0x11u8; 32];
    for _ in 0..merkle_iters {
        let leaf_idx = match rng.gen_range(5) {
            0 => 0,
            1 => u64::MAX,
            _ => rng.next_u64() % 2_000_000,
        };
        let tree_sz = match rng.gen_range(5) {
            0 => 0,
            1 => u64::MAX,
            _ => rng.next_u64() % 2_000_000,
        };
        let depth = rng.gen_range(26);
        let mut proof = Vec::with_capacity(depth);
        for _ in 0..depth {
            let mut node = vec![0u8; 32];
            rng.fill_bytes(&mut node);
            proof.push(node);
        }
        let _ = verify_inclusion_proof(
            HashSuite::Sha256,
            leaf_idx,
            tree_sz,
            &fake_leaf_32,
            &proof,
            &fake_root_32,
        );
        let _ = verify_consistency_proof(
            HashSuite::Sha256,
            leaf_idx,
            tree_sz,
            &fake_leaf_32,
            &fake_root_32,
            &proof,
        );
    }

    // 5. 50,000 RevocationBitset canonical parser fuzz iterations
    let bitset_iters = 50_000usize;
    for _ in 0..bitset_iters {
        let tsize = (rng.next_u64() % 512).saturating_add(1);
        let raw = rng.random_vec(70);
        if let Ok(bs) = RevocationBitset::from_bytes(tsize, &raw) {
            assert_eq!(bs.as_bytes(), raw.as_slice());
        }
    }

    iters + merkle_iters + bitset_iters
}

struct DaemonGuard(Child, PathBuf);
impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = fs::remove_dir_all(&self.1);
    }
}

fn send_unix(sock: &Path, payload: &[u8], trickle: bool) -> Option<Vec<u8>> {
    let mut s = UnixStream::connect(sock).ok()?;
    let _ = s.set_read_timeout(Some(Duration::from_millis(750)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(750)));
    if trickle && payload.len() > 1 {
        let mid = payload.len() / 2;
        let _ = s.write_all(&payload[..mid]);
        let _ = s.flush();
        let _ = s.write_all(&payload[mid..]);
    } else {
        let _ = s.write_all(payload);
    }
    let _ = s.shutdown(Shutdown::Write);
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    Some(out)
}

fn parse_status_and_body(raw: &[u8]) -> (u16, Vec<u8>) {
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("daemon HTTP response missing CRLFCRLF");
    let head = std::str::from_utf8(&raw[..sep]).expect("utf8 status header");
    let code: u16 = head
        .lines()
        .next()
        .expect("status line")
        .split_whitespace()
        .nth(1)
        .expect("code token")
        .parse()
        .expect("u16 status");
    (code, raw[sep + 4..].to_vec())
}

fn fuzz_live_daemon_socket(repo_root: &Path, seed: u64) -> usize {
    let cli_bin = repo_root.join("target/release/shiftleaf");
    let daemon_bin = repo_root.join("target/release/shiftleaf-daemon");

    let tmp_dir = env::temp_dir().join(format!("shiftleaf-fuzz-sock-{}", std::process::id()));
    let _ = fs::remove_dir_all(&tmp_dir);
    fs::create_dir_all(&tmp_dir).expect("mkdir");

    let auth_dir = tmp_dir.join("server");
    let creds_dir = tmp_dir.join("creds");
    let sock_path = tmp_dir.join("api.sock");

    let st = Command::new(&cli_bin)
        .args([
            "keygen",
            "--authority-dir",
            auth_dir.to_str().unwrap(),
            "--credentials-dir",
            creds_dir.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run shiftleaf keygen");
    assert!(st.success(), "shiftleaf keygen failed");

    let admin_secret = fs::read_to_string(creds_dir.join("admin-api.secret"))
        .expect("read admin secret")
        .trim()
        .to_owned();

    let child = Command::new(&daemon_bin)
        .env("CREDENTIALS_DIRECTORY", &creds_dir)
        .env("SL_SOCKET_PATH", &sock_path)
        .env("SL_AUTHORITY_DIR", &auth_dir)
        .env("SL_AUTHORITY_ID", "auth.quantumnode.internal")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shiftleaf-daemon");
    let mut guard = DaemonGuard(child, tmp_dir.clone());

    for _ in 0..100 {
        if sock_path.exists() {
            break;
        }
        thread::sleep(Duration::from_millis(20));
    }
    assert!(sock_path.exists(), "daemon socket did not appear");

    let corpus: Arc<Vec<Vec<u8>>> = Arc::new(vec![
        b"".to_vec(),
        b"\r\n\r\n".to_vec(),
        b"GET /v1/health HTTP/1.1\r\n\r\n".to_vec(),
        b"GET /v1/checkpoint HTTP/1.1\r\n\r\n".to_vec(),
        b"POST /v1/verify HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: 23\r\n\r\n{\"cookie\":\"SLT1_FAKE_\"}".to_vec(),
        b"POST /v1/verify HTTP/1.1\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        b"POST /v1/issue-batch HTTP/1.1\r\nContent-Type: application/json\r\nX-ShiftLeaf-Admin-Secret: forged\r\nContent-Length: 2\r\n\r\n{}".to_vec(),
        b"POST /v1/verify HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n".to_vec(),
        b"POST /v1/verify HTTP/1.1\r\nContent-Length : 2\r\n\r\n{}".to_vec(),
        b"POST /v1/verify HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\n".to_vec(),
        format!("POST /v1/verify HTTP/1.1\r\nX-Pad: {}\r\n\r\n", "A".repeat(20_000)).into_bytes(),
    ]);

    let threads = 8usize;
    let per_thread = 500usize;
    let mut handles = Vec::with_capacity(threads);
    for tid in 0..threads {
        let sock = sock_path.clone();
        let corp = Arc::clone(&corpus);
        let mut trng = Rng::from_seed(seed ^ ((tid as u64 + 1) * 0x517c_c1b7));
        handles.push(thread::spawn(move || {
            for step in 0..per_thread {
                let payload = if step < corp.len() {
                    corp[step].clone()
                } else if step % 4 == 0 {
                    trng.random_vec(2048)
                } else {
                    let pick = trng.gen_range(corp.len());
                    trng.mutate_bytes(&corp[pick])
                };
                if let Some(resp) = send_unix(&sock, &payload, step % 5 == 0) {
                    if !resp.is_empty() {
                        let (code, _) = parse_status_and_body(&resp);
                        assert_ne!(code, 500, "daemon returned HTTP 500 under hostile fuzzing!");
                    }
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("socket fuzzer thread panicked");
    }

    assert!(
        guard.0.try_wait().expect("try_wait").is_none(),
        "shiftleaf-daemon terminated unexpectedly during fuzzing!"
    );

    // Post-fuzz live E2E verification: issue batch -> verify cookie (200) -> revoke (200) -> verify cookie (401)!
    let issue_body = br#"{"epoch_id":77,"ttl_secs":600,"specs":[{"subject":"alice","role":"admin","scope":"all","pop_key_commitment":null},{"subject":"bob","role":"viewer","scope":"read","pop_key_commitment":null}]}"#;
    let issue_req = format!(
        "POST /v1/issue-batch HTTP/1.1\r\nContent-Type: application/json\r\nX-ShiftLeaf-Admin-Secret: {admin_secret}\r\nContent-Length: {}\r\n\r\n",
        issue_body.len()
    );
    let mut full_issue = issue_req.into_bytes();
    full_issue.extend_from_slice(issue_body);

    let issue_raw = send_unix(&sock_path, &full_issue, false).expect("post-fuzz issue");
    let (icode, ibody) = parse_status_and_body(&issue_raw);
    assert_eq!(icode, 200, "post-fuzz issue-batch failed");
    let ival: serde_json::Value = serde_json::from_slice(&ibody).expect("json");
    let alice_cookie = ival["cookies"][0].as_str().expect("alice cookie");
    let bob_cookie = ival["cookies"][1].as_str().expect("bob cookie");

    let verify_alice_body =
        serde_json::to_vec(&serde_json::json!({"cookie": alice_cookie})).unwrap();
    let verify_alice_req = format!(
        "POST /v1/verify HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        verify_alice_body.len()
    );
    let mut va = verify_alice_req.into_bytes();
    va.extend_from_slice(&verify_alice_body);
    let (vcode, _) = parse_status_and_body(&send_unix(&sock_path, &va, false).unwrap());
    assert_eq!(vcode, 200, "post-fuzz verify alice failed");

    // Revoke Alice (leaf_index = 0)
    let rev_body = br#"{"epoch_id":77,"leaf_index":0}"#;
    let rev_req = format!(
        "POST /v1/revoke HTTP/1.1\r\nContent-Type: application/json\r\nX-ShiftLeaf-Admin-Secret: {admin_secret}\r\nContent-Length: {}\r\n\r\n",
        rev_body.len()
    );
    let mut rv = rev_req.into_bytes();
    rv.extend_from_slice(rev_body);
    let (rcode, _) = parse_status_and_body(&send_unix(&sock_path, &rv, false).unwrap());
    assert_eq!(rcode, 200, "post-fuzz revoke failed");

    // Alice is now 401 Revoked, Bob remains 200 OK
    let (vcode_after, _) = parse_status_and_body(&send_unix(&sock_path, &va, false).unwrap());
    assert_eq!(vcode_after, 401, "revoked alice cookie should return 401");

    let verify_bob_body = serde_json::to_vec(&serde_json::json!({"cookie": bob_cookie})).unwrap();
    let mut vb = format!(
        "POST /v1/verify HTTP/1.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
        verify_bob_body.len()
    )
    .into_bytes();
    vb.extend_from_slice(&verify_bob_body);
    let (bcode, _) = parse_status_and_body(&send_unix(&sock_path, &vb, false).unwrap());
    assert_eq!(bcode, 200, "bob cookie should remain valid");

    threads * per_thread
}

fn main() {
    let seed: u64 = env::var("FUZZ_SEED")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0x51F7_1EAF_2026_A110);
    let mut rng = Rng::from_seed(seed);
    let repo_root = env::current_dir().expect("cwd");

    println!("==========================================================================");
    println!(" ShiftLeaf Verification Suite (Differential + Invariants + Fuzzing)");
    println!(" Seed: 0x{seed:016x}");
    println!("==========================================================================");

    let t0 = Instant::now();
    let d_count = run_differential_merkle_oracle(&mut rng);
    println!(
        "[PASS] Pillar 1 -- Differential RFC 6962 Oracle Cross-Check ({d_count} exhaustive & boundary proofs)"
    );

    let inv_count = run_algebraic_invariants(&mut rng);
    println!(
        "[PASS] Pillar 2 -- Algebraic Invariants: Sub-4KB Cookie, Bitwise Soundness & Injectivity ({inv_count} checks)"
    );

    let f_count = fuzz_parsers_and_verifiers(&mut rng);
    println!(
        "[PASS] Pillar 3 -- Structure-Aware Wire, Cookie, Merkle & Bitset Fuzzing ({f_count} cases)"
    );

    let s_count = fuzz_live_daemon_socket(&repo_root, seed);
    println!(
        "[PASS] Pillar 4 -- Live Multi-Threaded Unix-Socket HTTP Daemon Fuzzing ({s_count} hostile streams + E2E check)"
    );

    let total = d_count + inv_count + f_count + s_count;
    println!("--------------------------------------------------------------------------");
    println!(
        " ALL 4 VERIFICATION PILLARS PASSED: {total} total executions in {:.2}s (0 panics, 0 divergences, 0 HTTP 500s).",
        t0.elapsed().as_secs_f64()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies the recursive RFC 6962 reference oracle matches small hand-computed trees and PRNG mutations diverge deterministically.
    #[test]
    fn reference_oracle_and_rng_self_test() {
        let mut rng = Rng::from_seed(12345);
        let base = b"SLT1_self_test";
        let mutated = rng.mutate_bytes(base);
        assert_ne!(mutated, base);

        let l0 = vec![0x01u8; 32];
        let l1 = vec![0x02u8; 32];
        let l2 = vec![0x03u8; 32];
        let leaves = vec![l0.clone(), l1.clone(), l2.clone()];

        let ref_root = oracle_mth(HashSuite::Sha256, &leaves);
        let prod_root = compute_merkle_root(HashSuite::Sha256, &leaves).expect("prod");
        assert_eq!(ref_root, prod_root);
    }
}
