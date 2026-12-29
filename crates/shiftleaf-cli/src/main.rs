//! @title ShiftLeaf Authority & Benchmark Command-Line Interface (`shiftleaf`)
//! @author QuantumNode-Labs
//! @notice Implements `keygen`, `issue-batch`, `verify`, `revoke`, and `bench` commands for sub-kilobyte Post-Quantum Merkle Tree Credentials.
//! @dev Enforces `#![forbid(unsafe_code)]`, crash-safe atomic file + parent-directory `fsync`, and `0400`/`0700` secret custody permissions.

#![forbid(unsafe_code)]

use crypshift_core::{backends::rustcrypto::RustCryptoBackend, SecretBytes};
use crypshift_policy::{
    encode_base64, PublicTrustBundle, SigningKeySet, TokenValidationOptions,
};
use serde::{Deserialize, Serialize};
use shiftleaf_core::{
    build_cat5_hybrid_engine, hex_decode_canonical_lower, hex_encode, ClaimSpec, HashSuite,
    MerkleTree, RevocationBitset, ShiftLeafAuthority, ShiftLeafToken, ShiftLeafVerifier,
    SignedTreeHead,
};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

/// @notice Persisted JSON manifest of issued `SLT1` cookie tokens for inspection and offline testing.
#[derive(Serialize, Deserialize)]
struct IssuedTokensManifest {
    epoch_id: u64,
    authority_id: String,
    hash_suite: HashSuite,
    count: usize,
    sample_cookie_bytes: usize,
    cookies: Vec<String>,
}

/// @notice Atomically writes `data` to `path` with explicit Unix `mode`, temporary-file `fsync`, atomic `rename`, and parent-directory `fsync`.
/// @dev Removes orphaned `.tmp.*` files if any write or sync call fails (`ENOSPC` safe).
fn atomic_write_with_dir_fsync(path: &Path, data: &[u8], mode: u32) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "target path has no parent directory".to_owned())?;
    fs::create_dir_all(parent).map_err(|e| e.to_string())?;

    let mut rnd = [0u8; 6];
    getrandom::getrandom(&mut rnd).map_err(|_| "csprng failure".to_owned())?;
    let tmp_name = format!(
        ".tmp.{}.{}",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("artifact"),
        hex_encode(&rnd)
    );
    let tmp_path = parent.join(tmp_name);

    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(mode)
        .open(&tmp_path)
        .map_err(|e| format!("open tmp {}: {e}", tmp_path.display()))?;

    let res = (|| -> Result<(), String> {
        f.write_all(data).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| format!("file fsync: {e}"))?;
        drop(f);
        fs::rename(&tmp_path, path).map_err(|e| format!("atomic rename: {e}"))?;
        Ok(())
    })();

    if let Err(err) = res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    let dir_file = File::open(parent).map_err(|e| format!("open parent dir: {e}"))?;
    dir_file
        .sync_all()
        .map_err(|e| format!("parent dir fsync: {e}"))?;
    Ok(())
}

fn ensure_dir_0700(p: &Path) -> Result<(), String> {
    fs::create_dir_all(p).map_err(|e| e.to_string())?;
    fs::set_permissions(p, fs::Permissions::from_mode(0o700)).map_err(|e| e.to_string())
}

fn unix_now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| e.to_string())
}

fn parse_flag(args: &[String], flag: &str) -> Option<String> {
    args.windows(2)
        .find(|w| w[0] == flag)
        .map(|w| w[1].clone())
}

fn parse_suite(raw: Option<String>) -> Result<HashSuite, String> {
    match raw.as_deref().unwrap_or("sha-256") {
        "sha-256" | "sha256" => Ok(HashSuite::Sha256),
        "sha-384" | "sha384" => Ok(HashSuite::Sha384),
        other => Err(format!("unsupported --suite '{other}' (expected sha-256 or sha-384)")),
    }
}

fn load_sealed_signing_keyset(authority_dir: &Path, creds_dir: &Path) -> Result<SigningKeySet, String> {
    let raw_kek = Zeroizing::new(
        fs::read(creds_dir.join("authority-sig.kek"))
            .map_err(|e| format!("read authority-sig.kek: {e}"))?,
    );
    let kek = SecretBytes::<32>::try_from_slice(&raw_kek, "authority_sig_kek")
        .map_err(|e| e.to_string())?;
    let sealed = fs::read(authority_dir.join("authority-sig.csks"))
        .map_err(|e| format!("read authority-sig.csks: {e}"))?;
    let rc = RustCryptoBackend::new();
    SigningKeySet::from_sealed_bytes(&sealed, &kek, &rc).map_err(|e| e.to_string())
}

fn cmd_keygen(args: &[String]) -> Result<(), String> {
    let authority_dir = PathBuf::from(
        parse_flag(args, "--authority-dir")
            .unwrap_or_else(|| "./.demo-authority/server".to_owned()),
    );
    let creds_dir = PathBuf::from(
        parse_flag(args, "--credentials-dir")
            .unwrap_or_else(|| "./.demo-authority/credentials".to_owned()),
    );

    fs::create_dir_all(&authority_dir).map_err(|e| e.to_string())?;
    ensure_dir_0700(&creds_dir)?;

    let engine = build_cat5_hybrid_engine().map_err(|e| e.to_string())?;
    let mut sks = SigningKeySet::new();
    let kid = sks
        .generate_and_set_primary(&engine)
        .map_err(|e| e.to_string())?;

    let mut raw_kek = Zeroizing::new([0u8; 32]);
    let mut admin_secret = Zeroizing::new([0u8; 32]);
    getrandom::getrandom(raw_kek.as_mut_slice()).map_err(|_| "csprng failure".to_owned())?;
    getrandom::getrandom(admin_secret.as_mut_slice()).map_err(|_| "csprng failure".to_owned())?;

    let kek = SecretBytes::<32>::try_from_slice(raw_kek.as_slice(), "authority_sig_kek")
        .map_err(|e| e.to_string())?;
    let rc = RustCryptoBackend::new();
    let sealed = sks.to_sealed_bytes(&kek, &rc).map_err(|e| e.to_string())?;

    let tb_json = sks
        .export_public_trust_bundle()
        .to_json_string()
        .map_err(|e| e.to_string())?;

    atomic_write_with_dir_fsync(&creds_dir.join("authority-sig.kek"), raw_kek.as_slice(), 0o400)?;
    atomic_write_with_dir_fsync(
        &creds_dir.join("admin-api.secret"),
        hex_encode(admin_secret.as_slice()).as_bytes(),
        0o400,
    )?;
    atomic_write_with_dir_fsync(&authority_dir.join("authority-sig.csks"), &sealed, 0o600)?;
    atomic_write_with_dir_fsync(
        &authority_dir.join("trust-bundle.json"),
        tb_json.as_bytes(),
        0o644,
    )?;

    println!("ShiftLeaf Authority Initialized (NIST Category 5 Hybrid: Ed25519 + ML-DSA-87)");
    println!("  Authority KeyId : {}", kid.to_hex());
    println!("  Trust Bundle    : {}", authority_dir.join("trust-bundle.json").display());
    println!("  Credentials Dir : {} (0700, LoadCredential-ready)", creds_dir.display());
    Ok(())
}

fn cmd_issue_batch(args: &[String]) -> Result<(), String> {
    let authority_dir = PathBuf::from(
        parse_flag(args, "--authority-dir")
            .unwrap_or_else(|| "./.demo-authority/server".to_owned()),
    );
    let creds_dir = PathBuf::from(
        parse_flag(args, "--credentials-dir")
            .unwrap_or_else(|| "./.demo-authority/credentials".to_owned()),
    );
    let out_dir = PathBuf::from(
        parse_flag(args, "--out-dir").unwrap_or_else(|| "./.demo-authority/epoch".to_owned()),
    );
    let authority_id = parse_flag(args, "--authority-id")
        .unwrap_or_else(|| "auth.quantumnode.internal".to_owned());
    let suite = parse_suite(parse_flag(args, "--suite"))?;
    let epoch_id: u64 = parse_flag(args, "--epoch")
        .unwrap_or_else(|| "1".to_owned())
        .parse()
        .map_err(|_| "invalid --epoch u64".to_owned())?;
    let count: usize = parse_flag(args, "--count")
        .unwrap_or_else(|| "1024".to_owned())
        .parse()
        .map_err(|_| "invalid --count usize".to_owned())?;
    if count == 0 || count > shiftleaf_core::MAX_TREE_LEAVES {
        return Err(format!(
            "--count must be in 1..={}",
            shiftleaf_core::MAX_TREE_LEAVES
        ));
    }
    let ttl_secs: u64 = parse_flag(args, "--ttl")
        .unwrap_or_else(|| "3600".to_owned())
        .parse()
        .map_err(|_| "invalid --ttl u64".to_owned())?;

    let sks = load_sealed_signing_keyset(&authority_dir, &creds_dir)?;
    let mut authority =
        ShiftLeafAuthority::new(&authority_id, suite, sks).map_err(|e| e.to_string())?;

    let specs: Vec<ClaimSpec> = (0..count)
        .map(|i| ClaimSpec {
            subject: format!("usr_{i:06}"),
            role: "authenticated".to_owned(),
            scope: "api:read api:write".to_owned(),
            pop_key_commitment: None,
        })
        .collect();

    let now = unix_now()?;
    let bundle = authority
        .issue_epoch_batch(epoch_id, &specs, now, ttl_secs)
        .map_err(|e| e.to_string())?;

    let mut cookies = Vec::with_capacity(bundle.tokens.len());
    for tok in &bundle.tokens {
        cookies.push(tok.to_cookie_value().map_err(|e| e.to_string())?);
    }
    let sample_len = cookies.first().map_or(0, String::len);

    fs::create_dir_all(&out_dir).map_err(|e| e.to_string())?;
    let sth_json = serde_json::to_string_pretty(&bundle.sth).map_err(|e| e.to_string())?;
    let manifest = IssuedTokensManifest {
        epoch_id,
        authority_id,
        hash_suite: suite,
        count,
        sample_cookie_bytes: sample_len,
        cookies,
    };
    let manifest_json = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?;

    atomic_write_with_dir_fsync(&out_dir.join("sth.json"), sth_json.as_bytes(), 0o644)?;
    atomic_write_with_dir_fsync(
        &out_dir.join("revocation.bin"),
        bundle.revocation_bitset.as_bytes(),
        0o644,
    )?;
    atomic_write_with_dir_fsync(&out_dir.join("leaf_hashes.json"), {
        let raw_hashes: Result<Vec<String>, String> = bundle
            .tokens
            .iter()
            .map(|t| t.compute_leaf_hash().map(|h| hex_encode(&h)).map_err(|e| e.to_string()))
            .collect();
        serde_json::to_vec(&raw_hashes?).map_err(|e| e.to_string())?
    }.as_slice(), 0o600)?;
    atomic_write_with_dir_fsync(&out_dir.join("tokens.json"), manifest_json.as_bytes(), 0o600)?;

    println!("Minted ShiftLeaf Epoch #{epoch_id} ({count} leaves, suite: {:?})", suite);
    println!("  Cookie Wire Size : {sample_len} B ({:.1}% of 4,096 B RFC 6265 limit)", (sample_len as f64 / 4096.0) * 100.0);
    println!("  Revocation Bitset: {} B", bundle.revocation_bitset.as_bytes().len());
    println!("  Signed Tree Head : {}", out_dir.join("sth.json").display());
    Ok(())
}

fn cmd_verify(args: &[String]) -> Result<(), String> {
    let authority_dir = PathBuf::from(
        parse_flag(args, "--authority-dir")
            .unwrap_or_else(|| "./.demo-authority/server".to_owned()),
    );
    let epoch_dir = PathBuf::from(
        parse_flag(args, "--epoch-dir").unwrap_or_else(|| "./.demo-authority/epoch".to_owned()),
    );
    let cookie = parse_flag(args, "--cookie").ok_or_else(|| "--cookie <b64url> required".to_owned())?;

    let tb_str = fs::read_to_string(authority_dir.join("trust-bundle.json"))
        .map_err(|e| format!("read trust-bundle.json: {e}"))?;
    let tb = PublicTrustBundle::from_json_str(&tb_str).map_err(|e| e.to_string())?;

    let sth_str = fs::read_to_string(epoch_dir.join("sth.json"))
        .map_err(|e| format!("read sth.json: {e}"))?;
    let sth: SignedTreeHead = serde_json::from_str(&sth_str).map_err(|e| e.to_string())?;

    let rev_bytes = fs::read(epoch_dir.join("revocation.bin"))
        .map_err(|e| format!("read revocation.bin: {e}"))?;
    let bitset =
        RevocationBitset::from_bytes(sth.tree_size, &rev_bytes).map_err(|e| e.to_string())?;

    let now = unix_now()?;
    let mut verifier =
        ShiftLeafVerifier::new(&sth.authority_id, tb, 10).map_err(|e| e.to_string())?;
    verifier
        .sync_tree_head(&sth, &bitset, None, now)
        .map_err(|e| e.to_string())?;

    let t0 = Instant::now();
    let claims = verifier
        .verify_bearer_cookie(&cookie, now)
        .map_err(|e| e.to_string())?;
    let elapsed_us = t0.elapsed().as_secs_f64() * 1_000_000.0;

    println!("Token Verified ({elapsed_us:.2} us)");
    println!("  Subject    : {}", claims.subject);
    println!("  Role       : {}", claims.role);
    println!("  Scope      : {}", claims.scope);
    println!("  Epoch / Idx: {} / {}", claims.epoch_id, claims.leaf_index);
    Ok(())
}

fn cmd_revoke(args: &[String]) -> Result<(), String> {
    let authority_dir = PathBuf::from(
        parse_flag(args, "--authority-dir")
            .unwrap_or_else(|| "./.demo-authority/server".to_owned()),
    );
    let creds_dir = PathBuf::from(
        parse_flag(args, "--credentials-dir")
            .unwrap_or_else(|| "./.demo-authority/credentials".to_owned()),
    );
    let epoch_dir = PathBuf::from(
        parse_flag(args, "--epoch-dir").unwrap_or_else(|| "./.demo-authority/epoch".to_owned()),
    );
    let leaf_index: u64 = parse_flag(args, "--leaf-index")
        .ok_or_else(|| "--leaf-index <u64> required".to_owned())?
        .parse()
        .map_err(|_| "invalid --leaf-index".to_owned())?;

    let sks = load_sealed_signing_keyset(&authority_dir, &creds_dir)?;
    let engine = build_cat5_hybrid_engine().map_err(|e| e.to_string())?;
    let tb = sks.export_public_trust_bundle();

    let sth_path = epoch_dir.join("sth.json");
    let rev_path = epoch_dir.join("revocation.bin");

    let sth_str = fs::read_to_string(&sth_path).map_err(|e| e.to_string())?;
    let old_sth: SignedTreeHead = serde_json::from_str(&sth_str).map_err(|e| e.to_string())?;

    let rev_raw = fs::read(&rev_path).map_err(|e| e.to_string())?;
    let mut bitset =
        RevocationBitset::from_bytes(old_sth.tree_size, &rev_raw).map_err(|e| e.to_string())?;

    let now_raw = unix_now()?;
    // Cryptographically verify `old_sth` and `old_bitset` against the authority's own PublicTrustBundle BEFORE touching or re-signing!
    let verified_old_root = old_sth
        .verify(&engine, &tb, &old_sth.authority_id, &bitset, now_raw, 10)
        .map_err(|e| format!("refusing to revoke over unverified STH: {e}"))?;

    // Recompute Merkle root from persisted leaf hashes and assert constant-time equality against the signed STH root!
    let dlen = old_sth.hash_suite.digest_len();
    let lh_json: Vec<String> = serde_json::from_slice(
        &fs::read(epoch_dir.join("leaf_hashes.json")).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;
    let mut leaves = Vec::with_capacity(lh_json.len());
    for h in &lh_json {
        leaves.push(hex_decode_canonical_lower(h, dlen).map_err(|e| e.to_string())?);
    }
    let tree = MerkleTree::build(old_sth.hash_suite, leaves).map_err(|e| e.to_string())?;
    if tree.tree_size() != old_sth.tree_size || !bool::from(tree.root().ct_eq(&verified_old_root)) {
        return Err(
            "integrity violation: leaf_hashes.json root does not match verified SignedTreeHead"
                .to_owned(),
        );
    }

    bitset.revoke(leaf_index).map_err(|e| e.to_string())?;
    let next_rver = old_sth
        .revocation_version
        .checked_add(1)
        .ok_or_else(|| "revocation_version overflow".to_owned())?;

    let now = now_raw.max(old_sth.issued_at_unix);
    let new_sth = SignedTreeHead::sign(
        &engine,
        &sks,
        old_sth.hash_suite,
        &old_sth.authority_id,
        old_sth.epoch_id,
        tree.tree_size(),
        tree.root(),
        &bitset,
        next_rver,
        now,
        old_sth.expires_at_unix,
    )
    .map_err(|e| e.to_string())?;

    let new_sth_str = serde_json::to_string_pretty(&new_sth).map_err(|e| e.to_string())?;
    atomic_write_with_dir_fsync(&rev_path, bitset.as_bytes(), 0o644)?;
    atomic_write_with_dir_fsync(&sth_path, new_sth_str.as_bytes(), 0o644)?;

    println!(
        "Revoked leaf #{leaf_index} in epoch #{} (revocation_version = {})",
        new_sth.epoch_id, new_sth.revocation_version
    );
    Ok(())
}

fn cmd_bench() -> Result<(), String> {
    let engine = build_cat5_hybrid_engine().map_err(|e| e.to_string())?;
    let mut sks = SigningKeySet::new();
    let _ = sks
        .generate_and_set_primary(&engine)
        .map_err(|e| e.to_string())?;
    let tb = sks.export_public_trust_bundle();
    let now = 1_900_000_000u64;

    // 1. Classical Post-Quantum Compact JWT (`CS-PQC+JWT` with `Ed25519 + ML-DSA-87`)
    let jwt_claims = serde_json::json!({
        "iss": "auth.quantumnode.internal",
        "aud": "api.quantumnode.internal",
        "sub": "usr_000512",
        "role": "authenticated",
        "scope": "api:read api:write",
        "iat": now,
        "exp": now + 3600
    });
    let jwt_token = engine
        .issue_token_with_keyset(
            &sks,
            &serde_json::to_vec(&jwt_claims).map_err(|e| e.to_string())?,
        )
        .map_err(|e| e.to_string())?;

    let jwt_opts = TokenValidationOptions::new()
        .with_now(now + 5)
        .with_issuer("auth.quantumnode.internal")
        .with_audience("api.quantumnode.internal");

    let jwt_iters = 400usize;
    let t_jwt = Instant::now();
    for _ in 0..jwt_iters {
        let _ = engine
            .verify_token_with_trust_bundle(&tb, &jwt_token, &jwt_opts)
            .map_err(|e| e.to_string())?;
    }
    let jwt_verify_us = (t_jwt.elapsed().as_secs_f64() * 1_000_000.0) / (jwt_iters as f64);

    println!("==========================================================================================");
    println!(" ShiftLeaf Head-to-Head Post-Quantum Token Benchmark (NIST Category 5 Hybrid)");
    println!("==========================================================================================");
    println!(
        " {:<34} | {:>10} | {:>11} | {:>13} | {:>8}",
        "Credential Construction", "Cookie (B)", "4KB Fit?", "Verify (us)", "Speedup"
    );
    println!("------------------------------------------------------------------------------------------");
    println!(
        " {:<34} | {:>10} | {:>11} | {:>13.2} | {:>7.1}x",
        "CS-PQC+JWT (Ed25519 + ML-DSA-87)",
        jwt_token.len(),
        if jwt_token.len() <= 4096 { "YES" } else { "NO (exceeds)" },
        jwt_verify_us,
        1.0
    );

    for (suite, label) in [
        (HashSuite::Sha256, "ShiftLeaf SLT1 (SHA-256"),
        (HashSuite::Sha384, "ShiftLeaf SLT1 (SHA-384"),
    ] {
        for batch_size in [1usize, 64, 1_024, 16_384] {
            let mut sks_local = SigningKeySet::new();
            let _ = sks_local
                .generate_and_set_primary(&engine)
                .map_err(|e| e.to_string())?;
            let mut auth = ShiftLeafAuthority::new("auth.quantumnode.internal", suite, sks_local)
                .map_err(|e| e.to_string())?;
            let mut verifier =
                ShiftLeafVerifier::new("auth.quantumnode.internal", auth.export_trust_bundle(), 10)
                    .map_err(|e| e.to_string())?;

            let specs: Vec<ClaimSpec> = (0..batch_size)
                .map(|i| ClaimSpec {
                    subject: format!("usr_{i:06}"),
                    role: "authenticated".to_owned(),
                    scope: "api:read api:write".to_owned(),
                    pop_key_commitment: None,
                })
                .collect();

            let bundle = auth
                .issue_epoch_batch(1, &specs, now, 3600)
                .map_err(|e| e.to_string())?;
            verifier
                .sync_tree_head(&bundle.sth, &bundle.revocation_bitset, None, now)
                .map_err(|e| e.to_string())?;

            let sample_tok = &bundle.tokens[batch_size / 2];
            let sample_cookie = sample_tok.to_cookie_value().map_err(|e| e.to_string())?;
            let parsed = ShiftLeafToken::from_cookie_value(&sample_cookie).map_err(|e| e.to_string())?;

            let sl_iters = 5_000usize;
            let t_sl = Instant::now();
            for _ in 0..sl_iters {
                let _ = verifier
                    .verify_bearer_token(&parsed, now + 5)
                    .map_err(|e| e.to_string())?;
            }
            let sl_verify_us = (t_sl.elapsed().as_secs_f64() * 1_000_000.0) / (sl_iters as f64);
            let name = format!("{label}, N={batch_size})");
            println!(
                " {:<34} | {:>10} | {:>11} | {:>13.2} | {:>7.1}x",
                name,
                sample_cookie.len(),
                if sample_cookie.len() <= 4096 { "YES" } else { "NO" },
                sl_verify_us,
                jwt_verify_us / sl_verify_us.max(0.01)
            );
        }
    }
    println!("==========================================================================================");
    let _ = encode_base64(b"");
    Ok(())
}

fn print_usage() {
    eprintln!(
        "Usage: shiftleaf <command> [options]\n\
         Commands:\n\
           keygen       Initialize NIST Category 5 Hybrid authority keyset and trust-bundle.json\n\
           issue-batch  Mint an epoch batch of sub-kilobyte SLT1 cookie tokens and sign STH\n\
           verify       Verify a Base64url ShiftLeaf cookie offline against trust-bundle + STH\n\
           revoke       Revoke a leaf_index (1 bit) and re-sign the epoch SignedTreeHead\n\
           bench        Run empirical PQC JWT vs ShiftLeaf wire-size & verification benchmark"
    );
}

fn main() -> Result<(), String> {
    let args: Vec<String> = env::args().collect();
    let Some(cmd) = args.get(1).map(String::as_str) else {
        print_usage();
        return Err("missing subcommand".to_owned());
    };
    let rest = args.get(2..).unwrap_or(&[]);
    match cmd {
        "keygen" => cmd_keygen(rest),
        "issue-batch" => cmd_issue_batch(rest),
        "verify" => cmd_verify(rest),
        "revoke" => cmd_revoke(rest),
        "bench" => cmd_bench(),
        other => {
            print_usage();
            Err(format!("unknown subcommand '{other}'"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// @notice Verifies full end-to-end CLI workflow (`keygen -> issue-batch -> verify -> revoke -> verify rejected`) in an isolated temp directory.
    #[test]
    fn cli_end_to_end_keygen_issue_verify_and_revoke() {
        let tmp = env::temp_dir().join(format!("shiftleaf-cli-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        let auth_dir = tmp.join("server");
        let creds_dir = tmp.join("creds");
        let epoch_dir = tmp.join("epoch");

        cmd_keygen(&[
            "--authority-dir".to_owned(),
            auth_dir.to_str().unwrap().to_owned(),
            "--credentials-dir".to_owned(),
            creds_dir.to_str().unwrap().to_owned(),
        ])
        .expect("keygen");

        cmd_issue_batch(&[
            "--authority-dir".to_owned(),
            auth_dir.to_str().unwrap().to_owned(),
            "--credentials-dir".to_owned(),
            creds_dir.to_str().unwrap().to_owned(),
            "--out-dir".to_owned(),
            epoch_dir.to_str().unwrap().to_owned(),
            "--suite".to_owned(),
            "sha-384".to_owned(),
            "--count".to_owned(),
            "17".to_owned(),
        ])
        .expect("issue-batch");

        let manifest: IssuedTokensManifest = serde_json::from_slice(
            &fs::read(epoch_dir.join("tokens.json")).expect("read manifest"),
        )
        .expect("parse manifest");
        assert_eq!(manifest.cookies.len(), 17);

        // Leaf #5 verifies before revocation
        cmd_verify(&[
            "--authority-dir".to_owned(),
            auth_dir.to_str().unwrap().to_owned(),
            "--epoch-dir".to_owned(),
            epoch_dir.to_str().unwrap().to_owned(),
            "--cookie".to_owned(),
            manifest.cookies[5].clone(),
        ])
        .expect("verify leaf 5");

        // Revoke leaf #5
        cmd_revoke(&[
            "--authority-dir".to_owned(),
            auth_dir.to_str().unwrap().to_owned(),
            "--credentials-dir".to_owned(),
            creds_dir.to_str().unwrap().to_owned(),
            "--epoch-dir".to_owned(),
            epoch_dir.to_str().unwrap().to_owned(),
            "--leaf-index".to_owned(),
            "5".to_owned(),
        ])
        .expect("revoke leaf 5");

        // Leaf #5 now fails verification while leaf #6 remains valid
        assert!(cmd_verify(&[
            "--authority-dir".to_owned(),
            auth_dir.to_str().unwrap().to_owned(),
            "--epoch-dir".to_owned(),
            epoch_dir.to_str().unwrap().to_owned(),
            "--cookie".to_owned(),
            manifest.cookies[5].clone(),
        ])
        .is_err());

        cmd_verify(&[
            "--authority-dir".to_owned(),
            auth_dir.to_str().unwrap().to_owned(),
            "--epoch-dir".to_owned(),
            epoch_dir.to_str().unwrap().to_owned(),
            "--cookie".to_owned(),
            manifest.cookies[6].clone(),
        ])
        .expect("verify leaf 6 still valid");

        // Regression test: tampering with leaf_hashes.json on disk MUST cause cmd_revoke to abort without signing!
        let mut tampered_hashes: Vec<String> = serde_json::from_slice(
            &fs::read(epoch_dir.join("leaf_hashes.json")).expect("read hashes"),
        )
        .expect("parse hashes");
        let flipped = if tampered_hashes[0].starts_with('0') {
            format!("1{}", &tampered_hashes[0][1..])
        } else {
            format!("0{}", &tampered_hashes[0][1..])
        };
        tampered_hashes[0] = flipped;
        fs::write(
            epoch_dir.join("leaf_hashes.json"),
            serde_json::to_vec(&tampered_hashes).unwrap(),
        )
        .expect("write tampered hashes");

        assert!(
            cmd_revoke(&[
                "--authority-dir".to_owned(),
                auth_dir.to_str().unwrap().to_owned(),
                "--credentials-dir".to_owned(),
                creds_dir.to_str().unwrap().to_owned(),
                "--epoch-dir".to_owned(),
                epoch_dir.to_str().unwrap().to_owned(),
                "--leaf-index".to_owned(),
                "7".to_owned(),
            ])
            .is_err(),
            "cmd_revoke must refuse to sign when leaf_hashes.json disagrees with verified STH!"
        );

        let _ = fs::remove_dir_all(&tmp);
    }
}

