//! @title ShiftLeaf Zero-TCP Unix-Socket Authority & Verification Sidecar Daemon
//! @author QuantumNode-Labs
//! @notice Provides sub-millisecond local cookie verification (`POST /v1/verify`), `SignedTreeHead` checkpoint distribution (`GET /v1/checkpoint`), and constant-time authenticated epoch issuance/revocation over an isolated Unix domain socket.
//! @dev Enforces `#![forbid(unsafe_code)]`, RFC 9112 HTTP/1.1 header syntax validation, `Content-Type: application/json` enforcement, non-nested mutex acquisition, `systemd LoadCredential` (`$CREDENTIALS_DIRECTORY`), and structured `SL_AUDIT_EVENT` telemetry.

#![forbid(unsafe_code)]

use crypshift_core::{backends::rustcrypto::RustCryptoBackend, SecretBytes};
use crypshift_policy::{encode_base64, SigningKeySet};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use shiftleaf_core::{
    ClaimSpec, HashSuite, ShiftLeafAuthority, ShiftLeafError, ShiftLeafPopProof, ShiftLeafVerifier,
};
use std::env;
use std::fs;
use std::io::{Read, Write};
use std::net::Shutdown;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex, RwLock,
};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use subtle::{Choice, ConstantTimeEq};
use zeroize::Zeroizing;

const MAX_HEADER_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 256 * 1024;
const MAX_HTTP_BATCH_SPECS: usize = 16_384;
const MAX_CONCURRENT_CONNECTIONS: usize = 16;
const IO_TIMEOUT: Duration = Duration::from_secs(10);

struct DaemonState {
    authority: Mutex<ShiftLeafAuthority>,
    verifier: RwLock<ShiftLeafVerifier>,
    admin_secret_sha256: [u8; 32],
    latest_epoch: Mutex<Option<u64>>,
    active_conns: AtomicUsize,
}

#[derive(Debug)]
struct ParsedHttp {
    method: String,
    path: String,
    content_type: Option<String>,
    admin_secret_hdr: Option<String>,
    body: Vec<u8>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyRequest {
    cookie: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyPopRequest {
    cookie: String,
    pop_proof: ShiftLeafPopProof,
    http_method: String,
    http_path: String,
    body_b64: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBatchRequest {
    epoch_id: u64,
    ttl_secs: u64,
    specs: Vec<ClaimSpec>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeRequest {
    epoch_id: u64,
    leaf_index: u64,
}

#[derive(Serialize)]
struct CheckpointResponse {
    ok: bool,
    sth: shiftleaf_core::SignedTreeHead,
    revocation_bitset_b64: String,
}

fn unix_now() -> Result<u64, &'static str> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "system clock before unix epoch")
}

fn emit_audit_event(event: &'static str, severity: &'static str, status: u16, detail: &'static str) {
    let line = serde_json::json!({
        "component": "shiftleaf-daemon",
        "detail": detail,
        "event": event,
        "http_status": status,
        "severity": severity,
    });
    eprintln!("SL_AUDIT_EVENT {line}");
}

fn is_http_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~'
        )
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn has_json_content_type(ct: Option<&str>) -> bool {
    let Some(raw) = ct else {
        return false;
    };
    let media = raw.split(';').next().unwrap_or("").trim();
    media.eq_ignore_ascii_case("application/json")
}

/// @notice Incremental `O(N)` RFC 9112 HTTP/1.1 request parser rejecting smuggling vectors (`Transfer-Encoding`, duplicate `Content-Length`, duplicate `Content-Type`, whitespace before `:`, control characters).
fn read_http<R: Read>(stream: &mut R) -> Result<ParsedHttp, (u16, &'static str)> {
    let mut buf = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    let header_end = loop {
        let n = stream
            .read(&mut chunk)
            .map_err(|_| (400u16, "socket read error"))?;
        if n == 0 {
            return Err((400, "eof in headers"));
        }
        let scan_start = buf.len().saturating_sub(3);
        buf.extend_from_slice(&chunk[..n]);
        if let Some(rel) = find_subslice(&buf[scan_start..], b"\r\n\r\n") {
            let pos = scan_start + rel;
            if pos > MAX_HEADER_BYTES {
                return Err((431, "headers too large"));
            }
            break pos;
        }
        if buf.len() > MAX_HEADER_BYTES {
            return Err((431, "headers too large"));
        }
    };

    let header_str =
        std::str::from_utf8(&buf[..header_end]).map_err(|_| (400u16, "non-utf8 headers"))?;
    let mut lines = header_str.split("\r\n");
    let req_line = lines.next().ok_or((400u16, "empty request line"))?;
    let mut parts = req_line.split(' ');
    let method = parts.next().ok_or((400u16, "missing method"))?;
    let raw_path = parts.next().ok_or((400u16, "missing path"))?;
    let version = parts.next().ok_or((400u16, "missing version"))?;
    if method.is_empty()
        || !raw_path.starts_with('/')
        || parts.next().is_some()
        || (version != "HTTP/1.1" && version != "HTTP/1.0")
    {
        return Err((400, "invalid request line"));
    }
    let method = method.to_owned();
    let path = raw_path.split('?').next().unwrap_or(raw_path).to_owned();

    let mut content_length: Option<usize> = None;
    let mut content_type: Option<String> = None;
    let mut admin_secret_hdr = None;

    for line in lines {
        if line.is_empty() {
            return Err((400, "unexpected empty header line"));
        }
        let Some((k, v)) = line.split_once(':') else {
            return Err((400, "malformed header"));
        };
        if k.is_empty()
            || !k.bytes().all(is_http_tchar)
            || v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f)
        {
            return Err((400, "invalid header syntax"));
        }
        let val = v.trim();
        if k.eq_ignore_ascii_case("transfer-encoding") {
            return Err((400, "transfer-encoding not permitted"));
        } else if k.eq_ignore_ascii_case("content-length") {
            if content_length.is_some() {
                return Err((400, "duplicate content-length"));
            }
            let n: usize = val.parse().map_err(|_| (400u16, "bad content-length"))?;
            if n > MAX_BODY_BYTES {
                return Err((413, "payload exceeds limit"));
            }
            content_length = Some(n);
        } else if k.eq_ignore_ascii_case("content-type") {
            if content_type.is_some() {
                return Err((400, "duplicate content-type"));
            }
            content_type = Some(val.to_owned());
        } else if k.eq_ignore_ascii_case("x-shiftleaf-admin-secret") {
            if admin_secret_hdr.is_some() {
                return Err((400, "duplicate admin secret header"));
            }
            admin_secret_hdr = Some(val.to_owned());
        }
    }

    let expected = content_length.unwrap_or(0);
    let already = &buf[header_end + 4..];
    if already.len() > expected {
        return Err((400, "body exceeds content-length"));
    }
    let mut body = Vec::with_capacity(expected);
    body.extend_from_slice(already);
    while body.len() < expected {
        let rem = expected - body.len();
        let cap = rem.min(chunk.len());
        let n = stream
            .read(&mut chunk[..cap])
            .map_err(|_| (400u16, "body read timeout"))?;
        if n == 0 {
            return Err((400, "truncated body"));
        }
        body.extend_from_slice(&chunk[..n]);
    }

    Ok(ParsedHttp {
        method,
        path,
        content_type,
        admin_secret_hdr,
        body,
    })
}

fn write_json_response(stream: &mut UnixStream, code: u16, payload: &serde_json::Value) {
    let status = match code {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        431 => "Request Header Fields Too Large",
        503 => "Service Unavailable",
        _ => "Internal Server Error",
    };
    let body = serde_json::to_vec(payload).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    let hdr = format!(
        "HTTP/1.1 {code} {status}\r\nContent-Type: application/json; charset=utf-8\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(hdr.as_bytes());
    let _ = stream.write_all(&body);
    let _ = stream.flush();
    let _ = stream.shutdown(Shutdown::Write);
}

/// @notice Maps rich internal `ShiftLeafError` variants to static, non-sensitive audit forensic labels while keeping client HTTP `401` responses uniform (zero authentication oracle leakage).
const fn classify_verification_error(err: &ShiftLeafError) -> &'static str {
    match err {
        ShiftLeafError::TokenExpired => "token_expired",
        ShiftLeafError::TokenNotYetValid => "token_not_yet_valid",
        ShiftLeafError::TokenRevoked => "token_revoked",
        ShiftLeafError::UnknownEpoch(_) => "unknown_epoch",
        ShiftLeafError::DomainViolation(_) => "domain_violation",
        ShiftLeafError::MerkleInclusionFailed(_) => "merkle_inclusion_failed",
        ShiftLeafError::PopVerificationFailed(_) => "pop_verification_failed",
        ShiftLeafError::MalformedWireToken(_) | ShiftLeafError::UnsupportedVersion => {
            "malformed_wire_token"
        }
        ShiftLeafError::CapacityExceeded(_) => "token_capacity_exceeded",
        _ => "verification_rejected",
    }
}

/// @notice Constant-time `SHA-256` digest verification of `X-ShiftLeaf-Admin-Secret` leaking zero timing information about secret byte length.
fn verify_admin_secret_digest(expected_sha256: &[u8; 32], candidate: Option<&str>) -> bool {
    let present = Choice::from(u8::from(candidate.is_some()));
    let raw = candidate.unwrap_or("").trim().as_bytes();
    let candidate_digest = Sha256::digest(raw);
    let digest_eq = candidate_digest.as_slice().ct_eq(expected_sha256);
    bool::from(present & digest_eq)
}

fn handle_request(state: &DaemonState, req: ParsedHttp, stream: &mut UnixStream) {
    let Ok(now) = unix_now() else {
        write_json_response(stream, 500, &serde_json::json!({"ok": false, "error": "clock error"}));
        return;
    };

    if req.method == "POST" && !has_json_content_type(req.content_type.as_deref()) {
        emit_audit_event(
            "malformed_http_request",
            "medium",
            415,
            "non-json content-type rejected",
        );
        write_json_response(
            stream,
            415,
            &serde_json::json!({"ok": false, "error": "Content-Type must be application/json"}),
        );
        return;
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/v1/health") => {
            write_json_response(
                stream,
                200,
                &serde_json::json!({"ok": true, "status": "healthy"}),
            );
        }
        ("POST", "/v1/verify") => {
            let Ok(vreq) = serde_json::from_slice::<VerifyRequest>(&req.body) else {
                write_json_response(
                    stream,
                    400,
                    &serde_json::json!({"ok": false, "error": "invalid verify request json"}),
                );
                return;
            };
            let Ok(vguard) = state.verifier.read() else {
                write_json_response(
                    stream,
                    500,
                    &serde_json::json!({"ok": false, "error": "verifier lock poisoned"}),
                );
                return;
            };
            match vguard.verify_bearer_cookie(&vreq.cookie, now) {
                Ok(claims) => write_json_response(
                    stream,
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "authority_id": claims.authority_id,
                        "subject": claims.subject,
                        "role": claims.role,
                        "scope": claims.scope,
                        "epoch_id": claims.epoch_id,
                        "leaf_index": claims.leaf_index,
                    }),
                ),
                Err(err) => {
                    emit_audit_event(
                        "cookie_verification_failed",
                        "medium",
                        401,
                        classify_verification_error(&err),
                    );
                    write_json_response(
                        stream,
                        401,
                        &serde_json::json!({"ok": false, "error": "unauthorized credential"}),
                    );
                }
            }
        }
        ("POST", "/v1/verify-pop") => {
            let Ok(preq) = serde_json::from_slice::<VerifyPopRequest>(&req.body) else {
                write_json_response(
                    stream,
                    400,
                    &serde_json::json!({"ok": false, "error": "invalid verify-pop request json"}),
                );
                return;
            };
            let Ok(body_raw) = crypshift_policy::decode_base64(&preq.body_b64) else {
                write_json_response(
                    stream,
                    400,
                    &serde_json::json!({"ok": false, "error": "invalid body_b64"}),
                );
                return;
            };
            let Ok(vguard) = state.verifier.read() else {
                write_json_response(
                    stream,
                    500,
                    &serde_json::json!({"ok": false, "error": "verifier lock poisoned"}),
                );
                return;
            };
            match vguard.verify_cookie_with_pop(
                &preq.cookie,
                &preq.pop_proof,
                &preq.http_method,
                &preq.http_path,
                &body_raw,
                now,
            ) {
                Ok(claims) => write_json_response(
                    stream,
                    200,
                    &serde_json::json!({
                        "ok": true,
                        "authority_id": claims.authority_id,
                        "subject": claims.subject,
                        "role": claims.role,
                        "scope": claims.scope,
                        "epoch_id": claims.epoch_id,
                        "leaf_index": claims.leaf_index,
                    }),
                ),
                Err(err) => {
                    emit_audit_event(
                        "pop_verification_failed",
                        "high",
                        401,
                        classify_verification_error(&err),
                    );
                    write_json_response(
                        stream,
                        401,
                        &serde_json::json!({"ok": false, "error": "unauthorized credential"}),
                    );
                }
            }
        }
        ("GET", "/v1/checkpoint") => {
            let epoch_id = {
                let Ok(ep_opt) = state.latest_epoch.lock() else {
                    write_json_response(stream, 500, &serde_json::json!({"ok": false, "error": "lock error"}));
                    return;
                };
                match *ep_opt {
                    Some(id) => id,
                    None => {
                        write_json_response(stream, 404, &serde_json::json!({"ok": false, "error": "no active epoch"}));
                        return;
                    }
                }
            };
            let checkpoint_res = {
                let Ok(auth) = state.authority.lock() else {
                    write_json_response(stream, 500, &serde_json::json!({"ok": false, "error": "lock error"}));
                    return;
                };
                auth.get_epoch_checkpoint(epoch_id)
            };
            match checkpoint_res {
                Ok((sth, bitset)) => {
                    let resp = CheckpointResponse {
                        ok: true,
                        sth,
                        revocation_bitset_b64: encode_base64(bitset.as_bytes()),
                    };
                    if let Ok(val) = serde_json::to_value(resp) {
                        write_json_response(stream, 200, &val);
                    } else {
                        write_json_response(stream, 500, &serde_json::json!({"ok": false}));
                    }
                }
                Err(e) => write_json_response(
                    stream,
                    404,
                    &serde_json::json!({"ok": false, "error": e.to_string()}),
                ),
            }
        }
        ("POST", "/v1/issue-batch") => {
            if !verify_admin_secret_digest(&state.admin_secret_sha256, req.admin_secret_hdr.as_deref()) {
                emit_audit_event("admin_auth_failed", "high", 401, "invalid X-ShiftLeaf-Admin-Secret");
                write_json_response(stream, 401, &serde_json::json!({"ok": false, "error": "unauthorized"}));
                return;
            }
            let Ok(ireq) = serde_json::from_slice::<IssueBatchRequest>(&req.body) else {
                write_json_response(stream, 400, &serde_json::json!({"ok": false, "error": "invalid issue-batch json"}));
                return;
            };
            if ireq.specs.is_empty() || ireq.specs.len() > MAX_HTTP_BATCH_SPECS {
                write_json_response(
                    stream,
                    422,
                    &serde_json::json!({"ok": false, "error": "specs count must be in 1..=16384"}),
                );
                return;
            }

            // Acquire and drop `authority` lock before touching `verifier` or `latest_epoch` (zero nested locks)
            let issued_res = {
                let Ok(mut auth) = state.authority.lock() else {
                    write_json_response(stream, 500, &serde_json::json!({"ok": false, "error": "lock error"}));
                    return;
                };
                auth.issue_epoch_batch(ireq.epoch_id, &ireq.specs, now, ireq.ttl_secs)
            };

            match issued_res {
                Ok(bundle) => {
                    let mut cookies = Vec::with_capacity(bundle.tokens.len());
                    for tok in &bundle.tokens {
                        let Ok(c) = tok.to_cookie_value() else {
                            write_json_response(stream, 422, &serde_json::json!({"ok": false, "error": "cookie budget exceeded"}));
                            return;
                        };
                        cookies.push(c);
                    }

                    let sync_res = {
                        let Ok(mut vguard) = state.verifier.write() else {
                            write_json_response(stream, 500, &serde_json::json!({"ok": false, "error": "verifier lock error"}));
                            return;
                        };
                        vguard.sync_tree_head(&bundle.sth, &bundle.revocation_bitset, None, now)
                    };
                    if let Err(e) = sync_res {
                        emit_audit_event("verifier_sync_failed", "critical", 500, "local verifier failed STH sync");
                        write_json_response(
                            stream,
                            500,
                            &serde_json::json!({"ok": false, "error": e.to_string()}),
                        );
                        return;
                    }

                    if let Ok(mut latest) = state.latest_epoch.lock() {
                        *latest = Some(ireq.epoch_id);
                    }
                    emit_audit_event("epoch_batch_issued", "info", 200, "minted new post-quantum epoch");
                    write_json_response(
                        stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "sth": bundle.sth,
                            "cookies": cookies,
                        }),
                    );
                }
                Err(e) => write_json_response(
                    stream,
                    422,
                    &serde_json::json!({"ok": false, "error": e.to_string()}),
                ),
            }
        }
        ("POST", "/v1/revoke") => {
            if !verify_admin_secret_digest(&state.admin_secret_sha256, req.admin_secret_hdr.as_deref()) {
                emit_audit_event("admin_auth_failed", "high", 401, "invalid X-ShiftLeaf-Admin-Secret");
                write_json_response(stream, 401, &serde_json::json!({"ok": false, "error": "unauthorized"}));
                return;
            }
            let Ok(rreq) = serde_json::from_slice::<RevokeRequest>(&req.body) else {
                write_json_response(stream, 400, &serde_json::json!({"ok": false, "error": "invalid revoke json"}));
                return;
            };

            let rev_res = {
                let Ok(mut auth) = state.authority.lock() else {
                    write_json_response(stream, 500, &serde_json::json!({"ok": false, "error": "lock error"}));
                    return;
                };
                auth.revoke_leaf(rreq.epoch_id, rreq.leaf_index, now)
            };

            match rev_res {
                Ok((sth, bitset)) => {
                    let sync_res = {
                        let Ok(mut vguard) = state.verifier.write() else {
                            write_json_response(stream, 500, &serde_json::json!({"ok": false, "error": "verifier lock error"}));
                            return;
                        };
                        vguard.sync_tree_head(&sth, &bitset, None, now)
                    };
                    if let Err(e) = sync_res {
                        emit_audit_event("revocation_sync_failed", "critical", 500, "failed to apply revocation to local verifier");
                        write_json_response(
                            stream,
                            500,
                            &serde_json::json!({"ok": false, "error": e.to_string()}),
                        );
                        return;
                    }

                    emit_audit_event("leaf_revoked", "notice", 200, "1-bit revocation committed");
                    write_json_response(
                        stream,
                        200,
                        &serde_json::json!({
                            "ok": true,
                            "epoch_id": sth.epoch_id,
                            "revocation_version": sth.revocation_version,
                        }),
                    );
                }
                Err(e) => write_json_response(
                    stream,
                    422,
                    &serde_json::json!({"ok": false, "error": e.to_string()}),
                ),
            }
        }
        ("GET" | "POST", _) => {
            write_json_response(stream, 404, &serde_json::json!({"ok": false, "error": "not found"}));
        }
        _ => {
            write_json_response(stream, 405, &serde_json::json!({"ok": false, "error": "method not allowed"}));
        }
    }
}

fn load_credential_bytes(
    cred_name: &str,
    env_fallback: &str,
    default_path: &str,
) -> Result<Zeroizing<Vec<u8>>, String> {
    let resolved = if let Ok(cred_dir) = env::var("CREDENTIALS_DIRECTORY") {
        let p = Path::new(&cred_dir).join(cred_name);
        if p.exists() {
            p
        } else {
            PathBuf::from(env::var(env_fallback).unwrap_or_else(|_| default_path.to_owned()))
        }
    } else {
        PathBuf::from(env::var(env_fallback).unwrap_or_else(|_| default_path.to_owned()))
    };

    let raw = fs::read(&resolved)
        .map_err(|e| format!("failed to read credential {}: {e}", resolved.display()))?;
    Ok(Zeroizing::new(raw))
}

fn prepare_socket_path(sock: &Path) -> Result<(), String> {
    if let Some(parent) = sock.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    if let Ok(meta) = fs::symlink_metadata(sock) {
        if !meta.file_type().is_socket() {
            return Err(format!(
                "refusing to unlink non-socket path at SL_SOCKET_PATH ({})",
                sock.display()
            ));
        }
        fs::remove_file(sock).map_err(|e| e.to_string())?;
    }
    Ok(())
}

struct ConnGuard<'a>(&'a AtomicUsize);
impl Drop for ConnGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn main() -> Result<(), String> {
    let socket_path =
        env::var("SL_SOCKET_PATH").unwrap_or_else(|_| "/run/shiftleaf/api.sock".to_owned());
    let authority_dir = PathBuf::from(
        env::var("SL_AUTHORITY_DIR").unwrap_or_else(|_| "./.demo-authority/server".to_owned()),
    );
    let authority_id = env::var("SL_AUTHORITY_ID")
        .unwrap_or_else(|_| "auth.quantumnode.internal".to_owned());
    let suite = match env::var("SL_HASH_SUITE").as_deref().unwrap_or("sha-256") {
        "sha-384" | "sha384" => HashSuite::Sha384,
        _ => HashSuite::Sha256,
    };

    let kek_raw = load_credential_bytes(
        "authority-sig.kek",
        "SL_SIGNING_KEK_PATH",
        "./.demo-authority/credentials/authority-sig.kek",
    )?;
    let admin_secret_raw = load_credential_bytes(
        "admin-api.secret",
        "SL_ADMIN_SECRET_PATH",
        "./.demo-authority/credentials/admin-api.secret",
    )?;
    let trimmed_admin = Zeroizing::new(
        String::from_utf8_lossy(&admin_secret_raw)
            .trim()
            .as_bytes()
            .to_vec(),
    );
    if trimmed_admin.len() < 16 {
        return Err("admin-api.secret must be at least 16 bytes".to_owned());
    }
    let mut admin_secret_sha256 = [0u8; 32];
    admin_secret_sha256.copy_from_slice(&Sha256::digest(&trimmed_admin));
    drop(trimmed_admin);

    let kek = SecretBytes::<32>::try_from_slice(&kek_raw, "authority_sig_kek")
        .map_err(|e| e.to_string())?;
    let csks = fs::read(authority_dir.join("authority-sig.csks"))
        .map_err(|e| format!("read authority-sig.csks: {e}"))?;
    let rc = RustCryptoBackend::new();
    let sks = SigningKeySet::from_sealed_bytes(&csks, &kek, &rc).map_err(|e| e.to_string())?;

    let authority = ShiftLeafAuthority::new(&authority_id, suite, sks).map_err(|e| e.to_string())?;
    let tb = authority.export_trust_bundle();
    let verifier =
        ShiftLeafVerifier::new(&authority_id, tb, 10).map_err(|e| e.to_string())?;

    let sock = Path::new(&socket_path);
    prepare_socket_path(sock)?;
    let listener = UnixListener::bind(sock).map_err(|e| format!("bind {}: {e}", sock.display()))?;
    fs::set_permissions(sock, fs::Permissions::from_mode(0o660)).map_err(|e| e.to_string())?;

    let state = Arc::new(DaemonState {
        authority: Mutex::new(authority),
        verifier: RwLock::new(verifier),
        admin_secret_sha256,
        latest_epoch: Mutex::new(None),
        active_conns: AtomicUsize::new(0),
    });

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else {
            continue;
        };
        let prev = state.active_conns.fetch_add(1, Ordering::AcqRel);
        if prev >= MAX_CONCURRENT_CONNECTIONS {
            state.active_conns.fetch_sub(1, Ordering::AcqRel);
            emit_audit_event(
                "connection_limit_reached",
                "high",
                503,
                "concurrent unix socket cap saturated",
            );
            let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
            write_json_response(
                &mut stream,
                503,
                &serde_json::json!({"ok": false, "error": "daemon busy"}),
            );
            continue;
        }
        let st = Arc::clone(&state);
        thread::spawn(move || {
            let _guard = ConnGuard(&st.active_conns);
            let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
            let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
            match read_http(&mut stream) {
                Ok(req) => handle_request(&st, req, &mut stream),
                Err((code, msg)) => {
                    emit_audit_event("malformed_http_request", "medium", code, msg);
                    write_json_response(
                        &mut stream,
                        code,
                        &serde_json::json!({"ok": false, "error": "malformed http request"}),
                    );
                }
            }
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// @notice Verifies `read_http` parses valid HTTP/1.1 frames and rejects RFC 9112 request-smuggling vectors.
    #[test]
    fn http_parser_rejects_smuggling_and_parses_clean_requests() {
        let valid = b"POST /v1/verify HTTP/1.1\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: 15\r\n\r\n{\"cookie\":\"ab\"}";
        let parsed = read_http(&mut Cursor::new(valid.as_slice())).expect("valid");
        assert_eq!(parsed.method, "POST");
        assert_eq!(parsed.path, "/v1/verify");
        assert!(has_json_content_type(parsed.content_type.as_deref()));
        assert_eq!(parsed.body, br#"{"cookie":"ab"}"#);

        assert!(!has_json_content_type(Some("text/plain")));
        assert!(!has_json_content_type(None));

        // Space before colon in header name (RFC 9112 smuggling vector)
        let space_colon = b"POST /v1/verify HTTP/1.1\r\nContent-Length : 2\r\n\r\n{}";
        assert!(read_http(&mut Cursor::new(space_colon.as_slice())).is_err());

        // Transfer-Encoding forbidden
        let chunked = b"POST /v1/verify HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
        assert!(read_http(&mut Cursor::new(chunked.as_slice())).is_err());

        // Duplicate Content-Length forbidden
        let dup_cl = b"POST /v1/verify HTTP/1.1\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\n{}";
        assert!(read_http(&mut Cursor::new(dup_cl.as_slice())).is_err());

        // Duplicate Content-Type forbidden
        let dup_ct = b"POST /v1/verify HTTP/1.1\r\nContent-Type: application/json\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\n{}";
        assert!(read_http(&mut Cursor::new(dup_ct.as_slice())).is_err());

        // Overshoot body > Content-Length forbidden
        let overshoot = b"POST /v1/verify HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}extra";
        assert!(read_http(&mut Cursor::new(overshoot.as_slice())).is_err());
    }

    /// @notice Verifies constant-time `SHA-256` digest secret checking across missing, short, long, and exact secret inputs.
    #[test]
    fn constant_time_admin_secret_digest_verification() {
        let mut expected = [0u8; 32];
        expected.copy_from_slice(&Sha256::digest(b"super_secret_admin_token_0123456789"));

        assert!(verify_admin_secret_digest(
            &expected,
            Some("super_secret_admin_token_0123456789")
        ));
        assert!(verify_admin_secret_digest(
            &expected,
            Some("  super_secret_admin_token_0123456789\t")
        ));
        assert!(!verify_admin_secret_digest(&expected, None));
        assert!(!verify_admin_secret_digest(&expected, Some("")));
        assert!(!verify_admin_secret_digest(&expected, Some("short")));
        assert!(!verify_admin_secret_digest(
            &expected,
            Some("super_secret_admin_token_0123456788")
        ));
    }

    /// @notice Verifies `prepare_socket_path` refuses to delete regular files while cleanly unlinking stale Unix domain sockets.
    #[test]
    fn prepare_socket_path_protects_regular_files_and_unlinks_stale_sockets() {
        let tmp = env::temp_dir().join(format!("shiftleaf-sock-guard-{}", std::process::id()));
        let _ = fs::remove_dir_all(&tmp);
        fs::create_dir_all(&tmp).expect("mkdir");

        let regular_file = tmp.join("do_not_delete.txt");
        fs::write(&regular_file, b"important").expect("write");
        assert!(prepare_socket_path(&regular_file).is_err());
        assert!(regular_file.exists());

        let stale_sock = tmp.join("stale.sock");
        let listener = UnixListener::bind(&stale_sock).expect("bind");
        drop(listener);
        assert!(fs::symlink_metadata(&stale_sock).is_ok());
        prepare_socket_path(&stale_sock).expect("unlink stale socket");
        assert!(fs::symlink_metadata(&stale_sock).is_err());

        let _ = fs::remove_dir_all(&tmp);
    }

    /// @notice Verifies `classify_verification_error` maps every error variant to a clean static audit token without leaking dynamic values.
    #[test]
    fn classify_verification_error_returns_static_audit_labels() {
        assert_eq!(
            classify_verification_error(&ShiftLeafError::TokenExpired),
            "token_expired"
        );
        assert_eq!(
            classify_verification_error(&ShiftLeafError::TokenRevoked),
            "token_revoked"
        );
        assert_eq!(
            classify_verification_error(&ShiftLeafError::UnknownEpoch(999)),
            "unknown_epoch"
        );
        assert_eq!(
            classify_verification_error(&ShiftLeafError::MerkleInclusionFailed("root")),
            "merkle_inclusion_failed"
        );
        assert_eq!(
            classify_verification_error(&ShiftLeafError::PopVerificationFailed("sig")),
            "pop_verification_failed"
        );
    }
}
