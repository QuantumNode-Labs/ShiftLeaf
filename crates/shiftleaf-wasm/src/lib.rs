//! @title ShiftLeaf WebAssembly Edge & Browser Verifier
//! @author QuantumNode-Labs
//! @notice Enables Cloudflare Workers, Edge Gateways, Service Workers, and browsers to pin an `Ed25519 + ML-DSA-87` `PublicTrustBundle`, sync `SignedTreeHead` checkpoints with RFC 6962 consistency checks, and verify `< 1 KB` `ShiftLeaf` bearer and asymmetric `PoP` cookies in linear memory.
//! @dev Enforces `#![forbid(unsafe_code)]` and `#![deny(missing_docs)]`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use crypshift_policy::{decode_base64, PublicTrustBundle};
use shiftleaf_core::{
    hex_decode_canonical_lower, RevocationBitset, ShiftLeafPopProof, ShiftLeafVerifier,
    SignedTreeHead,
};
use wasm_bindgen::prelude::*;

fn validate_js_unix(ts: f64) -> Result<u64, String> {
    if !ts.is_finite() || ts < 0.0 || ts > 9_007_199_254_740_991.0 || ts.fract() != 0.0 {
        return Err("invalid JavaScript integer UNIX timestamp".to_owned());
    }
    Ok(ts as u64)
}

fn sync_verifier_inner(
    verifier: &mut ShiftLeafVerifier,
    sth_json: &str,
    revocation_bitset_b64: &str,
    consistency_proof_hex_json: &str,
    now_unix: u64,
) -> Result<(), String> {
    let sth: SignedTreeHead =
        serde_json::from_str(sth_json).map_err(|e| format!("invalid STH JSON: {e}"))?;
    let rev_raw = decode_base64(revocation_bitset_b64)
        .map_err(|_| "invalid revocation_bitset_b64".to_owned())?;
    let bitset =
        RevocationBitset::from_bytes(sth.tree_size, &rev_raw).map_err(|e| e.to_string())?;

    let trimmed = consistency_proof_hex_json.trim();
    if trimmed.is_empty() || trimmed == "[]" {
        verifier
            .sync_tree_head(&sth, &bitset, None, now_unix)
            .map_err(|e| e.to_string())
    } else {
        let hex_nodes: Vec<String> = serde_json::from_str(trimmed)
            .map_err(|e| format!("invalid consistency proof JSON: {e}"))?;
        let dlen = sth.hash_suite.digest_len();
        let mut nodes = Vec::with_capacity(hex_nodes.len());
        for h in &hex_nodes {
            nodes.push(hex_decode_canonical_lower(h, dlen).map_err(|e| e.to_string())?);
        }
        verifier
            .sync_tree_head(&sth, &bitset, Some(&nodes), now_unix)
            .map_err(|e| e.to_string())
    }
}

/// @notice Stateful WebAssembly verifier caching `32/48 B` post-quantum verified Merkle roots and monotonic `1-bit` revocation bitsets.
#[wasm_bindgen]
pub struct WasmShiftLeafVerifier {
    inner: ShiftLeafVerifier,
}

#[wasm_bindgen]
impl WasmShiftLeafVerifier {
    /// @notice Initializes a new `WasmShiftLeafVerifier` pinned to `expected_authority_id` and `trust_bundle_json`.
    /// @param expected_authority_id Authority identifier string.
    /// @param trust_bundle_json Exported `CrypShift` `PublicTrustBundle` JSON.
    /// @param clock_skew_secs Allowed clock skew in whole seconds.
    /// @return Initialized `WasmShiftLeafVerifier`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        expected_authority_id: &str,
        trust_bundle_json: &str,
        clock_skew_secs: f64,
    ) -> Result<WasmShiftLeafVerifier, JsError> {
        let skew = validate_js_unix(clock_skew_secs).map_err(|e| JsError::new(&e))?;
        let tb = PublicTrustBundle::from_json_str(trust_bundle_json)
            .map_err(|e| JsError::new(&e.to_string()))?;
        let inner = ShiftLeafVerifier::new(expected_authority_id, tb, skew)
            .map_err(|e| JsError::new(&e.to_string()))?;
        Ok(Self { inner })
    }

    /// @notice Verifies an `Ed25519 + ML-DSA-87` `SignedTreeHead` JSON, its Base64 `RevocationBitset`, and an optional JSON array of lowercase hex consistency proof nodes.
    /// @param sth_json Serialized `SignedTreeHead` JSON.
    /// @param revocation_bitset_b64 Base64-encoded canonical revocation bitset bytes.
    /// @param consistency_proof_hex_json JSON array of lowercase hex sibling strings (`"[]"` if initial sync or same `tree_size`).
    /// @param now_unix Current UNIX timestamp in whole seconds.
    pub fn sync_tree_head(
        &mut self,
        sth_json: &str,
        revocation_bitset_b64: &str,
        consistency_proof_hex_json: &str,
        now_unix: f64,
    ) -> Result<(), JsError> {
        let now = validate_js_unix(now_unix).map_err(|e| JsError::new(&e))?;
        sync_verifier_inner(
            &mut self.inner,
            sth_json,
            revocation_bitset_b64,
            consistency_proof_hex_json,
            now,
        )
        .map_err(|e| JsError::new(&e))
    }

    /// @notice Verifies a sub-kilobyte Base64url `ShiftLeaf` bearer cookie in linear memory and returns verified `LeafClaims` JSON.
    /// @param cookie_b64url Unpadded Base64url `SLT1` cookie string.
    /// @param now_unix Current UNIX timestamp in whole seconds.
    /// @return Verified `LeafClaims` JSON string.
    pub fn verify_bearer_cookie(
        &self,
        cookie_b64url: &str,
        now_unix: f64,
    ) -> Result<String, JsError> {
        let now = validate_js_unix(now_unix).map_err(|e| JsError::new(&e))?;
        let claims = self
            .inner
            .verify_bearer_cookie(cookie_b64url, now)
            .map_err(|e| JsError::new(&e.to_string()))?;
        serde_json::to_string(&claims).map_err(|e| JsError::new(&e.to_string()))
    }

    /// @notice Verifies a sender-constrained Base64url `ShiftLeaf` cookie together with an asymmetric `Ed25519 + ML-DSA-87` `ShiftLeafPopProof` JSON using zero client secrets.
    /// @param cookie_b64url Unpadded Base64url `SLT1` cookie string.
    /// @param pop_proof_json Serialized `ShiftLeafPopProof` JSON.
    /// @param http_method HTTP verb (e.g. `"POST"`).
    /// @param http_path Request path (e.g. `"/v1/transfer"`).
    /// @param body_bytes Raw HTTP body bytes.
    /// @param now_unix Current UNIX timestamp in whole seconds.
    /// @return Verified `LeafClaims` JSON string.
    pub fn verify_cookie_with_pop(
        &self,
        cookie_b64url: &str,
        pop_proof_json: &str,
        http_method: &str,
        http_path: &str,
        body_bytes: &[u8],
        now_unix: f64,
    ) -> Result<String, JsError> {
        let now = validate_js_unix(now_unix).map_err(|e| JsError::new(&e))?;
        let pop: ShiftLeafPopProof = serde_json::from_str(pop_proof_json)
            .map_err(|e| JsError::new(&format!("invalid ShiftLeafPopProof JSON: {e}")))?;
        let claims = self
            .inner
            .verify_cookie_with_pop(cookie_b64url, &pop, http_method, http_path, body_bytes, now)
            .map_err(|e| JsError::new(&e.to_string()))?;
        serde_json::to_string(&claims).map_err(|e| JsError::new(&e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crypshift_policy::{encode_base64, SigningKeySet};
    use shiftleaf_core::{
        build_cat5_hybrid_engine, compute_pop_key_commitment, ClaimSpec, HashSuite,
        ShiftLeafAuthority,
    };

    /// @notice Verifies WASM adapter timestamp validation, bearer verification, and asymmetric `PoP` verification natively.
    #[test]
    fn wasm_inner_bridge_verifies_bearer_and_asymmetric_pop_checkpoints() {
        assert!(validate_js_unix(-1.0).is_err());
        assert!(validate_js_unix(12.5).is_err());
        assert!(validate_js_unix(f64::NAN).is_err());
        assert_eq!(validate_js_unix(1_900_000_000.0).expect("valid"), 1_900_000_000);

        let engine = build_cat5_hybrid_engine().expect("engine");
        let mut sks = SigningKeySet::new();
        let _ = sks.generate_and_set_primary(&engine).expect("keygen");
        let mut auth =
            ShiftLeafAuthority::new("edge.quantumnode.co", HashSuite::Sha256, sks).expect("auth");
        let tb = auth.export_trust_bundle();

        let mut client_sks = SigningKeySet::new();
        let _ = client_sks.generate_and_set_primary(&engine).expect("client key");
        let commit =
            compute_pop_key_commitment(&client_sks.export_public_trust_bundle()).expect("commit");

        let now = 1_900_000_000u64;
        let bundle = auth
            .issue_epoch_batch(
                7,
                &[
                    ClaimSpec {
                        subject: "edge_user".to_owned(),
                        role: "reader".to_owned(),
                        scope: "cdn:read".to_owned(),
                        pop_key_commitment: None,
                    },
                    ClaimSpec {
                        subject: "edge_bot".to_owned(),
                        role: "service".to_owned(),
                        scope: "cdn:purge".to_owned(),
                        pop_key_commitment: Some(commit),
                    },
                ],
                now,
                300,
            )
            .expect("issue");

        let mut v = ShiftLeafVerifier::new("edge.quantumnode.co", tb, 5).expect("v");
        let sth_json = serde_json::to_string(&bundle.sth).expect("sth json");
        let bs_b64 = encode_base64(bundle.revocation_bitset.as_bytes());

        sync_verifier_inner(&mut v, &sth_json, &bs_b64, "[]", now).expect("sync");
        let cookie0 = bundle.tokens[0].to_cookie_value().expect("cookie0");
        let claims0 = v.verify_bearer_cookie(&cookie0, now + 1).expect("verify0");
        assert_eq!(claims0.subject, "edge_user");

        let cookie1 = bundle.tokens[1].to_cookie_value().expect("cookie1");
        let pop = ShiftLeafPopProof::sign_request(
            &engine,
            &client_sks,
            "edge.quantumnode.co",
            7,
            1,
            now + 1,
            "POST",
            "/v1/purge",
            b"{}",
        )
        .expect("sign pop");
        let claims1 = v
            .verify_cookie_with_pop(&cookie1, &pop, "POST", "/v1/purge", b"{}", now + 1)
            .expect("verify pop");
        assert_eq!(claims1.subject, "edge_bot");
    }
}
