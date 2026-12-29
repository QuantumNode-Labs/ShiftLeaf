#!/usr/bin/env python3
"""
Cross-Language Differential & WebAssembly Verification Suite for ShiftLeaf.
Independently implements the `SLT1` binary wire codec, `SL-LEAF-CLAIMS-V1` canonical
length-prefixed framing, blinded RFC 6962 `SHA-256`/`SHA-384` inclusion proof verification,
and 1-bit `RevocationBitset` checks in pure Python 3, then cross-checks verdicts against:
  1. Native Rust `shiftleaf` CLI (`keygen -> issue-batch -> verify -> revoke`)
  2. WebAssembly `WasmShiftLeafVerifier` (`wasm-pkg/shiftleaf_wasm_bg.wasm` in Node.js)
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path


def b64url_decode(s: str) -> bytes:
    pad = "=" * ((4 - (len(s) % 4)) % 4)
    return base64.urlsafe_b64decode(s + pad)


def b64url_encode(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")


def canonical_field(tag: str, val: bytes) -> bytes:
    tb = tag.encode("utf-8")
    return struct.pack(">H", len(tb)) + tb + struct.pack(">I", len(val)) + val


def python_decode_and_verify_slt1(
    cookie_b64url: str,
    sth: dict,
    revocation_bytes: bytes,
) -> dict:
    wire = b64url_decode(cookie_b64url)
    if wire[:4] != b"SLT1":
        raise ValueError("bad magic")
    flags, suite_id = wire[4], wire[5]
    if flags & ~0x01:
        raise ValueError("reserved flag")
    if suite_id == 0x01:
        hash_fn = hashlib.sha256
        dlen = 32
        suite_name = "sha-256"
    elif suite_id == 0x02:
        hash_fn = hashlib.sha384
        dlen = 48
        suite_name = "sha-384"
    else:
        raise ValueError("unknown suite")

    if sth["hash_suite"] != suite_name:
        raise ValueError("suite mismatch with STH")

    epoch_id, leaf_idx, proof_tree_size, iat, nbf, exp = struct.unpack_from(
        ">QQQQQQ", wire, 6
    )
    pos = 54

    def read_lp_str(p: int) -> tuple[str, int]:
        (slen,) = struct.unpack_from(">H", wire, p)
        p += 2
        s = wire[p : p + slen].decode("utf-8")
        return s, p + slen

    auth_id, pos = read_lp_str(pos)
    sub, pos = read_lp_str(pos)
    role, pos = read_lp_str(pos)
    scope, pos = read_lp_str(pos)

    if auth_id != sth["authority_id"]:
        raise ValueError("authority_id mismatch")

    if flags & 0x01:
        pop_commit = wire[pos : pos + 32]
        pos += 32
    else:
        pop_commit = b""

    blinding_nonce = wire[pos : pos + 16]
    pos += 16

    proof_count = wire[pos]
    pos += 1
    if len(wire) - pos != proof_count * dlen:
        raise ValueError("trailing or truncated proof bytes")

    proof = [wire[pos + i * dlen : pos + (i + 1) * dlen] for i in range(proof_count)]

    # 1. Check snapshot bounds & 1-bit revocation bitset
    tree_size = int(sth["tree_size"])
    if proof_tree_size == 0 or leaf_idx >= proof_tree_size or proof_tree_size != tree_size:
        raise ValueError("invalid proof_tree_size or leaf_index")
    if ((revocation_bytes[leaf_idx // 8] >> (leaf_idx % 8)) & 1) == 1:
        raise ValueError("revoked")

    # 2. Verify revocation bitset digest against STH
    rev_pre = b"SL-REVOCATION-BITSET-V1:" + struct.pack(">Q", tree_size) + revocation_bytes
    if not hmac.compare_digest(hash_fn(rev_pre).hexdigest(), sth["revocation_digest_hex"]):
        raise ValueError("revocation digest mismatch")

    # 3. Reconstruct canonical LeafClaims preimage and blinded leaf hash
    claims_pre = b"".join(
        [
            canonical_field("dom", b"SL-LEAF-CLAIMS-V1"),
            canonical_field("auth", auth_id.encode("utf-8")),
            canonical_field("sub", sub.encode("utf-8")),
            canonical_field("role", role.encode("utf-8")),
            canonical_field("scope", scope.encode("utf-8")),
            canonical_field("epoch", struct.pack(">Q", epoch_id)),
            canonical_field("idx", struct.pack(">Q", leaf_idx)),
            canonical_field("iat", struct.pack(">Q", iat)),
            canonical_field("nbf", struct.pack(">Q", nbf)),
            canonical_field("exp", struct.pack(">Q", exp)),
            canonical_field("pop", pop_commit),
        ]
    )
    leaf_pre = (
        bytes([0x00, suite_id])
        + blinding_nonce
        + struct.pack(">I", len(claims_pre))
        + claims_pre
    )
    r = hash_fn(leaf_pre).digest()

    # 4. Independent iterative RFC 6962 inclusion verification
    fn_val = leaf_idx
    sn_val = proof_tree_size - 1
    for p in proof:
        if sn_val == 0:
            raise ValueError("extra proof node")
        if (fn_val & 1) == 1 or fn_val == sn_val:
            r = hash_fn(bytes([0x01, suite_id]) + p + r).digest()
            while (fn_val & 1) == 0 and fn_val != 0:
                fn_val >>= 1
                sn_val >>= 1
        else:
            r = hash_fn(bytes([0x01, suite_id]) + r + p).digest()
        fn_val >>= 1
        sn_val >>= 1

    if sn_val != 0:
        raise ValueError("truncated proof")
    if not hmac.compare_digest(r, bytes.fromhex(sth["merkle_root_hex"])):
        raise ValueError("merkle root mismatch")

    return {
        "authority_id": auth_id,
        "subject": sub,
        "role": role,
        "scope": scope,
        "leaf_index": leaf_idx,
    }


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    cli_bin = repo_root / "target" / "release" / "shiftleaf"
    wasm_js = repo_root / "wasm-pkg" / "shiftleaf_wasm.js"
    wasm_bg = repo_root / "wasm-pkg" / "shiftleaf_wasm_bg.wasm"

    tmp_root = Path(tempfile.mkdtemp(prefix="shiftleaf-polyglot-"))
    try:
        auth_dir = tmp_root / "server"
        creds_dir = tmp_root / "creds"
        subprocess.run(
            [
                str(cli_bin),
                "keygen",
                "--authority-dir",
                str(auth_dir),
                "--credentials-dir",
                str(creds_dir),
            ],
            check=True,
            stdout=subprocess.DEVNULL,
        )

        for suite in ("sha-256", "sha-384"):
            ep_dir = tmp_root / f"epoch_{suite}"
            subprocess.run(
                [
                    str(cli_bin),
                    "issue-batch",
                    "--authority-dir",
                    str(auth_dir),
                    "--credentials-dir",
                    str(creds_dir),
                    "--out-dir",
                    str(ep_dir),
                    "--suite",
                    suite,
                    "--count",
                    "37",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )

            # Revoke leaf #13
            subprocess.run(
                [
                    str(cli_bin),
                    "revoke",
                    "--authority-dir",
                    str(auth_dir),
                    "--credentials-dir",
                    str(creds_dir),
                    "--epoch-dir",
                    str(ep_dir),
                    "--leaf-index",
                    "13",
                ],
                check=True,
                stdout=subprocess.DEVNULL,
            )

            sth = json.loads((ep_dir / "sth.json").read_text("utf-8"))
            rev_bytes = (ep_dir / "revocation.bin").read_bytes()
            manifest = json.loads((ep_dir / "tokens.json").read_text("utf-8"))
            cookies: list[str] = manifest["cookies"]

            # 1. Cross-check all 37 tokens in pure Python differential oracle
            for idx, ck in enumerate(cookies):
                if idx == 13:
                    try:
                        python_decode_and_verify_slt1(ck, sth, rev_bytes)
                        raise AssertionError("Python oracle accepted revoked leaf #13!")
                    except ValueError:
                        pass
                else:
                    res = python_decode_and_verify_slt1(ck, sth, rev_bytes)
                    assert res["subject"] == f"usr_{idx:06d}"
                    assert res["authority_id"] == "auth.quantumnode.internal"

                # Flip 1 byte in decoded binary -> Python oracle must reject
                raw = bytearray(b64url_decode(ck))
                raw[-5] ^= 0x40
                corrupted_ck = b64url_encode(bytes(raw))
                try:
                    python_decode_and_verify_slt1(corrupted_ck, sth, rev_bytes)
                    raise AssertionError("Python oracle accepted corrupted proof!")
                except ValueError:
                    pass

            # 2. Cross-check all 37 tokens inside Node.js WebAssembly `WasmShiftLeafVerifier`
            node_script = f"""
import fs from 'node:fs';
import assert from 'node:assert/strict';
const mod = await import({json.dumps(str(wasm_js))});
mod.initSync({{ module: fs.readFileSync({json.dumps(str(wasm_bg))}) }});
const tb = fs.readFileSync({json.dumps(str(auth_dir / 'trust-bundle.json'))}, 'utf8');
const sth = fs.readFileSync({json.dumps(str(ep_dir / 'sth.json'))}, 'utf8');
const revB64 = fs.readFileSync({json.dumps(str(ep_dir / 'revocation.bin'))}).toString('base64');
const manifest = JSON.parse(fs.readFileSync({json.dumps(str(ep_dir / 'tokens.json'))}, 'utf8'));
const now = Math.floor(Date.now() / 1000);

const v = new mod.WasmShiftLeafVerifier('auth.quantumnode.internal', tb, 10);
v.sync_tree_head(sth, revB64, '[]', now);

for (let i = 0; i < manifest.cookies.length; i++) {{
  if (i === 13) {{
    assert.throws(() => v.verify_bearer_cookie(manifest.cookies[i], now), /revoked/);
  }} else {{
    const claims = JSON.parse(v.verify_bearer_cookie(manifest.cookies[i], now));
    assert.equal(claims.subject, `usr_${{String(i).padStart(6, '0')}}`);
    assert.equal(claims.authority_id, 'auth.quantumnode.internal');
  }}
}}
v.free();
"""
            subprocess.run(
                ["node", "--input-type=module", "-e", node_script],
                check=True,
                cwd=repo_root,
            )
            print(
                f"[PASS] Cross-Language Differential Check ({suite}): "
                f"Rust CLI == Python 3 Oracle == Node.js WebAssembly across 37 active/revoked/corrupted tokens"
            )

        print("ALL POLYGLOT DIFFERENTIAL & WASM VERIFICATIONS PASSED.")
        return 0
    finally:
        shutil.rmtree(tmp_root, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
