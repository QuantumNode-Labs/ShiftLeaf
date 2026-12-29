#!/usr/bin/env python3
"""
Reproducible WebAssembly compiler and binary metadata scrubber for `shiftleaf-wasm`.
1. Compiles `shiftleaf-wasm` (`wasm32-unknown-unknown`, release) with `--remap-path-prefix`.
2. Emits ES module bindings via `wasm-bindgen --target web --out-dir wasm-pkg`.
3. Strips Custom Sections (`name`, `producers`, `.debug*`) and masks residual build-host literals.
4. Verifies zero build-host directory strings remain in `wasm-pkg/`.
"""

from __future__ import annotations

import getpass
import os
import re
import subprocess
import sys
from pathlib import Path

WASM_MAGIC = b"\x00asm\x01\x00\x00\x00"
STRIP_CUSTOM_SECTIONS = {"name", "producers"}


def read_uleb128(buf: bytes, offset: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        if offset >= len(buf):
            raise ValueError("Truncated LEB128 in Wasm binary")
        byte = buf[offset]
        offset += 1
        result |= (byte & 0x7F) << shift
        if (byte & 0x80) == 0:
            return result, offset
        shift += 7


def encode_uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val != 0:
            byte |= 0x80
        out.append(byte)
        if val == 0:
            break
    return bytes(out)


def scrub_data_payload(payload: bytes, extra_tokens: list[bytes]) -> tuple[bytes, int]:
    patterns = [
        re.compile(rb"/home/[A-Za-z0-9_./\-]+"),
        re.compile(rb"/Users/[A-Za-z0-9_./\-]+"),
        re.compile(rb"/rustc/[0-9a-f]{6,64}/[A-Za-z0-9_./\-]+"),
        re.compile(rb"/cargo/registry/[A-Za-z0-9_./\-]+"),
        re.compile(rb"/build/.cargo/[A-Za-z0-9_./\-]+"),
    ]
    patched = bytearray(payload)
    replacements = 0

    for pat in patterns:
        for match in pat.finditer(bytes(patched)):
            start, end = match.span()
            patched[start:end] = b"_" * (end - start)
            replacements += 1

    for tok in extra_tokens:
        if len(tok) >= 4:
            idx = 0
            while True:
                found = patched.find(tok, idx)
                if found == -1:
                    break
                patched[found : found + len(tok)] = b"_" * len(tok)
                replacements += 1
                idx = found + len(tok)

    assert len(patched) == len(payload), "Data section length invariant violated"
    return bytes(patched), replacements


def strip_and_scrub_wasm(
    wasm_bytes: bytes, extra_tokens: list[bytes]
) -> tuple[bytes, list[str], int]:
    if not wasm_bytes.startswith(WASM_MAGIC):
        raise ValueError("Invalid Wasm magic header")

    out = bytearray(WASM_MAGIC)
    offset = len(WASM_MAGIC)
    removed: list[str] = []
    scrubbed = 0

    while offset < len(wasm_bytes):
        sec_id = wasm_bytes[offset]
        offset += 1
        sec_len, payload_start = read_uleb128(wasm_bytes, offset)
        payload_end = payload_start + sec_len
        if payload_end > len(wasm_bytes):
            raise ValueError("Truncated Wasm section")
        payload = wasm_bytes[payload_start:payload_end]
        offset = payload_end

        if sec_id == 0:
            name_len, name_start = read_uleb128(payload, 0)
            sec_name = payload[name_start : name_start + name_len].decode(
                "utf-8", errors="replace"
            )
            if sec_name in STRIP_CUSTOM_SECTIONS or sec_name.startswith(".debug"):
                removed.append(f"{sec_name} ({len(payload)} B)")
                continue

        if sec_id == 11:
            payload, count = scrub_data_payload(payload, extra_tokens)
            scrubbed += count

        out.append(sec_id)
        out.extend(encode_uleb128(len(payload)))
        out.extend(payload)

    return bytes(out), removed, scrubbed


def main() -> int:
    repo_root = Path(__file__).resolve().parent.parent
    out_dir = repo_root / "wasm-pkg"
    out_dir.mkdir(parents=True, exist_ok=True)

    home = os.environ.get("HOME", "")
    cargo_home = os.environ.get(
        "CARGO_HOME", os.path.join(home, ".cargo") if home else ""
    )
    rustup_home = os.environ.get(
        "RUSTUP_HOME", os.path.join(home, ".rustup") if home else ""
    )
    username = getpass.getuser()

    flags = [
        "--cfg",
        'getrandom_backend="wasm_js"',
        f"--remap-path-prefix={repo_root}=/src",
    ]
    if cargo_home:
        flags.append(f"--remap-path-prefix={cargo_home}=/cargo")
    if rustup_home:
        flags.append(f"--remap-path-prefix={rustup_home}=/rustup")
    if home:
        flags.append(f"--remap-path-prefix={home}=/build")

    env = os.environ.copy()
    env["RUSTFLAGS"] = " ".join(flags)

    print("[1/4] Compiling shiftleaf-wasm (wasm32-unknown-unknown, release)...")
    subprocess.run(
        [
            "cargo",
            "build",
            "--release",
            "--target",
            "wasm32-unknown-unknown",
            "-p",
            "shiftleaf-wasm",
        ],
        cwd=repo_root,
        env=env,
        check=True,
    )

    raw_wasm = (
        repo_root
        / "target"
        / "wasm32-unknown-unknown"
        / "release"
        / "shiftleaf_wasm.wasm"
    )
    print("[2/4] Generating web bindings with wasm-bindgen...")
    subprocess.run(
        ["wasm-bindgen", "--target", "web", "--out-dir", str(out_dir), str(raw_wasm)],
        cwd=repo_root,
        check=True,
    )

    bg_wasm = out_dir / "shiftleaf_wasm_bg.wasm"
    orig = bg_wasm.read_bytes()

    extra: list[bytes] = []
    if home:
        extra.append(home.encode("utf-8"))
    if username and username not in ("root", "user", "build", "runner"):
        extra.append(username.encode("utf-8"))

    print("[3/4] Stripping metadata sections and scrubbing residual literals...")
    clean, removed, scrubbed = strip_and_scrub_wasm(orig, extra)
    bg_wasm.write_bytes(clean)
    print(
        f"      Size: {len(orig):,} B -> {len(clean):,} B "
        f"(stripped: {removed or 'none'}, masked: {scrubbed})"
    )

    print("[4/4] Verifying OPSEC binary hygiene...")
    (out_dir / "package.json").write_text(
        '{\n  "name": "@quantumnode/shiftleaf-wasm",\n  "version": "0.1.0",\n  "type": "module",\n  "main": "shiftleaf_wasm.js",\n  "types": "shiftleaf_wasm.d.ts"\n}\n',
        encoding="utf-8",
    )
    js_bytes = (out_dir / "shiftleaf_wasm.js").read_bytes()
    for needle in extra + [b"/home/"]:
        if needle and (needle in clean or needle in js_bytes):
            print(f"OPSEC FAILURE: {needle!r} present in wasm-pkg!", file=sys.stderr)
            return 1

    print("      OPSEC check passed: 0 host path leaks in wasm-pkg/.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
