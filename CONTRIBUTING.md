# Contributing to ShiftLeaf

Thank you for contributing to **ShiftLeaf**. Every change to ShiftLeaf must preserve strict cryptographic, memory-safety, NatSpec documentation, and multi-oracle verification standards.

## Engineering Requirements

1. **Zero Unsafe Code:** Every crate enforces `#![forbid(unsafe_code)]`.
2. **Complete NatSpec Documentation:** Library crates enforce `#![deny(missing_docs)]`. Document all public types, constants, and functions using `@title`, `@notice`, `@dev`, `@param`, `@return`, and `@custom:security`.
3. **Mandatory Multi-Layer Testing:** Every new feature or bug fix must include:
   - Deterministic positive and negative unit tests,
   - Algebraic invariant or differential oracle coverage in `crates/shiftleaf-fuzz`, and
   - Cross-language verification in `scripts/verify_differential_polyglot.py` if wire framing changes.
4. **Build OPSEC:** Release binaries and WebAssembly outputs must compile cleanly with `--remap-path-prefix` and `scripts/build_wasm.py` without leaking host paths.

## Pre-Submission Verification Pipeline

```bash
# 1. Unit tests across all 5 workspace crates
cargo test --workspace

# 2. Release build + Differential RFC 6962 Oracle + Invariants + 450k+ Fuzzing + Socket Fuzzing
cargo build --release -p shiftleaf-cli -p shiftleaf-daemon -p shiftleaf-fuzz
./target/release/shiftleaf-fuzz

# 3. OPSEC-sanitized WebAssembly build + Rust/Python/WASM differential cross-check
python3 scripts/build_wasm.py
python3 scripts/verify_differential_polyglot.py

# 4. Empirical PQC JWT vs ShiftLeaf benchmark
./target/release/shiftleaf bench
```

## Licensing

Contributions submitted for inclusion in ShiftLeaf are dual-licensed under `MIT OR Apache-2.0`.

