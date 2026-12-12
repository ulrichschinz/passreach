# 0546 — Crypto dependencies optimised in dev and test builds

- Status: accepted
- Date: 2026-12-12
- Work package: C-01

## Context
Unoptimised RustCrypto, libcrux and Argon2 code makes `just test` and
`just coverage` very slow: one Argon2id derivation at 256 MiB, which the
known-answer vectors require, and thousands of lattice and curve operations
in the vector harness.

## Decision
`[profile.dev.package.<crate>] opt-level = 3` in the workspace manifest for
the crypto dependencies (libcrux-ml-kem/-sha3/-ml-dsa, ml-kem, ml-dsa,
module-lattice, p384, primeorder, primefield, crypto-bigint,
elliptic-curve, ecdsa, sha2, sha3, keccak, chacha20, poly1305, argon2,
blake2, rust-argon2). `pr-crypto` itself stays at the dev profile, so
coverage and debug assertions of our code are unaffected.

## Consequences
Generic code of those crates is still compiled into the calling crate at
its own level, which is why the differential tests scale down in debug
builds (ADR 0545). Release builds are unchanged.
