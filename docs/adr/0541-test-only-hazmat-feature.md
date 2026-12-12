# 0541 — Test-only entry points of pr-crypto behind the `test-vectors` feature

- Status: accepted
- Date: 2026-12-12
- Work package: C-01

## Context
Known-answer vectors, differential tests, fuzzing and timing tests need what
the public API forbids on purpose: caller-chosen nonces and randomness,
RFC-level signature verification that accepts high-S (official RFC 10073
and Wycheproof vectors, ADR 0302 requirement 2), raw component access
(ML-KEM-1024 alone, ECDSA alone, Argon2d/i) and arbitrary `info` bytes for
`seal_to`. ADR 0302 requires such paths to be `cfg(test)` or behind a
non-default test-only feature; integration tests, the WASM vector harness
and cargo-fuzz are separate crates, so `cfg(test)` is not enough.

## Decision
- A non-default feature `test-vectors` exposes the module `pr_crypto::hazmat`.
  Without it, the crate has no deterministic or lax entry point.
- Users: `pr-crypto`'s own dev-dependency on itself, the vector harness
  `pr-crypto-kat` (test tooling, never shipped; cargo-vet policy
  `safe-to-run`) and the fuzz crate.
- `just crypto-feature-gate` (`tools/ci/check-crypto-feature.sh`, in CI)
  resolves the normal and build graph of every other workspace crate and
  fails if the feature is enabled; the harness serves as positive control.

## Consequences
A production crate that needs a hazmat function fails the gate and must
argue for a public API instead. The gate does not cover crates outside the
workspace (the fuzz crate is one, by design).
