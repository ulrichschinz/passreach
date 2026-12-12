# 0524 — Test-only dependencies of pr-format

- Status: accepted
- Date: 2026-12-12
- Work package: C-02

## Context
ADR 0306 keeps `pr-format` free of runtime dependencies. Its tests need to
read the spec vectors (JSON), run property tests and compare the tokenizer
against an independent CBOR implementation.

## Decision
Three dev-dependencies, declared in the workspace with exact versions and
no default features: `serde_json` 1.0.157 (vector JSON), `proptest` 1.12.0
(property tests), `minicbor` 2.3.1 (differential oracle, ADR 0306
decision 2). They are vetted at `safe-to-run` (trusted publishers or
exemptions with notes in `supply-chain/config.toml`); none of them is
linked into a shipped artefact. The fuzz crate has its own workspace and
lockfile (ADR 0525), so `libfuzzer-sys` never enters the main lockfile.

## Consequences
- `cargo deny` and `cargo vet` see the test dependencies; a later bump
  needs a new vet record.
- The reference-decoder check runs the spec's Python decoder as a separate
  process instead of adding a second Rust CBOR crate.
