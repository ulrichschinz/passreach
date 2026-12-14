# 0625 — Fuzzing and vectors of pr-vault

- Status: accepted
- Date: 2026-12-14
- Work package: C-04

## Context
The card asks for a fuzz target for commit/record parsing and verification
(at least 10 minutes without a finding) and a vector for every commit
manipulation. Random signatures and nonces make a commit chain different
in every process. Registering vectors in `tools/vectors` and adding
recipes to the `justfile` is outside this package's ownership.

## Decision
- `crates/pr-vault/fuzz` is its own cargo-fuzz workspace (dated nightly,
  own lockfile, like pr-format and pr-crypto) with three targets:
  `verify` (raw bytes as commits page against every honest local state,
  snapshot page, record, push, genesis bundle), `tamper` (structured edits
  of honest pages: drop/duplicate/reorder commits, swap/drop/mutate
  records, move heads and signatures) and `merge` (three bodies, with and
  without base). Oracles: no panic; an accepted page or snapshot leads to
  the honest state at its head; merged bodies are valid and idempotent.
- The `seeds` binary writes the honest chain to `chain.bin`; the targets
  load it (`PR_VAULT_FUZZ_CHAIN`) so seeds and oracle use the same chain.
  `run.sh SECONDS` runs all targets in parallel and fails on any finding.
  No supply-chain store is added for this workspace (it needs a REUSE
  entry outside the package); its dependencies are the vetted ones of
  pr-format/pr-crypto plus `libfuzzer-sys`.
- Vectors: `crates/pr-vault/tests/vectors/commits.json` (pr-vectors/1,
  suite `pr-vault/commits`, 33 cases), checked by `tests/vectors.rs`
  natively. Kept outside `crates/pr-vault/vectors/` because files there
  must be read by a registered suite or external harness, which needs
  `tools/vectors` changes (open question for the coordinator).

## Consequences
- `just ci` does not run these targets; `fuzz-long`/`fuzz-short` would need
  a line for `crates/pr-vault/fuzz/run.sh` (outside ownership).
- The vectors are not yet checked on WASM targets.
