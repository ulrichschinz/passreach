# 0667 — Fuzzing and manipulation vectors of pr-account

- Status: accepted
- Date: 2026-12-14
- Work package: C-03

## Context
The card asks for a fuzz target for chain parsing and verification (at
least 10 minutes without a finding) and a vector for every chain
manipulation. Registering vectors in `tools/vectors` and adding recipes to
the `justfile` is outside this package's ownership.

## Decision
- `crates/pr-account/fuzz`: its own cargo-fuzz workspace (dated nightly,
  own lockfile, like pr-format, pr-crypto and pr-vault) with two targets.
  `verify` feeds raw bytes as chain pages, bootstrap responses, entries,
  request bodies, envelopes, grants and text; anything accepted must be the
  honest state at its head; parsed text must print back the same.
  `tamper` edits an honest placeholder-signed chain (17 entries, two
  rotations, every type) and checks pr-account against an **independent
  reference model** of the rules (written after `validate.py`), and full
  against incremental verification at every split and page size.
  `run.sh SECONDS` runs both and fails on any finding.
- Vectors: `crates/pr-account/tests/vectors/chain.json` (`pr-vectors/1`,
  suite `pr-account/chain`, 40 cases, real signatures), checked natively by
  `tests/chain_vectors.rs`; kept outside `crates/pr-account/vectors/`
  because files there must be read by a registered suite or external
  harness.

## Consequences
`just ci` does not run these targets and the vectors do not run on WASM
yet; both need lines outside this package (open questions).
