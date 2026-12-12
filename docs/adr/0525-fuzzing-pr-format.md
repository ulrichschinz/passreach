# 0525 — Fuzz targets, corpora and long runs for pr-format

- Status: accepted
- Date: 2026-12-12
- Work package: C-02

## Context
ADR 0306 criterion 3: every fuzz target (strict outer decode, preserving
`ItemBody` decode, structured, differential) runs one hour without a
finding, and in short runs in CI; `05` §2.5 asks for long runs with a
report in the repository and five minutes per target in CI. The card
asks for a fuzzer per structure (134 structures).

## Decision
- `crates/pr-format/fuzz` is a cargo-fuzz crate with its own workspace and
  lockfile, built with the dated nightly of the justfile.
- One target per CDDL family (`common`, `account`, `vault`, `item`,
  `session`, `api`): each input goes to **every** decoder of the family and
  to the profile validator. Oracles: no panic, no allocation above 64 MiB
  (`-malloc_limit_mb=64`); accepted ⇒ `encode(decode(b)) == b`; a typed
  decoder never accepts what the profile rejects. Plus `differential`
  (profile verdict against a minicbor-based validator, ADR 0306) and
  `structured` (the F-03f reviewer's generator with its own encoder and
  single-defect injection: the independent oracle).
- `-max_len` per target follows the largest realistic structure of the
  family (8–64 KiB; 4 KiB for `structured`). The 500-op and size limits
  above that are covered by unit tests and spec vectors.
- Seeds are generated from the spec vectors (`make-seeds.py`, not
  committed). The corpora are minimised with `cargo fuzz cmin` after a long
  run and committed under `fuzz/corpus/`; binary files get their licence
  from `REUSE.toml`.
- `just fuzz-long [seconds]` runs all eight targets in parallel (default
  one hour) and fails on any finding; `just fuzz-short` (five minutes per
  target) runs in CI. Results of each long run go to `fuzz/RESULTS.md`.

## Consequences
- A per-family target covers every structure on every input without 134
  binaries; the price is a lower execution rate per structure.
- Corpora in git grow the repository by a few MB; they make every run,
  including CI's five minutes, start from the coverage already reached.
