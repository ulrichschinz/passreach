# 0005 — Licence headers and lint policy are checked, not assumed

- Status: accepted; refines ADR 0001 and ADR 0002
- Date: 2026-12-11
- Work package: F-01

## Context
The critique of F-01 showed that two rules existed only on paper:
- `REUSE.toml` annotated whole trees (`crates/**`, `apps/**`, `tools/**`,
  `tests/**`) with MPL-2.0, so a source file without its SPDX header still
  passed `reuse lint`.
- The lint policy of ADR 0002 (`#![forbid(unsafe_code)]` in every crate
  root, `[lints] workspace = true` in every crate, a reason on every
  `#[allow]`) was followed but nothing failed when it was not.

## Decision
- `REUSE.toml` annotates only files that cannot carry a comment (JSON,
  lock files, cargo-vet files, binary assets, `.gitkeep`) and the prose
  trees `docs/`, `spec/` and the top-level `README.md`, `CONTRIBUTING.md`
  and `SECURITY.md`, which are documentation and therefore CC-BY-4.0
  (D-01). Every other file needs its own SPDX header; `reuse lint` is the
  check, no extra header script.
- `[workspace.lints.rust]` denies `unsafe_code`;
  `[workspace.lints.clippy]` denies `allow_attributes_without_reason`.
- `just lint-config` (`tools/ci/check-lint-config.sh`, part of `ci` and of
  the Rust CI job) fails unless both workspace lints are set, every
  workspace crate has `[lints] workspace = true`, and every lib/bin crate
  root contains `#![forbid(unsafe_code)]` — or `#![deny(unsafe_code)]` for
  `pr-wasm`, the documented exception of ADR 0002.
- `just ci` runs these fast repository checks (`reuse`, `lint-config`,
  `npm-pins`) first.

## Consequences
Adding a file type with a comment syntax means writing its header; adding
binary or JSON files below `crates/pr-server` or `crates/pr-admin` is
covered by the AGPL annotation. Markdown files outside the listed ones need
their own header (an HTML comment). Rejected: a separate header-grep
script, which would duplicate `reuse lint`.
