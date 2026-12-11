# 0002 — Lint policy for the Rust workspace

- Status: accepted; enforcement added by 0005
- Date: 2026-12-11
- Work package: F-01

## Context
The finish criteria demand `#![forbid(unsafe_code)]` and no
`unwrap`/`expect`/`panic!` outside tests for core crates. They do not say
whether binaries and tools are included, nor how `pr-wasm` can comply when
wasm-bindgen generates `unsafe` code.

## Decision
- The Clippy lints `unwrap_used`, `expect_used`, `panic`, `todo`,
  `unimplemented` and `dbg_macro` are denied for the whole workspace through
  `[workspace.lints]`, including binaries and tools. Tests are exempt through
  `clippy.toml`. One rule everywhere is simpler than a list of exceptions,
  and a panicking server or test tool is a defect too.
- Every crate has `#![forbid(unsafe_code)]` in its root, except `pr-wasm`,
  which uses `#![deny(unsafe_code)]` so that generated binding code can be
  allowed item by item with a written justification.
- The release profile uses `panic = "abort"`, LTO and one codegen unit.
- `spikes/` is excluded from the workspace: spikes may break these rules and
  must not influence `Cargo.lock`.

## Consequences
Code that truly cannot fail must say so with an explicit `#[allow]` and a
reason. Coverage thresholds (85 % / 90 %) are not enforced by `just coverage`
yet because the crates are empty; the first package that adds real code to a
crate adds the threshold for it.
