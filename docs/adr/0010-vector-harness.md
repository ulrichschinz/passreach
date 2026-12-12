# 0010 — Vector harness: one Rust runner on four targets

- Status: accepted
- Date: 2026-12-12
- Work package: F-06

## Context
F-06 asks for a JSON vector format and runners for native, Node-WASM and
browser-WASM (Playwright); a sample vector must run on all three in CI
(`docs/05` §4, §2.3: "affected vectors green on native and WASM"). C-01 and
C-02 are built in parallel and must be able to plug in their vectors
without the harness depending on their code. Constraints: no `unsafe`
outside `pr-wasm` (ADR 0002), every new crate needs a cargo-vet record, and
the production WASM target `wasm32-unknown-unknown` has no I/O without
`wasm-bindgen`.

## Decision
- **One checker, compiled for every target.** `tools/vectors` (`pr-vectors`)
  is a library plus a command. Suites (`Suite` trait: name, inputs, minimum
  case count, `load`, `check`) live in its registry and call the crates under
  test directly. The comparison logic therefore exists once, in Rust, and the
  JavaScript drivers only move bytes and compare reports.
- **WASM target `wasm32-wasip1`**, built as an ordinary `fn main` command.
  It needs no `unsafe` export, no `wasm-bindgen` and no new dependency. A
  minimal WASI host (`js/wasi.mjs`, a dozen calls) runs it identically in
  Node and in browsers; there is no file system: files arrive as one JSON bundle on
  stdin, and any other WASI call fails with ENOSYS/EBADF. `wasm32-wasip1` is
  added to `rust-toolchain.toml`.
- **Reports must be byte-identical** across native (disk), native (bundle),
  Node, Chromium and Firefox, and every target must pass a **negative
  control** (one corrupted digest → exactly that case fails, exit status 1).
- **Format `pr-vectors/1`** for new files (README); existing layouts stay:
  the F-02 structure vectors are read through `spec/vectors/manifest.json`
  (`spec_manifest::load`, reusable by C-02), the D-02 sigil file as it is.
  No file in `spec/` is changed by F-06; the example vectors live in
  `tools/vectors/vectors/`.
- **Own strict JSON parser** (no `serde_json`): rejects duplicate keys,
  floats, out-of-range integers, lone surrogates, deep nesting. A lenient
  parser would let a duplicated key silently drop a vector field. It keeps
  the runner free of third-party code beyond the crates under test.
- **Browsers from the extension's pinned Playwright** (`just ext-browsers`,
  ADR 0008 wrapper on macOS); pages are served by request interception, so
  no port is opened. CI: the `wasm` job installs Node and the browser system
  libraries and runs `just vectors`.
- First suites: `example/sha2` (FIPS 180-4 messages, the template and the
  negative-control target), `pr-sigil/sigils` (the 24 D-02 vectors, now in
  CI on WASM), `spec/inventory` (shape of all 1213 F-02 vectors: manifest
  lists every file once, one well-formed payload per vector, invalid vectors
  name a known stage).

## Consequences
- What WASM runs prove: the crate's computation gives the same results on a
  32-bit wasm engine (V8, SpiderMonkey) as natively. They do **not** prove
  the `wasm32-unknown-unknown` build of `pr-wasm` or its `wasm-bindgen`
  glue (randomness source, JS boundary); E-01 and the F-04 contract tests
  cover that. Code with `cfg(target_os = "unknown")` or
  `cfg(target_os = "wasi")` branches is tested only in the branch wasip1
  takes; a crate with such branches must say so in its suite.
- A registered crate must build for `wasm32-wasip1`; target-specific
  settings (getrandom backend, SIMD switches such as C-01's
  `.cargo/config.toml`) must cover it.
- Every suite reports a minimum case count, so an emptied or truncated file
  fails instead of passing with zero cases.
- Rejected: `wasm-bindgen-test` (new vetted dependencies, a second test
  framework, browser drivers per browser), Node's `node:wasi` (experimental
  and not available in browsers, so Node and browser would run different
  host code), and a JavaScript re-implementation of the checks (two checkers
  that can disagree).
