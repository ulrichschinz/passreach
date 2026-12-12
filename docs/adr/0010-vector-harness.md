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
  stdin, file descriptor calls fail with EBADF, and any other WASI call
  stops the run with an error naming it. `wasm32-wasip1` is added to
  `rust-toolchain.toml`.
- **Deterministic suites only.** The host provides no randomness and no
  clock, and never will: a substitute random source must not exist in the
  repository's tooling. Suites and the code they call must not need
  randomness, clocks or a std `HashMap`/`HashSet` (use `BTreeMap`); a
  `random_get` or `clock_time_get` call stops the WASM run with a message
  saying so. Crates with their own target requirements or test-only
  features keep their own harness: C-01 `pr-crypto` runs on
  `wasm32-unknown-unknown` with `getrandom`'s `wasm_js` backend (ADR 0540)
  and its `test-vectors` feature only inside `pr-crypto-kat` (ADR 0541),
  with a `wasm-bindgen` harness, which is the stronger evidence for a
  crypto crate.
- **`just vectors` is the one entry point.** After `pr-vectors` it runs the
  external harnesses listed in `tools/vectors/external.json` (just recipes;
  any failure fails it), and before them a registration check: every file
  below `crates/*/vectors/`, `tools/vectors/vectors/` and `spec/vectors/`
  is read by a suite, covered by an external harness, or on the ignore list
  with a reason. A forgotten registration fails instead of going unnoticed.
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
  lists every file once and no other file exists, one well-formed payload
  per vector, invalid vectors name a known stage; the number of structures
  and of valid and invalid vectors is pinned in one line,
  `spec_manifest::PINNED`, so a loss of vectors fails).

## Consequences
- What WASM runs prove: the crate's computation gives the same results on a
  32-bit wasm engine (V8, SpiderMonkey) as natively. They do **not** prove
  the `wasm32-unknown-unknown` build of `pr-wasm` or its `wasm-bindgen`
  glue (randomness source, JS boundary); E-01 and the F-04 contract tests
  cover that. Code with `cfg(target_os = "unknown")` or
  `cfg(target_os = "wasi")` branches is tested only in the branch wasip1
  takes; a crate with such branches must say so in its suite.
- A registered crate must build for `wasm32-wasip1` and be deterministic.
  A crate that cannot (randomness, own wasm target, test-only features) is
  an external harness; its evidence then comes from its own runner, and
  `pr-vectors` only guarantees that it runs and that its files are claimed.
- Changing the spec vectors on purpose means changing
  `spec_manifest::PINNED` in the same commit.
- Every suite reports a minimum case count, so an emptied or truncated file
  fails instead of passing with zero cases.
- The negative control covers every target, native (disk) included (a
  temporary copy of the input files).
- Rejected: `wasm-bindgen-test` (new vetted dependencies, a second test
  framework, browser drivers per browser), Node's `node:wasi` (experimental
  and not available in browsers, so Node and browser would run different
  host code), and a JavaScript re-implementation of the checks (two checkers
  that can disagree).
