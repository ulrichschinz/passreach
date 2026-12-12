# 0526 — Vector tests on wasm32 through WASI under Node

- Status: superseded by ADR 0010 (2026-12-12)
- Date: 2026-12-12
- Work package: C-02

> Superseded. The vector tests of `pr-format` run as the pr-vectors suite
> `pr-format/structures` on native, Node, Chromium and Firefox (ADR 0010,
> `tools/vectors/README.md`); `pr-sigil`'s as `pr-sigil/sigils`. The
> reference-decoder check is the external harness `format-reference-decoder`
> of `tools/vectors/external.json`. `tools/ci/wasi-runner.mjs` and C-02's
> own `vectors` recipe are deleted: `node:wasi` is the experimental host
> ADR 0010 rejected.

## Context
`05` §2.3 and ADR 0306 criterion 4 require the test vectors to pass on
WASM as well as natively; until now `just vectors` was a placeholder
(F-06 owns the final runner) and D-02 had checked its sigil vectors on
WASM only by hand. The vector tests read `spec/vectors/manifest.json` and
the files it names at run time, so new vectors are covered without code
changes. `wasm32-unknown-unknown` has no file system and no test harness:
running there needs `wasm-bindgen-test` (a new dependency) and vectors
compiled into the binary (a build script that walks the manifest).

## Decision
`just vectors` builds the same integration tests (`pr-format`
`spec_vectors`, `pr-sigil` `vectors`) for **`wasm32-wasip1`** and runs them
with the standard libtest harness under Node's built-in WASI
(`tools/ci/wasi-runner.mjs`, set as the cargo runner). The runner exposes
only the repository root to the module and passes the exit code through.
`wasm32-wasip1` joins `rust-toolchain.toml`. Natively, `just vectors`
additionally runs the differential check against the spec's reference
decoder `spec/tools/strict_cbor.py` (needs python3; it cannot spawn a
process under WASI).

## Consequences
- The code under test is compiled to wasm32 with the same pointer width,
  integer semantics and `no_std` core as in the browser build; only the
  test harness and file access come from WASI. What WASI does not show:
  differences of the `wasm32-unknown-unknown` + `wasm-bindgen` glue, which
  `just wasm` and the extension tests cover.
- No new crate; Node's WASI is marked experimental, so a Node upgrade can
  break the runner (a failure, never a silent pass: the exit code of
  libtest is returned).
- F-06 can replace the recipe with its runner; the tests stay.
