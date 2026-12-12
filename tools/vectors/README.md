<!-- SPDX-FileCopyrightText: PassReach contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# pr-vectors — the vector harness

One Rust program (`pr-vectors`, this directory) checks every registered
vector suite. The same program runs on four targets, and their reports must
be byte-identical:

| Target | How |
|---|---|
| native | `target/release/pr-vectors run`, files read from disk; and once more with the same files as a bundle on stdin |
| Node | `pr-vectors` built for `wasm32-wasip1`, run by `js/wasi.mjs` in Node |
| Chromium | the same `.wasm` and the same `js/wasi.mjs`, in headless Chromium (Playwright) |
| Firefox | the same, in headless Firefox (Playwright) |

Why this shape, and what it does not prove: ADR 0010
(`docs/adr/0010-vector-harness.md`).

## Running

```sh
just vectors                       # all four targets, then the negative control
just vectors targets=native,node   # a subset
```

`just vectors` builds the native binary and the `.wasm`, installs the
extension's pinned Playwright and its browsers (`just ext-browsers`) and
runs `js/run.mjs`. Output:

```text
pr-vectors: example/sha2 (10), pr-sigil/sigils (24), spec/inventory (1213); 1247 cases
  ok   native (disk)                66 ms  reference   darwin-arm64
  ok   native (bundle)              88 ms  control ok  darwin-arm64
  ok   node wasm32-wasip1          135 ms  control ok  Node v26.12.1
  ok   chromium wasm32-wasip1      130 ms  control ok  chromium 160.0.8195.19
  ok   firefox wasm32-wasip1       201 ms  control ok  firefox 162.0
pr-vectors: every target passed with identical reports
```

The binary alone: `cargo run -p pr-vectors -- run` (summary),
`… run --json` (report), `… run --suite pr-sigil/sigils`, `… list`,
`… files` (input files after expanding directories). Exit status 0 = all
passed, 1 = a suite failed, 2 = usage or input error.

### Negative control

After the normal run, `js/run.mjs` changes the expected digest of case
`sha-256/abc` in the bundle copy of `vectors/example-sha2.json` and runs
every target again. Each must exit with status 1 and report exactly that one
case as failed. A target whose driver swallowed failures, or that did not
receive the files, cannot pass.

## Vector file format `pr-vectors/1`

New vector files use this layout (JSON, UTF-8):

```json
{
  "format": "pr-vectors/1",
  "suite": "pr-crypto/aead",
  "description": "What the vectors cover and where the values come from.",
  "source": "optional: origin of third-party values",
  "cases": [
    {"id": "commit-binds-key", "key_hex": "…", "aad_hex": "…", "ct_hex": "…", "error": "commitment"}
  ]
}
```

- `format`, `suite` (must equal the registered suite name), `description`
  and `cases` are required. Every case is an object with a string `id`,
  unique within the suite: printable ASCII without space, `"` or `\`. Use
  `/` to group, e.g. `sha-256/abc`.
- Everything else in a case is up to the suite. Conventions: byte strings
  are lowercase hex in members ending in `_hex`; an expected error is a
  string `error`; a case that must be rejected has `"valid": false`.
- The parser is strict (ADR 0010): duplicate keys, floats or exponents,
  integers outside `i64`, lone surrogates and nesting deeper than 64 are
  errors. Put anything that is not an integer in a string.
- Third-party data needs a licence entry and a README next to it (ADR 0009).

Existing files keep their own layout: `spec/vectors/` (F-02, read through
`spec/vectors/manifest.json`, see `src/spec_manifest.rs`) and
`crates/pr-sigil/vectors/sigil-vectors.json` (D-02). A suite may read any
layout by overriding `Suite::load`.

## Registering a suite

A crate's vectors join the harness in four steps; nothing else (drivers,
justfile, CI) changes.

1. **Vectors.** Put the file where the crate owns it, e.g.
   `crates/pr-crypto/vectors/aead.json`, in the `pr-vectors/1` layout.
2. **Dependency.** In `tools/vectors/Cargo.toml`:
   `pr-crypto = { path = "../../crates/pr-crypto" }`. The crate must build for
   `wasm32-wasip1` (`cargo build -p pr-vectors --target wasm32-wasip1`); if
   it needs a target-specific setting (randomness, SIMD), the setting must
   cover `wasm32-wasip1` as well as `wasm32-unknown-unknown`.
3. **Suite.** Add `src/suites/<crate>.rs` implementing `pr_vectors::Suite`
   (`src/suites/example.rs` is the template):

   ```rust
   pub struct Aead;
   impl Suite for Aead {
       fn name(&self) -> &'static str { "pr-crypto/aead" }
       fn inputs(&self) -> &'static [&'static str] { &["crates/pr-crypto/vectors/aead.json"] }
       fn min_cases(&self) -> usize { 40 } // fewer cases fail the run
       fn check(&self, case: &Case) -> Result<(), String> {
           // read members of case.data, call the crate, compare
       }
   }
   ```

   `inputs` may name a directory with a trailing `/` (every file below it).
   `check` must be deterministic: no clock, no randomness that is not fixed
   by the case. Return `Err` with a short reason; never panic (a panic
   aborts the WASM run and fails every target, but tells less).
4. **Registry.** Add the module in `src/suites/mod.rs` and one entry to
   `ALL`. The registry test checks that names are unique.

Structure vectors of `spec/vectors/` (C-02 `pr-format`): implement `load` as
`pr_vectors::spec_manifest::load(source)`; every case then carries the
vector's members plus `structure` and `format`, and its id is
`<Structure>/<vector id>`. Decode `cbor` (hex) by `structure`, and compare
with `valid` and `fails`. Vectors whose rule belongs to another package are
skipped by returning `Ok(())` for them, with the reason in a comment and a
list in the suite, as `crates/pr-format/tests/spec_vectors.rs` does natively.

## Files

| Path | Purpose |
|---|---|
| `src/lib.rs` | `Suite`, `Source`, `Bundle`, `run`, the report |
| `src/json.rs`, `src/hex.rs` | strict JSON parser, lowercase hex |
| `src/spec_manifest.rs` | loader for `spec/vectors/` and the `spec/inventory` suite |
| `src/suites/` | the registry and the registered suites |
| `src/main.rs` | the command line |
| `js/wasi.mjs` | minimal WASI host for Node and browsers |
| `js/run.mjs` | runs all targets, compares, negative control |
| `vectors/example-sha2.json` | the example suite |
