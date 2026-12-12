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

`just vectors` is the one entry point for all test vectors of the
repository: after `pr-vectors` it checks that every vector file is read by
something and runs the external harnesses (crates that keep their own
runner, see "External harnesses").

## Running

```sh
just vectors                       # all four targets, then the negative control
just vectors targets=native,node   # a subset
```

`just vectors` builds the native binary and the `.wasm`, installs the
extension's pinned Playwright and its browsers (`just ext-browsers`), runs
`js/run.mjs` and then `js/external.mjs`. Output:

```text
pr-vectors: example/sha2 (10), pr-sigil/sigils (24), spec/inventory (1213); 1247 cases
  ok   native (disk)                45 ms  control ok  darwin-arm64
  ok   native (bundle)              55 ms  control ok  darwin-arm64
  ok   node wasm32-wasip1           68 ms  control ok  Node v26.12.1
  ok   chromium wasm32-wasip1       75 ms  control ok  chromium 160.0.8195.19
  ok   firefox wasm32-wasip1       124 ms  control ok  firefox 162.0
pr-vectors: native (disk), native (bundle), node wasm32-wasip1, chromium wasm32-wasip1, firefox wasm32-wasip1 passed with identical reports; negative control failed exactly the corrupted case on each
pr-vectors registration: all 137 vector files are read by a suite, an external harness or ignored
pr-vectors external: self-test (just vectors-external-selftest)
  …
  ok   self-test                   112 ms  just vectors-external-selftest
pr-vectors external: self-test passed
```

The closing line names the targets that ran; with `--no-control` it says
`negative control SKIPPED`.

The binary alone: `cargo run -p pr-vectors -- run` (summary),
`… run --json` (report), `… run --suite pr-sigil/sigils`, `… list`,
`… files` (input files after expanding directories). Exit status 0 = all
passed, 1 = a suite failed, 2 = usage or input error.

### Negative control

After the normal run, `js/run.mjs` changes the expected digest of case
`sha-256/abc` in a copy of `vectors/example-sha2.json` and runs every
target again: the bundle-fed targets get the copy in the bundle, native
(disk) reads all input files from a temporary directory holding the copy.
Each must exit with status 1 and report exactly that one case as failed. A
target whose driver swallowed failures, or that did not receive the files,
cannot pass.

### Scale

Measured on 2026-12-12 (Apple M-series, Node 26, Chromium 160, Firefox 162)
with a synthetic, uncommitted `example-sha2.json` of 1487 cases (4 KiB
messages), bundle 17.1 MiB, 2724 cases: every target passed; run time
Node 144 ms, Chromium 131 ms (846 ms including the transfer of the bundle
into the page), Firefox 352 ms (794 ms); linear memory of the module 74 MiB
on each; Chromium's JS heap 87 MiB. Memory grows with the bundle (the
module holds its text and the parsed tree); wasm32 allows 4 GiB.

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

## Suites must be deterministic

A suite in this harness, and all code it calls, must not need randomness, a
clock or a std `HashMap`/`HashSet` (their `RandomState` asks for
randomness); use `BTreeMap`/`BTreeSet`. The WASI host (`js/wasi.mjs`)
provides no random source and no clock, on purpose: a substitute random
source must not exist in this repository's tooling. A call to
`random_get`, `clock_time_get` or any other WASI function the host does not
offer stops the run with

```text
trapped: Error: unsupported WASI call random_get: the suite needs randomness (also std HashMap/HashSet: use BTreeMap/BTreeSet); vector suites must be deterministic …
```

Natively such a suite would pass, so the failure shows on the WASM targets.

Crates with their own target requirements or test-only features keep their
own harness and register it as external: `pr-crypto` (C-01) needs
`wasm32-unknown-unknown` with `getrandom`'s `wasm_js` backend (ADR 0540)
and enables its `test-vectors` feature only in `pr-crypto-kat` (ADR 0541).

## Registering a suite

A crate's vectors join the harness in four steps; nothing else (drivers,
justfile, CI) changes.

1. **Vectors.** Put the file where the crate owns it, e.g.
   `crates/pr-crypto/vectors/aead.json`, in the `pr-vectors/1` layout.
2. **Dependency.** In `tools/vectors/Cargo.toml`:
   `pr-format = { path = "../../crates/pr-format" }`. The crate must build
   for `wasm32-wasip1` (`cargo build -p pr-vectors --target wasm32-wasip1`)
   with its default features, and the checked code must be deterministic
   (next section). If it is not, the crate keeps its own harness and
   registers it as external instead.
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
   Return `Err` with a short reason; never panic (a panic aborts the WASM
   run and fails every target, but tells less).
4. **Registry.** Add the module in `src/suites/mod.rs` and one entry to
   `ALL`. The registry test checks that names are unique.

Structure vectors of `spec/vectors/` (C-02 `pr-format`): implement `load` as
`pr_vectors::spec_manifest::load(source)`; every case then carries the
vector's members plus `structure` and `format`, and its id is
`<Structure>/<vector id>`. Decode `cbor` (hex) by `structure`, and compare
with `valid` and `fails`. Vectors whose rule belongs to another package are
skipped by returning `Ok(())` for them, with the reason in a comment and a
list in the suite, as `crates/pr-format/tests/spec_vectors.rs` does natively.

## Every vector file is accounted for

`js/external.mjs` first checks that every file below `crates/*/vectors/`,
`tools/vectors/vectors/` and `spec/vectors/` is

- read by a registered suite (`pr-vectors files`), or
- below a `covers` path of an external harness in `external.json`, or
- on the `ignore` list of `external.json`, with a `reason`.

Anything else fails `just vectors`, naming the file. An external `covers`
path or an `ignore` path that holds no vector file fails as well, so the
table cannot go stale. `spec/vectors/` itself also rejects any file the
manifest does not list, whatever its extension (`spec_manifest::load`).

## Pinned inventory of `spec/vectors/`

`spec/inventory` fails unless `spec/vectors/` holds exactly the number of
structures and of valid and invalid vectors in `spec_manifest::PINNED`
(`src/spec_manifest.rs`, one line), and its message names both:

```text
error: spec/vectors/ holds 67 structures, 96 valid, 515 invalid vectors, expected 134 structures, 199 valid, 1014 invalid vectors (spec_manifest::PINNED; …)
```

When the spec vectors change on purpose, change that one line in the same
commit. The pending F-02 update makes it
`Counts { structures: 134, valid: 204, invalid: 1025 }`.

## External harnesses

`tools/vectors/external.json` lists the vector harnesses that `just vectors`
runs after `pr-vectors`, in order; a failing one fails `just vectors`:

```json
{"name": "…", "recipe": "<just recipe>", "covers": ["<dir>/", "<file>"], "why": "why it cannot be a pr-vectors suite"}
```

The list starts with a `self-test` entry (`just vectors-external-selftest`,
the example suite natively), which keeps the path exercised; keep it.

**C-01 `pr-crypto`** adds at merge:

```json
{"name": "pr-crypto KATs", "recipe": "crypto-vectors", "covers": ["crates/pr-crypto/vectors/"], "why": "wasm32-unknown-unknown with getrandom wasm_js (ADR 0540), test-only test-vectors feature only in pr-crypto-kat (ADR 0541); wasm-bindgen harness on native, Node, Chromium, Firefox"},
{"name": "pr-crypto Argon2id module", "recipe": "crypto-kdf-wasm", "covers": [], "why": "browser Argon2id module (ADR 0304, 0544): layout, KATs, residue scan"}
```

and drops its own `vectors: crypto-vectors crypto-kdf-wasm` recipe; the two
recipes stay as they are.

**C-02 `pr-format`** (branch `c02-pr-format`: own `just vectors` running
`spec_vectors` and `pr-sigil`'s `vectors` test as `wasm32-wasip1` under
`node:wasi` via `tools/ci/wasi-runner.mjs`, ADR 0526) moves onto this
harness at merge:

1. Register a suite `pr-format/structures` (`src/suites/format.rs`) whose
   `load` is `spec_manifest::load` and whose `check` decodes `cbor` by
   `structure` with `pr-format` and compares with `valid` and `fails`, with
   the skip list of `crates/pr-format/tests/spec_vectors.rs`. `pr-format`
   already builds for `wasm32-wasip1` (ADR 0526). Its `inputs` is
   `spec/vectors/`, like `spec/inventory`.
2. The `pr-sigil` WASM run is already covered by `pr-sigil/sigils`.
3. The native differential against `spec/tools/strict_cbor.py` (needs
   python3, cannot run under WASI) becomes an external entry with its own
   recipe, e.g. `{"name": "pr-format reference decoder", "recipe":
   "format-reference-decoder", "covers": [], "why": "native only: spawns
   python3"}` running `cargo test --locked -p pr-format --test
   reference_decoder`.
4. Delete `tools/ci/wasi-runner.mjs` and C-02's `vectors` recipe; ADR 0526
   is superseded by ADR 0010 for the runner (`node:wasi` is the
   experimental host ADR 0010 rejected).

If that cannot be done at merge, the interim is to rename C-02's recipe
(e.g. `format-vectors`) and list it as an external harness; the
registration check needs nothing more, since `spec/inventory` already
reads every file of `spec/vectors/`.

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
| `js/external.mjs` | registration check, runs the external harnesses |
| `external.json` | external harnesses and ignored vector files |
| `vectors/example-sha2.json` | the example suite |
