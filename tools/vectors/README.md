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
something, runs the external harnesses (crates that keep their own
runner, see "External harnesses") and checks that the rule parts
`pr-format` hands off are covered by their owners (see "Rules handed off
by pr-format").

## Running

```sh
just vectors                       # all four targets, then the negative control
just vectors targets=native,node   # a subset
```

`just vectors` builds the native binary and the `.wasm`, installs the
extension's pinned Playwright and its browsers (`just ext-browsers`), runs
`js/run.mjs`, `js/external.mjs` and `js/handed-off.mjs`. Output:

```text
pr-vectors: example/sha2 (10), pr-sigil/sigils (24), spec/inventory (1286), pr-format/structures (1254); 2574 cases
  ok   native (disk)                55 ms  control ok  darwin-arm64
  ok   native (bundle)              60 ms  control ok  darwin-arm64
  ok   node wasm32-wasip1          119 ms  control ok  Node v26.12.1
  ok   chromium wasm32-wasip1      106 ms  control ok  chromium 160.0.8195.19
  ok   firefox wasm32-wasip1       149 ms  control ok  firefox 162.0
pr-vectors: native (disk), native (bundle), node wasm32-wasip1, chromium wasm32-wasip1, firefox wasm32-wasip1 passed with identical reports; negative control failed exactly the corrupted case on each
pr-vectors registration: all 137 vector files are read by a suite, an external harness or ignored
pr-vectors external: self-test (just vectors-external-selftest)
  …
  ok   self-test                   106 ms  just vectors-external-selftest
  ok   pr-format reference decoder   2252 ms  just format-reference-decoder
pr-vectors external: self-test, pr-format reference decoder passed
pr-vectors handed-off: rule parts pr-format leaves to their owners (tools/vectors/handed-off-rules.json)
  pending C-03 pr-account: 14 rules, 14 vectors (crates/pr-account does not depend on pr-format yet)
  pending C-04 pr-vault: 4 rules, 3 vectors (crates/pr-vault does not depend on pr-format yet)
pr-vectors handed-off: passed; negative control failed each of 2 owners without a declaration (11 Cargo forms of the dependency, 4 kinds of source beyond the skeleton) or with an empty test file or a test that names too few vectors, and passed with complete ones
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
`wasm32-unknown-unknown` with `getrandom`'s `wasm_js` backend (ADR 0540),
enables its `test-vectors` feature only in `pr-crypto-kat` (ADR 0541) and
its `wasm-kdf` feature only in `pr-crypto-kat` and `pr-crypto-kdf-wasm`
(ADR 0544); it is registered (see "External harnesses").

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

Structure vectors of `spec/vectors/`: implement `load` as
`pr_vectors::spec_manifest::load(source)`; every case then carries the
vector's members plus `structure` and `format`, and its id is
`<Structure>/<vector id>`. `src/suites/format.rs` (`pr-format/structures`)
is the example: it decodes `cbor` (hex) by `structure` and compares with
`valid`, `fails` and the declared rule; the vectors whose rule part belongs
to another package come from `handed-off-rules.json`, which it reads as an
input.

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

**C-01 `pr-crypto`** is registered (in `external.json` above): "pr-crypto
KATs" (`just crypto-vectors`: the `pr-crypto-kat` harness natively, in Node,
Chromium and Firefox, byte-identical reports; covers
`crates/pr-crypto/vectors/`) and "pr-crypto Argon2id module"
(`just crypto-kdf-wasm`: layout check, the Argon2id KATs, residue scan and
error paths of `crates/pr-crypto/kdf-wasm`). pr-crypto has no recipe of its
own named `vectors`; `just vectors` runs both.

**C-02 `pr-format`** runs on this harness: the suite `pr-format/structures`
on all four targets, and the native differential against
`spec/tools/strict_cbor.py` (needs python3, cannot run under WASI) as the
external entry `pr-format reference decoder` (`just
format-reference-decoder`). ADR 0526 and its `node:wasi` runner are
superseded by ADR 0010.

## Rules handed off by pr-format

`handed-off-rules.json` (ADR 0521) is the one list of spec rules, or parts
of rules, that `pr-format` cannot decide from one decoded structure because
they need a hash, a signature or account-chain state. Per rule it names the
owner (`owners`: package, crate, directory), the handed-off `part`,
`pr-format`'s own part (`pr_format_part`, with the vector or test that
covers it; `null` if the rule is handed off whole) and the spec `vectors`
that `pr-format` accepts and the owner must reject. `reported_as` lists
vectors that break two rules, of which `pr-format` reports the other;
`undeclared_rule_ids` gives the rule of rule vectors without `rule_id`.

**`rule_id` and `also_breaks` in spec vectors (ADR 0128 item 4).** Every
invalid vector with `"fails": "rule"` names the rule it breaks in `rule_id`.
A rule vector breaks only that rule, unless its defect cannot avoid a
further one: then `also_breaks` lists the other rule ids (today
`RekeyRequest/entries-swapped`, `CommitsResponse/record-unpadded`,
`ChainListResponse/signer-not-remaining`). The spec does not fix the order
in which an implementation checks rules, so an owning package's test (C-03,
C-04, S-xx, …) passes such a vector if the implementation rejects it at the
rule stage and reports `rule_id` **or any rule in `also_breaks`**; reporting
a rule outside both, or accepting the vector, fails. Example:
`RekeyRequest/entries-swapped` may be reported as `rekey-atomic`.
`validate.py` reports `rule_id` (its check order is the spec's reference
order) and checks that `also_breaks` is exactly the set of further rules
its checks find.

- `pr-format/structures` and `crates/pr-format/tests/spec_vectors.rs` take
  their exceptions only from this file and fail on any entry that is no
  longer needed (a listed vector `pr-format` rejects, an id the spec does
  not hold).
- `js/handed-off.mjs` (step three of `just vectors`) reports an owner as
  pending while its crate is the skeleton (only `src/lib.rs`, holding its
  "Skeleton only" line and besides comments only inner attributes such as
  `#![forbid(unsafe_code)]`; no `tests/`) and does not depend on `pr-format` in
  any Cargo form (plain or quoted key, `.workspace`, a
  `[…dependencies.pr-format]` table, the key inside an inline table or
  after a dot under `[target.…]`, also build or dev, a renamed
  dependency with `package = "pr-format"`, a path to the crate). Once
  either changes, the crate must contain `handed-off-coverage.json`:

  ```json
  {"format": "pr-handed-off-coverage/1", "package": "C-03",
   "rules": ["chain-signature", "…"], "vectors": ["SignedChainEntry/genesis-wrong-ik-signature", "…"],
   "tests": ["tests/handed_off.rs"]}
  ```

  naming every rule id and vector id listed for that owner and at least
  one existing test file; the named files must hold a `#[test]` and either
  read `handed-off-rules.json` or name every listed vector id. Otherwise
  `just vectors` fails and names the missing ids. The natural test reads
  `handed-off-rules.json`, filters by its package and runs every listed
  vector, plus its own tests for the handed-off parts without a vector. A
  negative control (temporary copies in which every owner depends on
  `pr-format` in each Cargo form, or has each kind of source beyond the
  skeleton, without a declaration; one with an empty test file; one whose
  `#[test]` names no vector, and one that names all but the last) must
  fail for every owner and name every missing id. The check proves bookkeeping only: that
  the owner's tests really reject each vector is for the C-03 and C-04
  critiques to verify.
- Moving a part into `pr-format` later: enforce it, remove its vectors
  from the file; the tests then demand it.

## Files

| Path | Purpose |
|---|---|
| `src/lib.rs` | `Suite`, `Source`, `Bundle`, `run`, the report |
| `src/json.rs`, `src/hex.rs` | strict JSON parser, lowercase hex |
| `src/spec_manifest.rs` | loader for `spec/vectors/` and the `spec/inventory` suite |
| `src/suites/` | the registry and the registered suites (`format.rs`: `pr-format/structures`) |
| `src/main.rs` | the command line |
| `js/wasi.mjs` | minimal WASI host for Node and browsers |
| `js/run.mjs` | runs all targets, compares, negative control |
| `js/external.mjs` | registration check, runs the external harnesses |
| `js/handed-off.mjs` | owners cover the rule parts `pr-format` hands off |
| `handed-off-rules.json` | the rule parts `pr-format` hands off (ADR 0521) |
| `external.json` | external harnesses and ignored vector files |
| `vectors/example-sha2.json` | the example suite |
