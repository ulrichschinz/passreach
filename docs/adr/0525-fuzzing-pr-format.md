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
  single-defect injection: the independent oracle). `structured` also
  passes its canonical encoding through the round-trip oracle of all 129
  decoders and requires every decoder to reject the one with a defect.
- `-max_len` per target follows the largest realistic structure of the
  family (8–64 KiB; 4 KiB for `structured`). The 500-op and size limits
  above that are covered by unit tests and spec vectors.
- Seeds are generated from the spec vectors (`make-seeds.py`, not
  committed). The corpora are minimised after a long run with
  `tools/fuzz/fuzz.py minimise` and committed as one archive per target,
  `fuzz/corpus/<target>.tar.xz` (ADR 0760); their licence is in
  `REUSE.toml`. The spec vectors are not in the archives: every run gets
  them as seeds. Corpus and seeds together hold a valid instance of each
  structure of the target's family; `tests/fuzz_corpus.rs` fails otherwise.
- Every run uses `fuzz/cbor.dict` (CBOR heads in every width, indefinite
  lengths, floats, simple values, tags, the spec's struct types) and
  `-use_value_profile=1`. `fuzz/plant-check.sh` weakens the shortest-form
  check and requires every target to find it; results in `RESULTS.md`.
- The fuzz workspace's lockfile is vetted in its own cargo-vet store
  (`fuzz/supply-chain/`, safe-to-run); `just vet` checks it. CI uploads
  `artifacts/` and `logs/` of a failed run (ADR 0527).
- `just fuzz-long [seconds]` runs all eight targets in parallel (default
  one hour) and fails on any finding; `just fuzz-short` (five minutes per
  target) runs in CI. Results of each long run go to `fuzz/RESULTS.md`.

## Consequences
- A per-family target covers every structure on every input without 134
  binaries; the price is a lower execution rate per structure.
- Corpora in git grow the repository by a few MB; they make every run,
  including CI's five minutes, start from the coverage already reached.

## Amendment 2026-12-13: head-width mutation for `session`
The `session` target was slow to find the planted non-shortest head
(`plant-check.sh` `w4`): found in two 300 s runs (15 s, 65 s), missed in
two 90 s runs after critique round 1, and on 2026-12-13 found in one of
three 90 s runs (38 s). Its structures are mostly fixed-size fields, so a
byte mutator rarely builds a widened head that still fits the schema and
the size bound: widening needs one byte changed and zero bytes inserted at
the same place.

Decision: the `session` target installs a custom mutator
(`fuzz_mutator!`): one mutation in four re-encodes one CBOR head of the
input in another width (`fuzz/src/mutate.rs`, shortest form included); the
other three are libFuzzer's own. The rest of the input stays intact, so
the decoder reaches the shortest-form check with an otherwise valid
structure.

- The mutation produces exactly the violation class the planted check
  plants, so for `session` the check now shows that this class is
  reached, not how well blind byte mutation finds it. The other seven
  targets keep the default mutator and remain the measure of that.
- Widening also reaches heads below their maximum width in structures
  below their size bound, so `wide` is no longer masked for `session`.
- Other targets can take the same mutator when a planted check shows a
  gap; it is not added where none was seen.
