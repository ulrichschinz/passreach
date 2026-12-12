# F-03f (K-06) — Deterministic CBOR: results

Decision and reasoning: `docs/adr/0306-deterministic-cbor.md`.
Machine: Apple silicon (aarch64-apple-darwin, 10 cores), Rust 1.100.1, nightly for fuzzing
(2026-12-05 in round 1, 2026-12-10 in round 2), `wasm-opt` from binaryen. All numbers below were
produced by the commands in the last section.

Two rounds:

1. **Spike** (2026-12-11): three backends, tests, one hour of fuzzing per target.
2. **Fix round** (2026-12-12): the spike was aligned with the F-02 spec draft (`spec/protocol.md`,
   `spec/cddl/`, `spec/vectors/` on branch `worktree-agent-a37e525ad4c056a47`). The spec is
   authoritative. The critique's tests and its structured fuzz target were adopted. Numbers
   marked "round 1" predate the alignment.

## Result in one paragraph

Use a hand-written tokenizer and writer in `pr-format` (no runtime CBOR dependency) and keep
`minicbor` as a dev-dependency for differential tests and fuzzing. Neither `minicbor` nor
`ciborium` enforces deterministic encoding; with either one we write all strictness and all
preservation logic ourselves, and the crate only replaces a 60-line head parser that then needs
a workaround to detect non-shortest encodings. If a crate must be used, it is `minicbor`.

## What was built

One schema layer (`codec/src/schema.rs`, 1 014 lines) for `Record`, `Commit`, `AeadSealed`,
`vault_heads`, `ItemBody`, `Field`, `Uri`, plus schema checks for the `ItemBody` elements under
keys 14–18 and 99, and the single-structure spec rules. It sits on a small interface
(`codec/src/token.rs`): `Tokenizer::next() -> Token` and a `Writer` with eight item methods.
Three backends implement it:

| Backend | File | Lines | Uses |
|---|---|---|---|
| own | `codec/src/own.rs` | 163 | nothing |
| minicbor | `codec/src/mini.rs` | 148 | `minicbor::Decoder` / `Encoder` 2.3.1 |
| ciborium-ll | `codec/src/cib.rs` | 143 | `ciborium_ll::Decoder` / `Encoder` 0.2.2 |

Every test and every fuzz oracle runs against all three. They produce identical bytes, identical
values and identical accept/reject verdicts. Because the minicbor and ciborium-ll backends share
the schema layer, agreement between them checks the tokenizers only; the independent oracles are
the spec vectors and the structured fuzz target (see "Tests" and "Fuzzing").

## Comparison

| Criterion | own | minicbor 2.3.1 | ciborium 0.2.2 |
|---|---|---|---|
| `no_std` + `alloc` (no_std cdylib for wasm32 links) | yes | yes (`default-features = false`, `alloc`) | yes (`ciborium-ll` + `ciborium-io/alloc`; also `ciborium` itself) |
| Strict decoder out of the box | n/a | no: 13 of 25 malformed inputs rejected by derive | no: 7 of 25 (serde derive), 3 of 25 (`Value`) |
| Strictness we must add | everything (that is the codec) | shortest form (via position delta), key order, key kinds, duplicates, closed schema, trailing bytes, tag policy, limits, depth, spec rules | the same, plus slicing string bodies ourselves (`ciborium-ll` copies through `Read`) |
| Reports encoded width of an integer | yes | no | no |
| Preserving unknown entries | raw slices | hand-written (derive cannot) | hand-written, or `Value` tree (re-encoding then depends on `Value` being canonical) |
| Derive for array structs | no | yes, `#[cbor(array)]` | yes (tuple structs) |
| Derive for integer-keyed maps | no | yes, `#[cbor(map)]` + `#[n(i)]` | no (serde structs have text keys); `[u8; N]` needs glue to become a byte string |
| Derive output usable as is | n/a | no: skips unknown keys and extra elements, ignores order, duplicates, trailing bytes, value ranges | no |
| Runtime crates added | 0 | 1 | 5 (`ciborium-ll`, `ciborium-io`, `half`, `zerocopy`, `cfg-if`); serde path: 8 |
| Build-time proc-macro crates | 0 | 0 (5 with `derive`) | 5 (`zerocopy-derive`, `syn`, `quote`, `proc-macro2`, `unicode-ident`) |
| `unsafe` in the codec crate | none (`forbid`) | 6 blocks | none in `ciborium*`; plenty in `half`/`zerocopy` |
| Panics on decoder paths | none (clippy denies `unwrap`, `expect`, `panic`, indexing, unchecked arithmetic) | none seen | `assert!`, `unreachable!` in `ciborium-ll` |
| Licence | ours | BlueOak-1.0.0 | Apache-2.0 |
| Last release | — | 2026-10-18 (at least 4 releases in 2026) | 2024-01-24 (none since) |
| WASM size, `wasm-opt -Oz` (schema layer included) | 38 098 B | 45 537 B | 40 037 B (`ciborium-ll`) |
| WASM delta over empty baseline (271 B) | **+37 827 B** | +45 266 B | +39 766 B; `ciborium::Value` decode+encode alone, no schema: +46 713 B |
| WASM gzip -9 | 16 677 B | 19 206 B | 17 609 B |
| WASM round 1 (before the spec alignment) | +28 804 B | +36 730 B | +30 730 B |
| Spec vectors (1 162 CBOR vectors, profile; 128 typed) | 0 disagreements | 0 | 0 |
| Fuzz round 2, 10 min per target | 29.0 M runs, no finding | 30.7 M runs, no finding | 27.9 M runs, no finding |
| Fuzz round 2, differential (all three) and structured (own) | 13.6 M runs / 1.24 M runs, no finding | (same) | (same) |
| Fuzz round 1, 1 h per target (before the alignment) | 165.6 M runs, no finding | 164.2 M runs, no finding | 120.0 M runs, no finding |

The WASM numbers contain the complete schema layer; the difference between the columns is the
cost of the tokenizer: minicbor +7.4 kB, ciborium-ll +1.9 kB over own. The alignment added about
9 kB to every backend (schema checks for keys 14–18/99, spec rules, encoder self-check).

### Strictness "for free"

`cargo test --test free_strictness -- --nocapture`. Idiomatic high-level API of each crate against
25 malformed inputs: array-level faults on a `Record`, map-level faults on a minimal `ItemBody`
(the spec's outer structures are arrays, so map faults are probed on an integer-keyed body;
serde's column uses `BTreeMap<u64, Value>` there, since serde derive has no integer keys).
"guard" = generic validation by this spike's walker, then derive decode, then re-encode and
compare.

| malformed input | minicbor derive | ciborium serde derive | ciborium Value | minicbor derive + guard | this spike |
|---|---|---|---|---|---|
| non-shortest integer | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| non-shortest length | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| indefinite-length array | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| indefinite-length byte string | rejects | rejects | ACCEPTS | rejects | rejects |
| indefinite-length map (body) | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| float where integer expected (7.0) | rejects | rejects | ACCEPTS | rejects | rejects |
| tag around a field (tag 1) | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| tag around the whole item (55799) | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| trailing bytes | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| extra array element | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| missing last element | rejects | rejects | ACCEPTS | rejects | rejects |
| map keys out of order (body) | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| duplicate map key (body) | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| non-shortest map key (body) | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| text map key (body) | rejects | rejects | ACCEPTS | rejects | rejects |
| missing required key (body) | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| array claims 2^60 elements | rejects | ACCEPTS | rejects | rejects | rejects |
| byte string claims 2^60 bytes | rejects | rejects | rejects | rejects | rejects |
| fixed-size byte string too short | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| invalid UTF-8 in text | rejects | rejects | rejects | rejects | rejects |
| undefined in place of null | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| null where integer required | rejects | rejects | ACCEPTS | rejects | rejects |
| wrong struct_type string | ACCEPTS | ACCEPTS | ACCEPTS | ACCEPTS | rejects |
| revision 0 (spec: revision >= 1) | ACCEPTS | ACCEPTS | ACCEPTS | ACCEPTS | rejects |
| wrapped key ciphertext 47 bytes (spec: 48) | ACCEPTS | ACCEPTS | ACCEPTS | ACCEPTS | rejects |

Rejected without any code of ours: minicbor derive 13/25, ciborium serde derive 7/25,
`ciborium::Value` 3/25. The guard closes every encoding gap but none of the schema constants and
value ranges, and it reports one coarse error for everything. (In round 1 the matrix had 21
`Record` probes, map faults on the then map-shaped `Sealed`: 11 / 7 / 3.) `ciborium::Value`
bounds recursion on its own (100 000 nested arrays are rejected).

### Speed

`cargo run --profile bench-speed --example bench` (opt-level 3, LTO), median of 301 runs.
Commit with 500 ops = 27 364 B; its 500 records (48 B wrapped key, 528 B sealed body each) =
376 442 B; item body = 288 B with unknown and schema-checked entries. Measured after the fix-round
fuzz runs had ended, but with other processes on the machine; the numbers move by ±50 % between
runs, so read them as orders of magnitude.

| backend | encode commit (500 ops) µs | decode commit µs | encode 500 records µs | decode 500 records µs | encode MiB/s | decode MiB/s | encode item body µs | decode item body µs |
|---|---|---|---|---|---|---|---|---|
| own | 6.9 | 17.1 | 197.2 | 137.2 | 1887 | 2495 | 6.7 | 2.1 |
| minicbor | 9.8 | 22.1 | 172.2 | 120.2 | 2116 | 2707 | 6.3 | 2.7 |
| ciborium-ll | 12.7 | 21.3 | 199.2 | 127.4 | 1817 | 2589 | 6.4 | 2.9 |

`encode_item_body` now decodes its own output as a self-check, which roughly triples its cost.
All three are far faster than anything around them (one ML-DSA-87 verification is orders of
magnitude slower than decoding a full commit). Speed does not separate the candidates.

## Tests

`cargo test` in `spikes/f03f` — 29 test functions, all green; all but `critique.rs` run all three
backends.

| File | Content |
|---|---|
| `tests/strict.rs` (7 tests) | round trips incl. 0/1/23/24/255/256/500 ops, genesis commit, tombstone; **161 hand-built single-fault rejection vectors**, each with the exact expected error on every backend; depth limit; unknown-entry preservation with hand-built expected bytes; encoder guards (ambiguous values, shadowing keys, non-uint keys, spec rules on the way out) |
| `tests/spec_vectors.rs` (3 tests) | **spec cross-check**: every CBOR vector of `spec/vectors/manifest.json` through `validate` (1 162 vectors with `F03F_SPEC_DIR` set, 149 from the local copy otherwise; 0 disagreements); typed decode of `Record`, `Commit`, `ItemBody`, and `Field`, `Uri`, `VaultHead`, `AeadSealed` and the six `ItemBody` element structures wrapped into a body, heads map or record (128 vectors, 0 disagreements, every accepted one re-encodes to the same bytes); depth-convention boundaries |
| `tests/critique.rs` (4 tests) | the reviewer's tests from the critique round, adopted; its printed observations are now assertions against the spec (non-shortest heads at every width for majors 0–6, key kinds, tag-24 rules, simple values, reserved bytes, UTF-8, depth and tag depth, huge lengths, preservation with modify, field kinds as text, encoder refusals) |
| `tests/props.rs` (12 property tests) | `decode(encode(x)) == x` for `Record`, `Commit`, `vault_heads`, `ItemBody` (1 500 cases each, generators produce only spec-valid values); arbitrary profile-valid CBOR as unknown value survives decode → modify → encode byte-identically (1 500); `encode(decode(b)) == b` and backend agreement on mutated encodings of all four structures, mutated arbitrary CBOR, random bytes and CBOR-like random bytes (4 000 cases each) |
| `tests/alloc_limit.rs` (1 test) | counting allocator: 64 hostile length claims (2^31, 2^32, 2^60, 2^64−1 on arrays, maps, byte and text strings, at 16 positions incl. password history and conflicts) are rejected with ≤ 256 B allocated; a claim the input could satisfy by count allocates < 16 KiB; 100 000-deep nesting is rejected without allocation or stack growth; a valid 500-op commit (27 380 B) allocates 56 464 B |
| `tests/free_strictness.rs` (2 tests) | the matrix above, pinned by assertion |

The spec vectors are read from `$F03F_SPEC_DIR` (a directory with `vectors/manifest.json`), else
from `../../../spec` relative to the crate (the repository's `spec/` once F-02 is merged), else
from `codec/tests/spec-vectors/` — a copy of the 15 relevant vector files, with their source
commit in `SOURCE` there. The full-set numbers above were produced with
`F03F_SPEC_DIR=<spec worktree>/spec`, spec commit `05eb1e2` (the local copy is from `393efda`).

The rejection table covers: framing and truncation, shortest form (integers, string, array and
map lengths, map keys), indefinite lengths, floats, tags, simple values and reserved bytes,
closed array schema (arity, suite, `struct_type`, fixed sizes, ranges, enumerations), the
`AeadSealed` array and its ciphertext sizes, the C-02 spec rules (`Rule`), `vault_heads` keys,
`ItemBody`/`Field`/`Uri` required keys, key kinds (text, negative, byte-string and mixed keys),
schema-checked keys 14–18 and 99, length claims of 2^60 and 2^64−1, nesting depth, size limits,
and the structural rules inside preserved unknown values.

## Fuzzing

Targets in `fuzz/fuzz_targets/`:

- `own`, `minicbor`, `ciborium` (one backend each) and `differential` (all three, verdicts and
  values compared): each input goes to all four decoders (strict `Record`, `Commit`,
  `vault_heads`; preserving `ItemBody`) and to the generic validator. Oracles: no panic; no
  allocation above 64 MiB (`-malloc_limit_mb=64`); `encode(decode(b)) == b` whenever a decoder
  accepts; the re-encoded bytes decode to the same value; nothing a typed decoder accepts is
  rejected by the validator.
- `structured` — **written by the reviewer in the critique round, adopted** (only adapted to the
  required `ItemBody` keys). An independent oracle: it generates a value tree, encodes it with its
  own canonical encoder, and asserts that the spike accepts it iff its depth (spec rule 8) is
  within the limit; that it survives as an `ItemBody` unknown value byte for byte, also after the
  body was modified; and that a copy with exactly one injected defect (non-shortest head or key,
  swapped or duplicated keys, trailing byte inside tag 24, indefinite length, float) is rejected,
  both by `validate` and inside an `ItemBody`.

### Round 2 (after the spec alignment), 10 minutes per target

All five targets in parallel, one process each, `-max_total_time=600 -max_len=4096
-malloc_limit_mb=64`, 2026-12-12 06:47:32 to 06:57:37 CET, run under `caffeinate -i`, starting
from the minimised round-1 corpora plus `fuzz/seeds`. Final libFuzzer lines:

```
own:          #28960456  DONE   cov: 1864 ft: 3925 corp: 910/54Kb lim: 4096 exec/s: 48187 rss: 524Mb
minicbor:     #30653080  DONE   cov: 2049 ft: 4808 corp: 1054/58Kb lim: 4096 exec/s: 51003 rss: 529Mb
ciborium:     #27906688  DONE   cov: 1939 ft: 4272 corp: 967/54Kb lim: 4096 exec/s: 46433 rss: 544Mb
differential: #13559857  DONE   cov: 4906 ft: 10211 corp: 1064/72Kb lim: 4096 exec/s: 22562 rss: 514Mb
structured:   #1242813   DONE   cov: 1025 ft: 4858 corp: 1121/420Kb lim: 4096 exec/s: 2067 rss: 1123Mb
```

No crash, panic, oracle failure, OOM, timeout or slow unit on any target. An earlier attempt of
this round (06:22) is void: the machine was suspended during it (libFuzzer reported a 914 s
"slowest unit" on four targets and 1 159 s of wall time for a 600 s budget; the saved slow units
replay in 0 ms). It also had no crash, but it is not counted.

### Round 1 (before the spec alignment), 1 hour per target

`own`, `minicbor`, `ciborium`, `differential` in parallel, `-max_total_time=3600`, 2026-12-11
21:11:09 to 22:11:15 CET:

```
own:          #165570363  DONE   cov: 1573 ft: 4197 corp: 847/62Kb lim: 4096 exec/s: 45978 rss: 611Mb
minicbor:     #164157166  DONE   cov: 1749 ft: 4859 corp: 973/59Kb lim: 4096 exec/s: 45586 rss: 576Mb
ciborium:     #120039000  DONE   cov: 1652 ft: 4279 corp: 874/57Kb lim: 4096 exec/s: 33334 rss: 592Mb
differential: #57271434   DONE   cov: 4337 ft: 10693 corp: 1014/83Kb lim: 4096 exec/s: 15904 rss: 533Mb
```

No finding. The code fuzzed then differs from the current code (map-shaped `Sealed`, integer
kinds, looser key rule, fewer schema checks), so this hour does not carry over; the hour is
required again for C-02 (ADR 0306, acceptance criterion 3). The reviewer separately ran
`structured` for 721 s against the round-1 code (3.1 M runs) without a finding.

The committed corpus (`fuzz/corpus/<target>/`) is the `cargo fuzz cmin` result after round 2:
889 / 1 051 / 972 / 1 066 / 1 099 files, 49 / 56 / 53 / 70 / 411 KB of inputs.

## Findings

- **Fuzzing: no crash, no panic, no oracle failure, no OOM, no timeout** in round 1 (1 h × 4)
  and round 2 (10 min × 5).
- **Spec alignment** (critique Majors M1–M6), all fixed: `Sealed` was a map instead of the spec's
  `AeadSealed` array (all four valid spec `Record` vectors were rejected before); `Field.kind`
  and `Uri.match` were integers instead of text; byte-string keys of any length were accepted
  inside open maps and unknown values; the decoders lacked the CDDL constraints (suite 0 only,
  revision ≥ 1, chain sequence ≤ 9999, ciphertext sizes, required keys) and the single-structure
  spec rules; the fuzz oracles were not independent. The depth convention already matched what
  F-02 has since pinned as spec rule 8.
- The spike now agrees with the spec's reference decoder on all 1 162 CBOR vectors and reaches
  the expected typed verdict on all 128 vectors of the structures it implements.
- Structural findings that drive the decision: neither crate enforces deterministic encoding
  (matrix above); neither reports the encoded width of an integer, so shortest form has to be
  recovered from the position delta; `ciborium-ll` reads string bodies through `Read` into
  buffers instead of borrowing; `ciborium-ll` contains `assert!`/`unreachable!` on decoder paths;
  the minicbor adapter is no shorter than the hand-written tokenizer it replaces.

### Spec points that are open or ambiguous (for F-02)

1. **`linked` field value.** The CDDL says `4: any`; the prose says the value is the target
   `field_id`. Whether a decoder must reject a `linked` field whose value is not `bstr .size 8` is
   not stated. The spike accepts any value (preserved) and exposes `linked_target()`.
2. **`Uri` default match mode.** An absent key 2 and an explicit `"host"` mean the same thing but
   are two encodings. The spike preserves presence; the spec does not say whether writers must
   omit the default.
3. **Id-keyed maps inside unknown values.** §2.1 rule 5 allows byte-string keys only in maps
   *named in the CDDL*, but `strict_cbor.py` (declared the reference) accepts an all-16-byte-id
   map anywhere, including inside preserved unknown values. The spike follows the reference
   decoder; the text and the reference should say the same.
4. **`vault_heads` key size.** The CDDL writes `{ * bstr => VaultHead }` without `.size 16`; the
   16-byte requirement comes only from profile rule 5.
5. **Limits not in the spec**: maximum `vault_heads` entries and maximum encoded `Record` size
   (the spike uses 4096 and 320 KiB); whether the 256 KiB item limit applies to the `ItemBody`
   encoding before padding (the spike assumes so).
6. Depth (now rule 8) and the first `Commit` element (now `suite`) were ambiguous in round 1 and
   are settled by the current draft.

## Not done

- The test suite ran natively only. For wasm32: `no_std` build of the library with each backend,
  the `no_std` cdylib, and a Node round-trip check of the optimised modules (`check-wasm.mjs`:
  same output hash from all three backends, trailing byte rejected). Running the spec vectors on
  WASM is open for C-02.
- Round-2 fuzzing ran 10 minutes per target, not an hour.
- Fuzz inputs were capped at 4096 bytes; the 500-op limit, size limits and large padding steps are
  covered by unit tests and spec vectors only.
- Line coverage was not measured in this spike (the reviewer measured 98.84 % on the round-1
  code).
- `cargo deny` / `cargo vet` were not run for the spike's dependencies.
- `ItemBody` keys 14–18 and 99 are schema-checked but not typed; account-vault bodies,
  `SignedCommit` / `Signed<T>` and `Embedded<T>` (ADR API sketch) were not built.

## Reproduce

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd spikes/f03f

cargo test                                   # 29 tests, three backends each (critique.rs: own)
F03F_SPEC_DIR=/path/to/spec cargo test --test spec_vectors -- --nocapture   # full spec set
cargo test --test strict -- --nocapture      # prints the rejection case count per backend
cargo test --test free_strictness -- --nocapture   # strictness matrix
cargo test --test alloc_limit -- --nocapture
cargo clippy --all-targets -- -D warnings
cargo fmt --all --check

./measure-wasm.sh                            # no_std cdylib per backend, wasm-opt -Oz
node check-wasm.mjs                          # the optimised modules really round-trip
cargo run --profile bench-speed --example bench

cd fuzz
cargo run --manifest-path ../Cargo.toml --example seeds -- "$PWD/seeds"   # regenerate seeds
cargo +nightly fuzz run own corpus/own seeds -- \
    -max_total_time=600 -max_len=4096 -malloc_limit_mb=64 -print_final_stats=1
# same for: minicbor, ciborium, differential, structured (3600 for the C-02 hour)
```
