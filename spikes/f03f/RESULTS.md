# F-03f (K-06) — Deterministic CBOR: results

Decision and reasoning: `docs/adr/0306-deterministic-cbor.md`.
Machine: Apple silicon (aarch64-apple-darwin, 10 cores), Rust 1.100.1, nightly 2026-12-05 for
fuzzing, `wasm-opt` from binaryen. All numbers below were produced by the commands in the last
section.

## Result in one paragraph

Use a hand-written tokenizer and writer in `pr-format` (no runtime CBOR dependency) and keep
`minicbor` as a dev-dependency for differential tests and fuzzing. Neither `minicbor` nor
`ciborium` enforces deterministic encoding; with either one we write all strictness and all
preservation logic ourselves, and the crate only replaces a 60-line head parser that then needs
a workaround to detect non-shortest encodings. If a crate must be used, it is `minicbor`.

## What was built

One schema layer (`codec/src/schema.rs`, 828 lines) for `Record`, `Commit`, `Sealed`,
`vault_heads`, `ItemBody`, `Field`, `Uri`, on a small interface (`codec/src/token.rs`):
`Tokenizer::next() -> Token` and a `Writer` with eight methods. Three backends implement it:

| Backend | File | Lines | Uses |
|---|---|---|---|
| own | `codec/src/own.rs` | 163 | nothing |
| minicbor | `codec/src/mini.rs` | 148 | `minicbor::Decoder` / `Encoder` 2.3.1 |
| ciborium-ll | `codec/src/cib.rs` | 143 | `ciborium_ll::Decoder` / `Encoder` 0.2.2 |

Every test and every fuzz oracle runs against all three. They produce identical bytes, identical
values and identical accept/reject verdicts.

## Comparison

| Criterion | own | minicbor 2.3.1 | ciborium 0.2.2 |
|---|---|---|---|
| `no_std` + `alloc` (no_std cdylib for wasm32 links) | yes | yes (`default-features = false`, `alloc`) | yes (`ciborium-ll` + `ciborium-io/alloc`; also `ciborium` itself) |
| Strict decoder out of the box | n/a | no: 11 of 21 malformed inputs rejected by derive | no: 7 of 21 (serde derive), 3 of 21 (`Value`) |
| Strictness we must add | everything (that is the codec) | shortest form (via position delta), key order, duplicates, closed schema, trailing bytes, tag policy, limits, depth | the same, plus slicing string bodies ourselves (`ciborium-ll` copies through `Read`) |
| Reports encoded width of an integer | yes | no | no |
| Preserving unknown entries | raw slices | hand-written (derive cannot) | hand-written, or `Value` tree (re-encoding then depends on `Value` being canonical) |
| Derive for array structs | no | yes, `#[cbor(array)]` | yes (tuple structs) |
| Derive for integer-keyed maps | no | yes, `#[cbor(map)]` + `#[n(i)]` | no (serde structs have text keys); `[u8; N]` needs glue to become a byte string |
| Derive output usable as is | n/a | no: skips unknown keys and extra elements, ignores order, duplicates, trailing bytes | no |
| Runtime crates added | 0 | 1 | 5 (`ciborium-ll`, `ciborium-io`, `half`, `zerocopy`, `cfg-if`); serde path: 8 |
| Build-time proc-macro crates | 0 | 0 (5 with `derive`) | 5 (`zerocopy-derive`, `syn`, `quote`, `proc-macro2`, `unicode-ident`) |
| `unsafe` in the codec crate | none (`forbid`) | 6 blocks | none in `ciborium*`; plenty in `half`/`zerocopy` |
| Panics on decoder paths | none (clippy denies `unwrap`, `expect`, `panic`, indexing, unchecked arithmetic) | none seen | `assert!`, `unreachable!` in `ciborium-ll` |
| Licence | ours | BlueOak-1.0.0 | Apache-2.0 |
| Last release | — | 2026-10-18 (at least 4 releases in 2026) | 2024-01-24 (none since) |
| WASM size, `wasm-opt -Oz` (schema layer included) | 29 075 B | 37 001 B | 31 001 B (`ciborium-ll`) |
| WASM delta over empty baseline (271 B) | **+28 804 B** | +36 730 B | +30 730 B; `ciborium::Value` decode+encode alone: +46 713 B |
| WASM gzip -9 | 12 706 B | 15 472 B | 13 660 B |
| Fuzz, 1 h (single-backend target) | 165.6 M runs, no finding | 164.2 M runs, no finding | 120.0 M runs, no finding |
| Fuzz, 1 h differential (all three) | 57.3 M runs, no finding, no disagreement | (same run) | (same run) |

The WASM numbers contain the complete schema layer for all seven structures; the difference
between the columns is the cost of the tokenizer: minicbor +7.9 kB, ciborium-ll +1.9 kB over own.

### Strictness "for free"

`cargo test --test free_strictness -- --nocapture`. Idiomatic high-level API of each crate
against 21 malformed `Record` vectors. "guard" = generic validation by this spike's walker, then
derive decode, then re-encode and compare.

| malformed input | minicbor derive | ciborium serde derive | ciborium Value | minicbor derive + guard | this spike |
|---|---|---|---|---|---|
| non-shortest integer | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| non-shortest length | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| indefinite-length array | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| indefinite-length byte string | rejects | rejects | ACCEPTS | rejects | rejects |
| indefinite-length map | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| float where integer expected (7.0) | rejects | rejects | ACCEPTS | rejects | rejects |
| tag around a field (tag 1) | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| tag around the whole item (55799) | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| trailing bytes | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| extra array element | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| missing last element | rejects | rejects | ACCEPTS | rejects | rejects |
| unknown map key | ACCEPTS | rejects | ACCEPTS | rejects | rejects |
| map keys out of order | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| duplicate map key | ACCEPTS | ACCEPTS | ACCEPTS | rejects | rejects |
| array claims 2^60 elements | rejects | ACCEPTS | rejects | rejects | rejects |
| byte string claims 2^60 bytes | rejects | rejects | rejects | rejects | rejects |
| fixed-size byte string too short | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| invalid UTF-8 in text | rejects | rejects | rejects | rejects | rejects |
| undefined in place of null | rejects | ACCEPTS | ACCEPTS | rejects | rejects |
| null where integer required | rejects | rejects | ACCEPTS | rejects | rejects |
| wrong struct_type string | ACCEPTS | ACCEPTS | ACCEPTS | ACCEPTS | rejects |

The guard column (generic validation + derive decode + re-encode + byte compare) closes every
gap except a semantic one (`struct_type` is a plain `String` to derive), but it reports one coarse
error for everything and still needs hand-written code for `ItemBody` preservation.

Rejected without any code of ours: minicbor derive 11/21, ciborium serde derive 7/21,
`ciborium::Value` 3/21. (The serde column depends partly on the glue type written for byte
strings; e.g. it has no fixed-size check.) `ciborium::Value` does bound recursion on its own
(100 000 nested arrays are rejected).

### Speed

`cargo run --profile bench-speed --example bench` (opt-level 3, LTO), median of 301 runs.
Commit with 500 ops = 27 364 B; its 500 records (48 B wrapped key, 528 B sealed body each) =
379 442 B; item body = 218 B with unknown entries.

| backend | encode commit (500 ops) µs | decode commit µs | encode 500 records µs | decode 500 records µs | encode MiB/s | decode MiB/s | encode item body µs | decode item body µs |
|---|---|---|---|---|---|---|---|---|
| own | 5.3 | 12.9 | 112.8 | 87.3 | 3284 | 3872 | 2.6 | 1.1 |
| minicbor | 6.6 | 14.0 | 216.6 | 126.5 | 1738 | 2760 | 3.2 | 1.5 |
| ciborium-ll | 6.5 | 12.9 | 127.3 | 116.3 | 2899 | 3003 | 3.2 | 1.4 |

(Measured while the four 1-hour fuzz runs occupied four of the ten cores; treat as indicative.)

All three are far faster than anything around them (one ML-DSA-87 verification is orders of
magnitude slower than decoding a full commit). Speed does not separate the candidates.

## Tests

`cargo test` in `spikes/f03f` — 22 test functions, all green, each running all three backends:

| File | Content |
|---|---|
| `tests/strict.rs` (7 tests) | round trips incl. 0/1/23/24/255/256/500 ops; **114 hand-built single-fault rejection vectors**, each with the exact expected error on every backend; depth limit; unknown-entry preservation with hand-built expected bytes; encoder guards |
| `tests/props.rs` (12 property tests) | `decode(encode(x)) == x` for `Record`, `Commit`, `vault_heads`, `ItemBody` (1 500 cases each); arbitrary deterministic CBOR as unknown value survives decode → modify → encode byte-identically (1 500); `encode(decode(b)) == b` and backend agreement on mutated encodings of all four structures, mutated arbitrary CBOR, random bytes and CBOR-like random bytes (4 000 cases each) |
| `tests/alloc_limit.rs` (1 test) | counting allocator: 56 hostile length claims (2^31, 2^32, 2^60, 2^64−1 on arrays, maps, byte and text strings, at 14 positions) are rejected with ≤ 256 B allocated; a claim the input could satisfy by count (200 000 fields) allocates < 16 KiB; 100 000-deep nesting is rejected without allocation or stack growth; a valid 500-op commit (27 113 B) allocates 56 464 B |
| `tests/free_strictness.rs` (2 tests) | the matrix above, pinned by assertion |

The property tests were checked to be sensitive: allowing a 2-byte non-shortest head in the own
tokenizer, or disabling the key-order check, each makes three of them fail.

The rejection table covers: framing and truncation, shortest form (integers, string, array and
map lengths, map keys), indefinite lengths (array, map, byte and text string), floats (half,
single, double), tags (2, 0, 1, 55799, misplaced 24, invalid tag-24 content), simple values and
reserved bytes, closed array schema (arity, suite, `struct_type`, fixed sizes, ranges,
enumerations), closed integer-keyed map (unknown, missing, duplicate, misordered, wrongly typed
keys), 16-byte-ID maps, length claims of 2^60 and 2^64−1, nesting depth, size limits, and the
structural rules inside preserved unknown values (incl. RFC 7049 length-first key order).

## Fuzzing

Targets in `fuzz/fuzz_targets/`: `own`, `minicbor`, `ciborium` (one backend each) and
`differential` (all three, verdicts and values compared). Each input goes to all four decoders
(strict `Record`, `Commit`, `vault_heads`; preserving `ItemBody`) and to the generic validator.
Oracles: no panic; no allocation above 64 MiB (`-malloc_limit_mb=64`); `encode(decode(b)) == b`
whenever a decoder accepts; the re-encoded bytes decode to the same value; nothing a typed decoder
accepts is rejected by the validator.

All four targets ran in parallel, one process each, for the full hour
(`-max_total_time=3600 -max_len=4096 -malloc_limit_mb=64`, 2026-12-11 21:11:09 to 22:11:15 CET,
nightly 2026-12-10), starting from a `cargo fuzz cmin`-minimised corpus of the earlier,
interrupted attempt plus `fuzz/seeds`. Final libFuzzer lines:

```
own:          #165570363  DONE   cov: 1573 ft: 4197 corp: 847/62Kb lim: 4096 exec/s: 45978 rss: 611Mb
minicbor:     #164157166  DONE   cov: 1749 ft: 4859 corp: 973/59Kb lim: 4096 exec/s: 45586 rss: 576Mb
ciborium:     #120039000  DONE   cov: 1652 ft: 4279 corp: 874/57Kb lim: 4096 exec/s: 33334 rss: 592Mb
differential: #57271434   DONE   cov: 4337 ft: 10693 corp: 1014/83Kb lim: 4096 exec/s: 15904 rss: 533Mb
```

| Target | Runs in 3601 s | exec/s | new units | peak RSS | crashes / leaks / OOM / timeouts |
|---|---|---|---|---|---|
| own (chosen) | 165 570 363 | 45 978 | 1 747 | 611 MB | none |
| minicbor | 164 157 166 | 45 586 | 1 145 | 576 MB | none |
| ciborium | 120 039 000 | 33 334 | 1 041 | 592 MB | none |
| differential (all three) | 57 271 434 | 15 904 | 1 266 | 533 MB | none |

The committed corpus (`fuzz/corpus/<target>/`) is the `cargo fuzz cmin` result after the run:
788 / 946 / 844 / 986 files, 54 / 54 / 52 / 78 KB of inputs.

## Findings

- **Fuzzing, 1 h per target: no crash, no panic, no oracle failure, no OOM, no timeout** on any of
  the four targets (table above).
- One non-failure note: the `differential` run reported "Slowest unit: 15 s" for a 217-byte input
  (a variant of the `body` seed) about five minutes into the run; other processes were running on
  the machine at the time. Replayed alone, the same input executes in 15 ms on `differential` and
  3-4 ms on the single-backend targets (whole-process time), so it was most likely a scheduling
  stall, not a slow path. libFuzzer stored it as
  `slow-unit-*`, which is an informational artifact, not a finding; it is not committed.
- The logs left by the earlier, interrupted attempt (about two minutes per target) show no finding;
  its corpus was reused only as a starting point.
- No bug was found in the codec during this session; nothing needed fixing.
- Structural findings of the spike, which drive the decision: neither crate enforces deterministic
  encoding (matrix above); neither reports the encoded width of an integer, so shortest form has to
  be recovered from the position delta; `ciborium-ll` reads string bodies through `Read` into
  buffers instead of borrowing; `ciborium-ll` contains `assert!`/`unreachable!` on decoder paths;
  the minicbor adapter is no shorter than the hand-written tokenizer it replaces.

## Not done

- The test suite ran natively only. For wasm32: `no_std` build of the library with each backend,
  the `no_std` cdylib, and a Node round-trip check of the optimised modules
  (`check-wasm.mjs`: same output hash from all three backends, trailing byte rejected).
- Line coverage was not measured.
- `cargo deny` / `cargo vet` were not run for the spike's dependencies.
- `ItemBody` keys 14–18 and 99 are not typed in the spike (they pass through as unknown entries,
  which is what the preservation tests use them for).
- Fuzz inputs were capped at 4096 bytes; the 500-op limit and the byte-size limits are covered by
  unit tests only.
- Encodings that `08` leaves open were chosen provisionally (list in the ADR).

## Reproduce

```sh
export PATH="/opt/homebrew/opt/rustup/bin:$HOME/.cargo/bin:$PATH"
cd spikes/f03f

cargo test                                   # 22 tests, three backends each
cargo test --test strict -- --nocapture      # prints the rejection case count per backend
cargo test --test free_strictness -- --nocapture   # strictness matrix
cargo test --test alloc_limit -- --nocapture
cargo clippy --all-targets -- -D warnings

./measure-wasm.sh                            # no_std cdylib per backend, wasm-opt -Oz
node check-wasm.mjs                          # the optimised modules really round-trip
cargo run --profile bench-speed --example bench

cd fuzz
cargo run --manifest-path ../Cargo.toml --example seeds -- "$PWD/seeds"   # regenerate seeds
cargo +nightly fuzz run own corpus/own seeds -- \
    -max_total_time=3600 -max_len=4096 -malloc_limit_mb=64 -print_final_stats=1
# same for: minicbor, ciborium, differential
```
