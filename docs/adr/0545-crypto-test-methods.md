# 0545 — How pr-crypto is tested: vectors on three platforms, oracles, timing, fuzzing

- Status: accepted
- Date: 2026-12-12
- Work package: C-01

## Context
The C-01 card asks for ACVP/Wycheproof per primitive, own vectors,
differential tests against the oracles (10 000 random cases), negative
tests, a timing test in CI and vectors identical on native, Node-WASM and
browser-WASM. ADRs 0301–0305 add gates per construction. Several of these
are slow in debug builds and noisy on shared machines.

## Decision
- **Vectors:** one harness (`crates/pr-crypto/kat`) embeds every file and
  hashes every computed value into a per-suite transcript; `just
  crypto-vectors` requires the native, Node, Chromium and Firefox reports to
  be byte-identical. Own KATs are produced by oracles that share no code
  with pr-crypto's construction and are regenerated and compared on every
  `just test`.
- **Differential and exhaustive negative tests** run with 10 000 cases each
  and every byte position in an optimised build (`just crypto-diff`); a
  debug build (`just test`, coverage) runs 300 cases and every 13th byte,
  because generic curve and lattice code is monomorphised into the
  unoptimised test crate.
- **Timing (dudect style):** classes differ only in secrets (ADR 0301: no
  fixed-vs-random key on libcrux's packed API). "Fixed" inputs come from a
  pool of copies with the same size and layout as the "random" pool: in a
  first run a single fixed key against a 1024-key pool crossed at
  t_p99 ≈ −27 and replicated, an effect of the memory access pattern, which
  disappeared with equal pools (also for a low-entropy key of 0x08 bytes).
  Welch's t on raw times and
  on times cropped at the 99th percentile; |t| > 4.5 is a crossing; a
  crossing is re-measured with another seed and only a replicated crossing
  fails, because F-03a saw isolated crossings on every implementation and
  on the null control. 100 000 measurements per class in CI.
- **Fuzzing:** seven cargo-fuzz targets on the dated nightly; 5 minutes
  each per merge (`just crypto-fuzz 300`), longer runs with `just
  fuzz-long`.

## Consequences
CI gets a `crypto` job of about an hour. The timing test can still show a
false positive under heavy load twice in a row; the null control in the
same run shows whether the machine was too noisy. Timing in WASM and on
x86_64 is not measured (ADR 0301 open item 5).
