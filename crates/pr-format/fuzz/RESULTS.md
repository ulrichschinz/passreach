<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: MPL-2.0
-->

# pr-format fuzz results

Long runs of `just fuzz-long` (ADR 0525, ADR 0306 criterion 3, `05` §2.5). Newest first.

## 2026-12-13 — C-02 acceptance run on the final source, one hour per target

- Code: `crates/pr-format/src`, the fuzz harness (`fuzz/src`, `fuzz_targets`, session mutator)
  and both manifests as of commit `abeff3f5` (SCR-03 rules, fix rounds 1 and 2, sigil letters as
  `SecretString`), on top of `main` `4467e7b2`. Later commits of this branch change tests,
  docs and `plant-check.sh` only (`git diff abeff3f5 -- crates/pr-format/src
  crates/pr-format/fuzz/src crates/pr-format/fuzz/fuzz_targets` is empty at the time of writing).
  This run replaces the one of 2026-12-12 below as the acceptance run (`05`, C-02: "1 h Fuzzing
  ohne Fund").
- Command: `just fuzz-long` (3600 s per target, all eight in parallel, `run-long.sh` flags).
  Machine: Apple silicon, 10 cores, shared with about seven other agents (load average about 25).
- Start corpus: the committed corpora plus the spec-vector seeds. The corpus units the run added
  (28 115 files) were not committed; the committed corpora are unchanged.
- Result: **every target ran 3601 s and stopped by time; exit 0, 0 crashes, 0 leaks, 0 timeouts,
  0 OOMs, 0 artifacts.** 471 102 460 executions in total. Start 10:58:00Z, end 11:58:02Z.

| Target | Executions | exec/s | cov | ft | Corpus (units/size) | Peak RSS MB | Exit | Artifacts |
|---|---:|---:|---:|---:|---|---:|---|---:|
| account | 58163108 | 16151 | 2326 | 12825 | 4369/3098Kb | 578 | 0 | 0 |
| api | 38851851 | 10789 | 5748 | 20488 | 4143/11112Kb | 471 | 0 | 0 |
| common | 102973244 | 28595 | 467 | 4148 | 1537/196Kb | 465 | 0 | 0 |
| differential | 58058268 | 16122 | 3106 | 16288 | 4515/3888Kb | 544 | 0 | 0 |
| item | 62971133 | 17487 | 3438 | 17485 | 4924/652Kb | 470 | 0 | 0 |
| session | 65701727 | 18245 | 2282 | 10847 | 3791/3768Kb | 482 | 0 | 0 |
| structured | 2346387 | 651 | 6247 | 21877 | 3793/1074Kb | 1001 | 0 | 0 |
| vault | 82036742 | 22781 | 1051 | 8565 | 3325/1351Kb | 493 | 0 | 0 |

(Table from `report.sh`. Corpus sizes are before minimisation.)

## 2026-12-13 — `session` with the head-width mutator (after SCR-03)

Code: this branch rebased onto `main` with the SCR-03 rules. Toolchain `nightly-2026-12-10`,
cargo-fuzz 0.13.2. Machine: Apple silicon, shared with about seven other agents at the time
(timings are noisy). `PR_FUZZ_TARGETS=session plant-check.sh 90 <mode>`; logs in the builder's
scratch folder.

| Run | Mutator | Mode | Found | Seconds |
|---|---|---|---|---:|
| 1 | default | w4 | yes | 38 |
| 2 | default | w4 | NO | 91 |
| 3 | default | w4 | NO | 91 |
| 4 | head width (ADR 0525 amendment) | w4 | yes | 1 |
| 5 | head width | w4 | yes | 2 |
| 6 | head width | w4 | yes | 5 |
| 7 | head width | wide | yes | 4 |

- A 300 s run of `session` on the real code (scratch copy of its corpus, seeds, dictionary, value
  profile) with the mutator: 6 533 192 executions, 21 704 exec/s, cov 2252, ft 8983, no
  finding and no artifact.
- The other seven targets are unchanged and were not re-measured here.

## 2026-12-12 — planted-bug check after critique round 1

`plant-check.sh` weakens the shortest-form check of `src/cbor.rs` and runs every target on a
scratch copy of its committed corpus with the spec seeds, `cbor.dict` and `-use_value_profile=1`
(the committed corpora are not changed; `cbor.rs` is restored on exit). Code: this branch after
the critique-round-1 fixes (tight size bounds, new rule checks, secret types). Same machine and
toolchain as below.

| Target | `w4`: 4-byte width only, 300 s (s to find) | `all`: every width, 60 s (s to find) |
|---|---:|---:|
| account | 3 | 0 |
| api | 3 | 1 |
| common | 30 | 1 |
| differential | 2 | 1 |
| item | 3 | 1 |
| session | 15 | 1 |
| structured | 1 | 1 |
| vault | 3 | 1 |

- `all` is found from the seeds: the spec's encoding vectors contain non-shortest heads of the
  1- and 2-byte widths. `w4` is the real test: no seed has a 4-byte non-shortest head, so the
  fuzzer builds one. In critique round 1 `common`, `item` and `api` missed a planted
  non-shortest acceptance within 90 s; with the dictionary (heads in every width, head prefixes
  that widen a small integer in one insertion) and value profiling every target finds `w4`
  within the five minutes of `just fuzz-short`. `session` is the slowest and varies: 15 s and
  65 s in two 300 s runs, not found in two 90 s runs (its structures are mostly fixed-size, so
  few positions take a widened head within their size bound).
- `wide` (8-byte width) is masked for most fixed-size structures by the size bounds of
  ADR 0522: a widened head adds 8 bytes and the input exceeds `MAX_BYTES`, so `session` cannot
  find it there; the other targets find it within 50 s.
- `structured` now also runs its canonical encodings through all 129 decoders and requires every
  decoder to reject the single-defect encoding; reading the `REPORT` variable once instead of on
  every input raised its rate from 531 to about 2 400 exec/s.
- The committed corpora now hold a valid instance of every structure of each target's family
  (`make-seeds.py --corpus`, checked by `tests/fuzz_corpus.rs`); 202 (target, structure) pairs
  were missing before.

## 2026-12-12 — C-02 acceptance run, one hour per target

- Code: `crates/pr-format/src` as of commit `a3290bc`, on top of `main` `1da4e74`. Superseded:
  fix round 1 and SCR-03 changed the source and the harness afterwards (13 files in `src`), so
  this run is not the acceptance run for the merged code; see the run of 2026-12-13 above.
- Machine: Apple silicon, 10 cores, 24 GiB; all eight targets in parallel, one process each.
- Toolchain: `nightly-2026-12-10`, cargo-fuzz 0.13.2, libFuzzer via libfuzzer-sys 0.4.13, `-O`
  (release with debug assertions), `-malloc_limit_mb=64`, `-max_len` per target as in `run-long.sh`.
- Start corpus: the corpus of an earlier 7-minute run plus the spec-vector seeds (`make-seeds.py`).
- Result: **every target ran 3601 s and stopped by time; 0 crashes, 0 leaks, 0 timeouts, 0 OOMs,
  0 artifacts.** 329 312 014 executions in total.

| Target | Executions | exec/s | cov | ft | Corpus (units/size) | Peak RSS MB | Exit | Artifacts |
|---|---:|---:|---:|---:|---|---:|---|---:|
| account | 42992063 | 11938 | 2286 | 3565 | 433/567Kb | 412 | 0 | 0 |
| api | 16901517 | 4693 | 5334 | 8400 | 612/4902Kb | 460 | 0 | 0 |
| common | 40576789 | 11268 | 454 | 908 | 226/27Kb | 438 | 0 | 0 |
| differential | 54280525 | 15073 | 2828 | 5836 | 860/946Kb | 509 | 0 | 0 |
| item | 52804786 | 14663 | 2920 | 5101 | 576/104Kb | 481 | 0 | 0 |
| session | 55764852 | 15485 | 2170 | 2723 | 364/221Kb | 402 | 0 | 0 |
| structured | 1912193 | 531 | 923 | 4181 | 1101/446Kb | 1266 | 0 | 0 |
| vault | 64079289 | 17794 | 1034 | 1622 | 345/134Kb | 579 | 0 | 0 |

`cov`/`ft`: libFuzzer's edge coverage and features at the end of the run. Corpus: units and size
before minimisation. After `cargo fuzz cmin` the committed corpora hold 3 571 files (6.4 MB):
common 211, account 351, vault 265, item 439, session 334, api 447, differential 721,
structured 803.

`structured` is slow by design (it builds values, encodes them with its own encoder and checks
the verdict on each defect) and uses the most memory; its coverage reached its plateau (923)
within the first minutes.
