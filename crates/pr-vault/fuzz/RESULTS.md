<!-- SPDX-FileCopyrightText: PassReach contributors -->
<!-- SPDX-License-Identifier: MPL-2.0 -->

# pr-vault fuzzing results

Acceptance run for C-04 (ADR 0625): `PR_FUZZ_NIGHTLY=nightly-2026-12-10 ./run.sh 600`,
all three targets in parallel on an Apple M-series machine (10 cores, other
agents running), 2026-12-14 08:16:52Z – 08:26:54Z.

| Target | Runs | Corpus files at the end | Peak RSS | Finding |
|---|---|---|---|---|
| `merge` | 14 524 314 | 867 | 614 MB | none |
| `tamper` | 655 120 | 280 | 411 MB | none |
| `verify` | 3 800 664 | 959 | 434 MB | none |

`run.sh` ended with "vault-fuzz: all 3 targets ran 600 s without a finding."
An earlier smoke run found a harness fault, not a pr-vault fault: seeds made
by another process carry another, equally valid chain (signatures and
nonces are random), which the `verify` oracle took for a forgery. Since
then the seed writer saves its chain (`chain.bin`) and the targets load it.
The corpus is not committed.
