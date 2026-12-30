<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: MPL-2.0
-->

# Fuzz runs (SEC-01, ADR 0760)

Reports of `tools/fuzz/fuzz.py run`, newest first. The machine was shared with
other builds, so the rates are low. These are short first runs; the 24 hours
of SEC-01 are not done.

## 2026-12-30: pr-vault/merge, 1300 s

Commit `5aab4f2a` with the new plant `merge-empty-list`, `nightly-2026-12-10`, 14:23Z to 14:45Z.

| Target | Executions | exec/s | cov | ft | Corpus | Peak RSS MB | Exit | Findings |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| pr-vault/merge | 1103516 | 848 | 2507 | 8238 | 688/54Kb | 516 | 0 | 0 |

After the correction of the target (the nightly run of 2026-12-29 took an
empty list on the wire for a finding). Before that, four processes at a time on
an overloaded machine, 29 to 30 minutes each, 12 471 116 executions in all: no
check failed. Three inputs were reported as slow; alone they take as long as
the seeds.

## 2026-12-22: 3 targets, 60 s each

Commit `db54e627` with local changes, `nightly-2026-12-10`, 3 at a time, 23:32Z to 23:33Z.

| Target | Executions | exec/s | cov | ft | Corpus | Peak RSS MB | Exit | Findings |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| pr-server/auth_api | 1896 | 31 | 13683 | 35902 | 712/22Kb | 428 | 0 | 0 |
| pr-server/open_api | 2505 | 41 | 9842 | 25985 | 631/14579b | 433 | 0 | 0 |
| pr-server/snapshot | 3311 | 54 | 11028 | 30059 | 765/18Kb | 437 | 0 | 0 |

After the merge with the durable server (ADR 0735 to 0739): the fixture was
recorded again for snapshot version 2. A run of all 33 targets for 20 s each
before that found one harness error (it compared with the fixture of version
1 instead of the converted state) and nothing else.

## 2026-12-22: 3 targets, 720 s each

Commit `5bd97297`, `nightly-2026-12-10`, 3 at a time, 21:35Z to 21:47Z.

| Target | Executions | exec/s | cov | ft | Corpus | Peak RSS MB | Exit | Findings |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| pr-server/auth_api | 6509 | 9 | 13552 | 37720 | 1089/44Kb | 383 | 0 | 0 |
| pr-server/open_api | 8127 | 11 | 9686 | 26383 | 920/23Kb | 387 | 0 | 0 |
| pr-server/snapshot | 11122 | 15 | 10923 | 30751 | 1149/30Kb | 391 | 0 | 0 |

## 2026-12-22: 6 targets, 180 s each

Commit `5bd97297`, `nightly-2026-12-10`, 6 at a time, 21:29Z to 21:34Z.

| Target | Executions | exec/s | cov | ft | Corpus | Peak RSS MB | Exit | Findings |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| pr-client/local_state | 1210 | 6 | 9351 | 18682 | 125/459b | 370 | 0 | 0 |
| pr-import/bitwarden | 20652 | 114 | 3519 | 11050 | 689/115Kb | 249 | 0 | 0 |
| pr-match/level | 31201 | 172 | 6482 | 24287 | 1198/71Kb | 422 | 0 | 0 |
| pr-server/auth_api | 965 | 5 | 13334 | 34212 | 646/17Kb | 364 | 0 | 0 |
| pr-server/open_api | 1278 | 7 | 9582 | 25259 | 572/13185b | 371 | 0 | 0 |
| pr-server/snapshot | 1736 | 9 | 10750 | 28989 | 740/17Kb | 371 | 0 | 0 |

Planted bugs (`fuzz.py plants --seconds 120`, same day): all 14 of
`plants.toml` found. The two for a foreign blob and a foreign mailbox and the
one for the emergency-kit login were missed at first; the `keep-*` seeds now
reach them.

## 2026-12-22: 13 targets, 150 s each

Commit `e9d5a668` plus this work package, `nightly-2026-12-10`, 6 at a time, 16:52Z to 17:02Z.

| Target | Executions | exec/s | cov | ft | Corpus | Peak RSS MB | Exit | Findings |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| pr-client/local_state | 1146 | 7 | 9236 | 18223 | 96/295b | 376 | 0 | 0 |
| pr-import/bitwarden | 18417 | 121 | 2897 | 9131 | 655/106Kb | 377 | 0 | 0 |
| pr-import/csv | 340598 | 2255 | 1577 | 7336 | 1499/233Kb | 496 | 0 | 0 |
| pr-import/keepass | 220754 | 1461 | 1444 | 6624 | 812/172Kb | 433 | 0 | 0 |
| pr-import/prx1 | 110951 | 734 | 2775 | 9028 | 1019/83Kb | 465 | 0 | 0 |
| pr-match/level | 51718 | 342 | 6307 | 23028 | 1608/79Kb | 440 | 0 | 0 |
| pr-match/origin | 365480 | 2420 | 1702 | 5938 | 859/74Kb | 521 | 0 | 0 |
| pr-server/auth_api | 5505 | 36 | 12013 | 33058 | 872/19Kb | 426 | 0 | 0 |
| pr-server/open_api | 5296 | 35 | 8841 | 21898 | 688/14521b | 412 | 0 | 0 |
| pr-server/snapshot | 6606 | 43 | 9679 | 26114 | 929/20Kb | 419 | 0 | 0 |
| pr-store/ops | 10658 | 70 | 988 | 3872 | 187/5633b | 334 | 0 | 0 |
| pr-store/sqlite_file | 40920 | 270 | 939 | 1961 | 89/3159b | 386 | 0 | 0 |
| pr-totp/otpauth | 1731835 | 11469 | 1638 | 5229 | 1048/152Kb | 557 | 0 | 0 |

## 2026-12-22: 20 targets, 20 s each

Commit `e9d5a668` plus this work package, `nightly-2026-12-10`, 6 at a time, 17:06Z to 17:10Z.

| Target | Executions | exec/s | cov | ft | Corpus | Peak RSS MB | Exit | Findings |
|---|---:|---:|---:|---:|---|---:|---:|---:|
| pr-account/tamper | 339 | 16 | 1925 | 6324 | 118/795b | 348 | 0 | 0 |
| pr-account/verify | 63035 | 3001 | 2597 | 6026 | 433/3591Kb | 373 | 0 | 0 |
| pr-crypto/aead_open | 240354 | 11445 | 705 | 821 | 41/2079b | 171 | 0 | 0 |
| pr-crypto/kem_decap | 9916 | 472 | 1885 | 1893 | 2/81b | 47 | 0 | 0 |
| pr-crypto/open_mut | 891 | 42 | 2144 | 2189 | 9/33b | 52 | 0 | 0 |
| pr-crypto/open_raw | 2147595 | 102266 | 24 | 25 | 2/9b | 201 | 0 | 0 |
| pr-crypto/pk_parse | 9884 | 470 | 2556 | 2743 | 57/2273b | 69 | 0 | 0 |
| pr-crypto/unpad | 167168 | 7960 | 108 | 211 | 30/8320b | 314 | 0 | 0 |
| pr-crypto/verify | 3043 | 144 | 1023 | 1381 | 65/257b | 80 | 0 | 0 |
| pr-format/account | 43248 | 2059 | 2245 | 12132 | 1583/3873Kb | 417 | 0 | 0 |
| pr-format/api | 21137 | 1006 | 5501 | 21441 | 1533/12987Kb | 434 | 0 | 0 |
| pr-format/common | 179734 | 8558 | 451 | 4538 | 1223/223Kb | 391 | 0 | 0 |
| pr-format/differential | 54756 | 2607 | 2959 | 16022 | 2047/5033Kb | 434 | 0 | 0 |
| pr-format/item | 66032 | 3144 | 2948 | 13379 | 1438/633Kb | 366 | 0 | 0 |
| pr-format/session | 55298 | 2633 | 2494 | 11704 | 1784/3246Kb | 424 | 0 | 0 |
| pr-format/structured | 2385 | 113 | 4424 | 22310 | 1015/587Kb | 305 | 0 | 0 |
| pr-format/vault | 104238 | 4963 | 968 | 7077 | 1450/1999Kb | 437 | 0 | 0 |
| pr-vault/merge | 452904 | 21566 | 1510 | 3367 | 281/13779b | 354 | 0 | 0 |
| pr-vault/tamper | 4347 | 207 | 1705 | 4716 | 93/567b | 175 | 0 | 0 |
| pr-vault/verify | 17628 | 839 | 6243 | 13482 | 161/1244Kb | 343 | 0 | 0 |
