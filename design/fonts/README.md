<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# Bundled fonts

Three fonts under the SIL Open Font License 1.1, bundled as WOFF2 subsets
(Latin, Latin-1, Latin Extended-A/B/Additional, punctuation, currency) and
never loaded from a network (docs/09 §3, ADR 0441).

| File | Family | Version | Upstream | Copyright |
|---|---|---|---|---|
| `atkinson-hyperlegible-next.woff2` | Atkinson Hyperlegible Next, `wght` 400–700 | 2.001 | https://github.com/googlefonts/atkinson-hyperlegible-next @ `7925f50f` | 2020-2024 The Atkinson Hyperlegible Next Project Authors |
| `atkinson-hyperlegible-mono.woff2` | Atkinson Hyperlegible Mono, `wght` 400–700 | 2.001 | https://github.com/googlefonts/atkinson-hyperlegible-next-mono @ `154d5036` | 2020-2024 The Atkinson Hyperlegible Mono Project Authors |
| `fraunces.woff2` | Fraunces, instanced at SOFT 50, WONK 0, `wght` 500; `opsz` 9–144 kept | 1.000 (b76b70a41) | https://github.com/undercasetype/Fraunces | 2018–2020 The Fraunces Project Authors (see below) |

Downloaded from the Google Fonts repository at commit
`97b86ff6f36da243cc5de16185f9e82eebec2970` (`ofl/<family>/`), which builds
each family from the upstream commit named above; URLs and SHA-256 of the
source files are in `sources.tsv`.

**Fraunces years:** its `OFL.txt` says "Copyright 2018", its name table and
the Google Fonts metadata say "Copyright 2020". Both are kept, as
"2018–2020", here and in `REUSE.toml`.

**Reserved Font Names:** none. The `OFL.txt` of each family, in the Google
Fonts repository and upstream, has a copyright line without a "with Reserved
Font Name" clause, and the fonts' name tables (IDs 0, 13, 14) declare none.
The subsets therefore keep their original family names (ADR 0441).

The licence texts with the original copyright lines are next to the fonts
(`OFL-*.txt`); the plain licence is `LICENSES/OFL-1.1.txt`.

Rebuild with `just fonts` (downloads, verifies hashes, subsets with the
fonttools pinned in `tools/fonts/requirements.txt`, in a venv below
`target/`).
