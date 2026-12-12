# 0441 — Bundled fonts: sources, subsetting, Reserved Font Names

- Status: accepted
- Date: 2026-12-12
- Work package: D-01

## Context
`09` §3 asks for Atkinson Hyperlegible Next, Atkinson Hyperlegible Mono and
Fraunces (optical size on, SOFT 50, weight 500), bundled as Latin + Latin
Extended subsets and never loaded from a network, and asks D-01 to check for
Reserved Font Names (RFN) before subsetting, because OFL 1.1 §3 forbids a
modified version to use a reserved name.

## Decision
- Source: the Google Fonts repository at commit `97b86ff6`, which builds
  each family from a recorded upstream commit (details and SHA-256 in
  `design/fonts/README.md` and `sources.tsv`).
- RFN check: the `OFL.txt` of all three families, both in Google Fonts and
  in the upstream repositories, has a copyright line without "with Reserved
  Font Name", and no name-table record mentions one. There is no RFN, so the
  subsets keep their original family names. Had there been one, the subset
  would have been renamed (for example "PassReach Sans") in the name table
  and in CSS.
- Subsetting with fonttools 4.69.1 and brotli 1.2.1 from
  `tools/fonts/requirements.txt` (hash-pinned), installed in a venv below
  `target/`, never system-wide. Ranges: U+0000–024F, Latin Extended
  Additional, combining marks, punctuation, currency, letterlike, arrows.
  Weights are limited to 400–700; Fraunces is instanced to SOFT 50, WONK 0,
  wght 500 and keeps its `opsz` axis (9–144) so optical sizing stays on.
- The WOFF2 files are committed (27, 22 and 54 KB). `just fonts`
  rebuilds them; it is not part of `just ci` because it needs the network.
- The fonts lack ↵ ⌘ ⌥ ⎋ and arrows. Key hints therefore use words (Alt,
  Umschalt, Esc) and the Phosphor `key-return` icon for Enter instead of
  system-font fallback glyphs.

## Consequences
Upstream updates are a deliberate change of `sources.tsv`. The OFL texts
with their copyright lines sit next to the fonts and in `LICENSES/`.
