# 0405 — Sigil vectors, distribution results and the mod-12 bias

- Status: accepted
- Date: 2026-12-12
- Work package: D-02

## Context
D-02 acceptance: 20 fixed vectors (input → SVG hash) and a distribution
test over 100 000 domain names that documents the collision rate and how
evenly the tile colours are spread. The spec says tile colour =
`digest[0] mod 12`, and 256 is not a multiple of 12.

## Decision
- **Vectors** (`crates/pr-sigil/vectors/sigil-vectors.json`): 20 sigils
  chosen to cover the grammar: plain domains, an IDN in A-label form, a
  lookalike pair (`paypal.com` / `paypa1.com`), a Cyrillic lookalike, a
  multi-label suffix, an IP address, a very short domain, a 63-character label,
  keys rehashed once, twice and three or more times, the same key at two
  sizes and under two kinds, an app, an `item_id`, and the brand. Every
  dot style, every cell value and the light-stroke tile occur. Each entry
  records the abstract sigil, its Braille rows and the SHA-256 of the SVG.
  Four home seal vectors (night and paper hashes) cover all dot styles.
  The test regenerates the file and compares byte for byte;
  `PR_SIGIL_BLESS=1` rewrites it. The vectors were regenerated once after
  review, when dot style 1 changed to free line ends only and the 20 px
  rule was added (ADRs 0400, 0402); the abstract bits did not change. The
  empty-key vector was replaced by `x.io`, because empty keys are now
  rejected.
- **Names** for the distribution test are generated, not downloaded:
  SplitMix64 with a fixed seed, labels of 3–15 characters from `a-z0-9`
  with inner hyphens, under 20 public suffixes, de-duplicated.
- **The spec is implemented as written** (`digest[0] mod 12`), so tiles
  0–3 have probability 22/256 and tiles 4–11 21/256 (relative excess
  4.8 %). The test checks the tile counts against that exact distribution.

## Results (100 000 names, 2026-12-12)
| Measure | Value | Model |
|---|---|---|
| Tile counts 0–11 | 8528 8693 8613 8404 8094 8031 8338 8291 8303 8180 8182 8343 | 8594 ×4, 8203 ×8 |
| χ² against the exact mod-12 distribution | 17.83 (11 df) | < 31.26 (p = 0.001) |
| χ² against uniform 1/12 | 53.81 | rejects uniformity |
| Keys needing a rehash | 22.59 % | 29/128 = 22.66 % |
| Distinct sigils possible | 57 024 | 12 · 99 · 16 · 3 |
| Distinct sigils seen | 47 174 | 47 151 |
| Names that share their sigil with another name | 82.55 % | |
| Colliding pairs | 87 843 (rate 1.757·10⁻⁵ per pair) | 87 727 (1.755·10⁻⁵) |
| Largest group of names with one sigil | 9 | |

## Consequences
- Collisions are the normal case at this scale. Two given domains share a
  sigil with probability about 1 in 57 000, and an attacker can find a
  domain with a chosen sigil in about 57 000 hash attempts. This is why
  sigils are for recognition only and are never compared to decide
  anything (crate docs, `09` §5).
- The mod-12 bias is small but measurable over 100 000 names. It is
  **accepted as specified** (coordinator decision, 2026-12-12): the
  difference between 22/256 and 21/256 is invisible, and sigils are only
  for recognition. `digest[0] mod 12` stays; no spec change.
