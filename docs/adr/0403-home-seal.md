# 0403 — Home seal derivation, geometry and colours

- Status: accepted
- Date: 2026-12-12
- Work package: D-02

## Context
`09` §5: a 5×5 grid "after the same grammar" from 32 bytes of local
randomness, label `home-seal`, two colours (brass and patina) on
`bg.surface` with a soft radial gradient behind. Open: the hash input,
the geometry on a finer grid, which strokes get which colour, and the
light theme, where `brass` `#F2B03D` on `#FFFDF8` has a contrast below
2:1.

## Decision
- `digest = SHA-512("passreach/v1/home-seal" ‖ 0x00 ‖ seed)`, then the
  grammar and byte layout of ADR 0400 with `n = 5` and the rehash rule of
  ADR 0401. Byte 0 is unused (no tile colour).
- The crate takes the seed; it does not draw randomness itself. The caller
  uses the OS CSPRNG at setup and stores the seed on the device only. This
  keeps `pr-sigil` `no_std` without a randomness dependency.
- Geometry in the 100-unit view box: margin 16, spacing 17, stroke 6, dot
  radius 4, ring radius 8. The 22 % margin and 9 % stroke of a 3×3 sigil
  would leave strokes almost touching on a 5×5 grid.
- Colours: edges and dots in brass, diagonals, quarter circles and the
  ring in patina. Night: surface `#1B1815`, brass `#F2B03D`, patina
  `#5FD4B3`. Paper: surface `#FFFDF8`, brass as `brass.ink` `#8A5000`,
  patina `#0A6B57` (graphics need at least 3:1, `09` §2.3).
- Dot style 1 uses the free-line-end rule of ADR 0400, and line-end dots
  are left out below 32 px (ADR 0402).
- Behind the strokes a radial gradient of `#F2B03D` from 28 % opacity in the
  centre to 0 at the edge, clipped to the rounded tile. Its element id is
  `pr-home-seal-glow`; one home seal per document is assumed.

## Consequences
The home seal is a recognition aid against forged dialogs, not a defence
by itself. Two seals in one HTML document would share the gradient id
(harmless, same gradient).
