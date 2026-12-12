# 0402 — Sigil rendering: SVG geometry and Braille raster

- Status: accepted
- Date: 2026-12-12
- Work package: D-02

## Context
`09` §5 gives margin (22 %), stroke (9 %), round caps and joins and the
tile radius (28 %, §4), but not dot or ring sizes, number formatting, or
how a 3×3 picture maps onto the 8×8 dots of a 4×2 Braille block.

## Decision
- **SVG.** View box `0 0 100 100`, so percentages are view-box units and
  every coordinate is an integer: grid points at 22, 50, 78; stroke width
  9; tile `rx` 28; arcs radius 28. `width`/`height` carry the requested
  pixel size, so one picture serves every size and the bytes differ only
  in those two attributes. All strokes are sub-paths of one `<path>`.
  Dots have radius 8. The ring has radius 12, stroke 9, and is filled with
  the tile colour so that strokes through the centre end at the ring.
  Colours are upper-case `#RRGGBB`. Stroke colour `#15110D`, on tile
  `#4C7A9E` `#FFF9EE` (`09` §2.3). No `<title>` or ARIA attributes: the
  host name is always shown next to the sigil, so the UI marks the sigil
  as decorative.
- `to_svg_with_colors` draws the same sigil in other colours (the logo on
  a brass tile with ink strokes, `09` §5).
- **Braille.** Grid points on dot columns and rows 0, 3, 6 of the 8×8
  raster, so every stroke is exactly one dot wide; column 7 and row 7 stay
  empty and act as spacing. Lines are drawn dot by dot; a quarter circle is
  the five dots `(0,3) (1,3) (2,2) (3,1) (3,0)` relative to its centre,
  turned into the right quadrant. The centre ring is the eight dots round
  an empty centre. Line-end dots are not drawn (the raster is too coarse).
  The block carries the tile colour; a 24-bit ANSI helper is offered, and
  `NO_COLOR`, plain output and colour fallbacks stay with the CLI (`09` §7).

## Consequences
Integer geometry keeps the vectors free of float formatting differences
between platforms. Two sigils differing only in dot style 0 versus 1 look
the same in Braille; the terminal shows the host name beside it anyway.
