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
- **Small sizes.** Below 32 px (`09` §5 uses 20 px in compact lists)
  line-end dots are left out of the SVG, so that dense sigils stay legible;
  the centre ring is kept. The abstract description still lists the dots.
  The same applies to the home seal.
- `to_svg_with_colors` draws the same sigil in other colours (the logo on
  a brass tile with ink strokes, `09` §5).
- **Braille.** Grid points on dot columns and rows 0, 3, 6 of the 8×8
  raster, so every stroke is exactly one dot wide; column 7 and row 7 stay
  empty and act as spacing. Lines are drawn dot by dot; a quarter circle is
  the five dots `(0,3) (1,3) (2,2) (3,1) (3,0)` relative to its centre,
  turned into the right quadrant. The centre ring is the eight dots round
  an empty centre. Line-end dots are not drawn (the raster is too coarse).
  The block carries the tile colour.
- **Terminal colours** (`09` §7: true colour, falling back to 256 and 16
  colours). One shared mapping, `TILE_ANSI_256` and `TILE_ANSI_16`, with
  helpers for 24-bit, 256- and 16-colour output:
  - 256: the nearest xterm colour in 16–255 by Euclidean sRGB distance:
    173, 179, 107, 72, 68, 62, 134, 169, 131, 65, 67, 101 (a test checks it).
  - 16: SGR 91, 33, 32, 36, 34, 94, 35, 95, 31, 32, 34, 90. Only the eight
    normal colours plus grey, bright red, bright blue and bright magenta are
    used, never bright yellow, green, cyan or white, so most entries stay
    readable on light terminals; yellow (33, tile 1) is the weak one.
    Twelve colours on 16 cannot all stay distinct (tiles 2/9 and 4/10
    share).
  - Contrast of the tile colours as text on white: tiles 0–3 (`#E07A5F`
    2.95, `#D9A441` 2.25, `#8FB339` 2.42, `#3FA796` 2.93) are below 3:1;
    the others are between 3.5 and 4.6. On black all are at least 4.5:1.
    On light terminals the Braille block of tiles 0–3 is therefore faint;
    it is decoration next to the host name, which carries the meaning.
  - Whether colour is used at all (`NO_COLOR`, `--plain`, pipes) is the
    CLI's decision.

## Consequences
The 20 px rule changes only pictures with dot style 1. Integer geometry keeps the vectors free of float formatting differences
between platforms. Two sigils differing only in dot style 0 versus 1 look
the same in Braille; the terminal shows the host name beside it anyway.
