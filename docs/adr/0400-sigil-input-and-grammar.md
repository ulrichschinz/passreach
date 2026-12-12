# 0400 — Sigil input encoding and drawing grammar

- Status: accepted
- Date: 2026-12-12
- Work package: D-02

## Context
`09` §5 fixes the hash, the byte for each feature and the overall picture,
but leaves open: the names of the kinds, how an `item_id` is passed, the
order of the seven edge bits, which corner a quarter circle bends around,
what "dots at line ends" means, whether "fewer than 3 edges" counts drawn
or independent edges, and how the same grammar works on the 5×5 home seal.
All clients must draw identical pictures, so each point needs one answer.

## Decision
- **Input.** `digest = SHA-512("passreach/v1/sigil" ‖ 0x00 ‖ kind ‖ 0x00 ‖ key)`.
  `kind` is the ASCII name `web`, `app`, `item` or `brand`. `key` is used
  exactly as given; for `web` the caller passes the registrable domain in
  A-label form, lower case, without trailing dot (`pr-match` computes it).
  For `item` the key is the 16 raw bytes of the `item_id`, not hex. The
  key is the last field, so it needs no length prefix.
- **Grid.** An odd `n`×`n` grid (`n = 3` for sigils, `5` for the home seal),
  points `(x, y)` with `y` downwards, mirror axis the middle column
  `m = n / 2`.
- **Independent edges, in bit order:** horizontal edges of the left half,
  row by row, left to right (`n·m`); vertical edges of the left columns,
  column by column, top to bottom (`m·(n−1)`); vertical edges of the middle
  column, top to bottom (`n−1`). For `n = 3`: bits 0–2 rows, bits 3–4 left
  column, bits 5–6 middle column; bit 7 of `digest[1]` is unused.
- **Cells.** The left-half cells, row by row, two bits each, least
  significant first: 0 none, 1 `/` (bottom left to top right), 2 `\`,
  3 quarter circle of radius one grid step, centred on the cell corner
  nearest the grid centre, joining the two neighbouring corners. Mirror
  images are drawn in the right half (`/` becomes `\`). On 3×3 the four
  possible arcs form a circle round the centre.
- **Byte layout.** Byte 0 is the tile colour. From byte 1 on: the edge
  bits (little-endian, `⌈E/8⌉` bytes), then the cell bits (`⌈2C/8⌉`
  bytes), then one byte whose value mod 3 is the dot style. For 3×3 this is
  exactly `09` §5: `digest[1]`, `digest[2]`, `digest[3]`. For 5×5: edges
  22 bits from bytes 1–3, cells 16 bits from bytes 4–5, dots byte 6.
- **Dot style 1** puts a filled dot on every grid point where any stroke
  (edge, diagonal or arc) ends. Dot style 2 is a ring round the centre.
- **Rehash rule** counts the *independent* edge bits (popcount < 3). After a
  rehash every feature, the tile colour included, comes from the new digest
  (ADR 0401).
- Strokes are emitted in a fixed order (edges in bit order, each followed
  by its mirror; then cells, each followed by its mirror), so the SVG is
  byte-stable and the vectors can pin it.

## Consequences
The vectors in `crates/pr-sigil/vectors/` pin every point above; other
implementations (for example a TypeScript fallback) must reproduce them.
Mixed-case or Unicode domains give different sigils from their canonical
form; that is the caller's job, and `pr-match` owns it.
