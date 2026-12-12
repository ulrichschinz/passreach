# 0443 — Brass in Papier: focus ring in brass.ink, lines as a "Messingband"

- Status: accepted (revised in the D-01 fix round, coordinator's decision)
- Date: 2026-12-12
- Work package: D-01

## Context
`09` §4 draws the focus ring, the selected-row bar and the Docht in brass
`#F2B03D`. In Papier that colour reaches only 1.70:1 on `bg.canvas` and
1.87:1 on `bg.surface`; WCAG 2.2 (1.4.11, 2.4.13) and `09` §11 point 4
need 3:1 for focus indicators and graphics. The generator's contrast check
(ADR 0440) found this. The first answer, a separate `brass.line` token that
turned every brass line dark amber in Papier, lost the brass hue there.

## Decision
- The focus ring uses `brass.ink`: brass in Nacht, `#8A5000` (5.8:1) in
  Papier. The search line and the input box show the ring only; the extra
  brass border inside the ring is gone.
- Every brass line that marks a state is a **Messingband**: a band of
  bright `brass` with a 1 px `brass.ink` edge. Selected row: 3 px band,
  edge toward the row. Docht: 2 px band, edge below. Pressed chip: 2 px
  band at the bottom, edge above it. Also the tick at the thread and the
  slip's Docht. In Nacht band and edge are the same brass; in Papier the
  hue stays and the ink edge gives the 3:1 boundary.
- Thin 1 px brass lines (the thread from the page sigil to real matches,
  its ticks) and the pending thread's dashes use `brass.ink` directly.
- The filled brass button keeps bright brass with `brass.on` text (9.8:1)
  and a 1 px `brass.ink` edge.
- `brass.line` is removed. The contrast check requires 3:1 for `brass.ink`
  on canvas, surface and raised.

## Consequences
In Papier brass reads as brass again; the ink edge shows as a fine dark
rim. Rejected: darkening the brass fill itself (it would no longer be the
brand colour) and decorative brass lines below 3:1 (they carry state).
