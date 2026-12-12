# 0443 — Brass lines and the focus ring use brass.ink in Papier

- Status: accepted
- Date: 2026-12-12
- Work package: D-01

## Context
`09` §4 draws the focus ring, the selected-row bar and the Docht in brass
`#F2B03D`. In Papier that colour reaches only 1.70:1 on `bg.canvas` and
1.87:1 on `bg.surface`; WCAG 2.2 (1.4.11, 2.4.13) and `09` §11 point 4
need 3:1 for focus indicators and graphics. The generator's contrast check
(ADR 0440) found this.

## Decision
- New token `brass.line`: `#F2B03D` in Nacht, `#8A5000` (= `brass.ink`,
  5.8:1 on canvas) in Papier. The focus ring, the selected bar, the Docht,
  dashed "pending" thread and the edge of the filled brass button use it.
- The filled brass surface itself stays `#F2B03D` with `brass.on` text
  (9.8:1); in Papier it gets a 1 px `brass.line` edge so the button
  boundary has 3:1 against the paper.

## Consequences
In Papier, brass lines read as dark amber ink rather than bright brass —
consistent with digits in passwords, which already use `brass.ink` there.
