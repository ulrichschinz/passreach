# 0445 — Sigil slot until pr-sigil exists

- Status: accepted
- Date: 2026-12-12
- Work package: D-01

## Context
`pr-sigil` (D-02) is built in parallel and will deliver a finished SVG per
sigil. D-01's components need to show sigils now.

## Decision
- `Sigil` takes `{ kind: "svg", svg }` — D-02's output, rendered as an
  `<img>` with a `data:` URL so no SVG string ever passes through
  `innerHTML` and no script in it can run — or `{ kind: "placeholder",
  tile, letters? }`, a tile in one of the 12 sigil colours with the empty
  3×3 grid, or one or two letters (the user's `sigil_override`).
- Sizes are named after `09` §5 (`list` 20, `row` 32, `detail` 56, `hero`
  96) and come from tokens.
- The pattern book's sigils are hand-made examples in the grammar of `09`
  §5, built at runtime from the token colours in `src/patterns/fixtures.ts`
  and marked as such; they are not computed from domains.

## Consequences
When D-02 lands, callers pass its SVG; the component does not change. The
Heimsiegel is shown by the same slot until D-02 provides it.
