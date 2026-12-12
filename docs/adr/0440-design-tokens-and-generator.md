# 0440 — Design tokens: one JSON source, a dependency-free generator, committed output

- Status: accepted
- Date: 2026-12-12
- Work package: D-01

## Context
`docs/09` §2–§4 defines colours, type, space, radii, focus, shadow and
motion. The extension needs CSS custom properties, the CLI needs a terminal
colour map, and TypeScript code (pattern book, sigil stand-in) needs typed
values. The spec does not say how the outputs are produced, where they
live, or how the theme is chosen.

## Decision
- `design/tokens.json` is the only source. `design/build.mjs` (Node standard
  library, no dependencies) writes `design/dist/tokens.css`,
  `design/dist/tokens.ts` and `design/dist/terminal.json`. The output is
  committed so the Rust CLI can read `terminal.json` without Node;
  `just design-check` (part of `just ci`) fails when it is stale.
- The generator also measures every contrast pair listed in
  `tokens.json` and fails below 4.5:1 for text and 3:1 for control borders,
  the focus ring, graphics and sigil strokes. A spec value that breaks this
  cannot be shipped silently (ADR 0443 records the one it found).
- Theme: `:root` follows `prefers-color-scheme`; `data-theme="nacht"` or
  `"papier"` on any element overrides it for that subtree, so both themes can
  be shown side by side. Each block also sets `color-scheme`.
- Motion: all durations are variables; under `prefers-reduced-motion` or
  below `data-motion="reduce"` they are 0 ms. Components that change form
  under reduced motion (the Docht becomes a number) read the same signal.
- Font sizes are emitted in `rem` so the user's text-size setting applies
  (200 % requirement, `07` §3); spacing, radii and line widths stay in px.
- Additions beyond `09`, all derived, none a new hue: `brass.ink` in Nacht
  (= brass) and `brass.line` (ADR 0443) so both themes have the same names;
  `scrim` per theme for the dialog backdrop; `radius.key` 4 px for key caps;
  `size.*` for control heights, icon size, popup size; `line.*` widths
  (1 px hair, 2 px thread, 3 px selected bar).
- Terminal: truecolour hex/RGB, the nearest xterm-256 index (CIELAB
  distance, cube and grey ramp only, since 0–15 belong to the user's
  terminal theme) and a hand-chosen semantic ANSI-16 index per theme.

## Consequences
Changing a token means editing JSON and running `just design`. Rejected:
Style Dictionary (a large dependency tree for ~100 tokens) and generating at
build time only (the CLI would need Node).
