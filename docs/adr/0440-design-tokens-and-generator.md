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
  below `data-motion="reduce"` they are 0 ms (except the holding times `motion.toast`, `motion.hint`, `motion.feedback`, `motion.guard`). Components that change form
  under reduced motion (the Docht becomes a number) read the same signal.
- Font sizes are emitted in `rem` so the user's text-size setting applies
  (200 % requirement, `07` §3); spacing, radii and line widths stay in px.
  The root element is never given a font size by the components (the
  first version shrank all type by 12.5 % through `html[data-theme]`;
  a test now measures root, body, button and key sizes in every theme
  mode).
- Additions beyond `09`, all derived, none a new hue: `brass.ink` in Nacht
  (= brass) so both themes have the same names (ADR 0443); `scrim` per
  theme for the dialog backdrop; `radius.key` 4 px; `size.*` for control
  heights, icon size, popup size and pattern-book columns; `line.*` widths
  (1 px hair, 2 px thread, 3 px selected band); `motion.tick` (250 ms, the
  Docht's step) and `motion.toast` (30 s, how long the copy slip and its
  Docht stay), `motion.hint` (6 s, how long a quiet hint slip stays) and
  `motion.feedback` (2 s, how long a copy button says "Kopiert") and
  `motion.guard` (500 ms, how long a confirmation or prompt ignores its
  answer after it opens, the project's rule for input after a surface
  opens; D-01 critique round 3, N3); these four are not zeroed under
  reduced motion, because they are time spans, not movements. Timer delays
  in scripts come from these tokens too; the design lint rejects a number
  literal as a timer delay, a `*_MS`/`…Ms`/`ms` constant, and a timer fed
  by a number variable of the same file (ADR 0444). Waits and polls
  for presentation and convenience that are not motion (the popup's
  close after a fill, the vault's polls, the live sync's back-off, the
  passkey bridge wait, object-URL release) live in `timer.*`, emitted to
  `tokens.ts` only and never zeroed. Limits that bound a security window
  (capture, carry, passkey ceremony, key-hold tick) are not tokens: they
  are named constants in `apps/extension/src/shared/limits.ts`. `measure.*`
  holds maximum extents of text blocks (security log height, generator
  column), emitted in rem like the font sizes. `print.ink` (pure black)
  is the printed Emergency Kit's ink, emitted to `tokens.ts` only.
- Terminal: truecolour hex/RGB, the nearest xterm-256 index (CIELAB
  distance, cube and grey ramp only, since 0–15 belong to the user's
  terminal theme) and a hand-chosen semantic ANSI-16 index per theme.

## Consequences
Changing a token means editing JSON and running `just design`. Rejected:
Style Dictionary (a large dependency tree for ~100 tokens) and generating at
build time only (the CLI would need Node).
