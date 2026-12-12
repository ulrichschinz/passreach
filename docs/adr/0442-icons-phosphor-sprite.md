# 0442 — Icons: Phosphor regular as a committed SVG sprite

- Status: accepted
- Date: 2026-12-12
- Work package: D-01

## Context
`09` §4 fixes Phosphor Icons (MIT), style "regular", 20 px, as an SVG sprite
of only the icons used.

## Decision
- Source: the npm tarball of `@phosphor-icons/core` 2.1.1, checked against
  its published sha512 integrity by `design/icons/build-icons.sh`. The
  package is not an npm dependency of the extension.
- `design/icons/icons.txt` lists the icons; `sprite.mjs` turns them into
  `sprite.svg` (`<symbol id="pr-i-…">`, path data unchanged) and
  `icons.ts` (the `IconName` type). Both are committed; `just icons`
  rebuilds them.
- The extension references the sprite as a file (`<use href>`), not
  inlined with `innerHTML`, so ADR 0006's single allowed `innerHTML` stays
  Preact's own.

## Consequences
Adding an icon means editing `icons.txt` and running `just icons`; using a
name that is not in the sprite is a type error.
