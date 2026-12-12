# 0444 — Design checks in `just ci`: axe, hex/px lint, screenshots

- Status: accepted
- Date: 2026-12-12
- Work package: D-01

## Context
The D-01 card asks for axe without violations, a lint that forbids hex
colours and px values outside the tokens, and screenshots of both themes
for the design critique (`05` §2.2, `09` §11 points 1–5).

## Decision
- **axe:** `@axe-core/playwright` 4.14.1 (MPL-2.0, exact pin, one
  transitive package `axe-core` 4.14.1, MPL-2.0, zero audit findings) runs
  inside the existing Playwright suite (`tests/patterns.spec.ts`), so
  `just ext-test` checks Chromium and Firefox. Tags: WCAG 2.0/2.1 A and AA
  and 2.2 AA. Runs: both themes at 100 % and 200 % text, the open modal
  dialog, and the English texts. Writing our own contrast checker instead
  would duplicate a maintained, audited tool and miss the non-contrast
  rules.
- **Raw-value lint:** `design/check-ui-values.mjs` (no dependencies)
  scans all of `apps/extension` (pages such as `patterns.html` included;
  dependencies, build output and `tests/` excluded, since tests assert
  computed values) for hex colours, colour functions, CSS named colours
  (in declarations and as string literals in scripts), absolute lengths
  `px`/`rem`/`pt` in any letter case, and durations in `ms`/`s`, with
  comments ignored. There is no allow-comment; a needed value goes into
  `tokens.json`. `just design-lint` first runs `--self-test`, which plants
  one fault per kind (14 in all, one in an HTML file outside `src`) and
  fails unless each is found exactly once and the clean fixtures pass. A
  plain ESLint rule was rejected because most values live in CSS.
- **More §11 checks in the suite:** at most one `[data-brass-fill]` per view
  (point 3), no sideways scrolling and no clipped text at 200 % (point 1),
  keyboard use of the popup and focus return from the dialog (point 2),
  secrets hidden by default and copy feedback (point 6), reduced motion.
- **Screenshots:** the suite writes full-page PNGs of both themes at 100 %
  and 200 %, both themes side by side, and the popup alone, per browser, to
  `target/pattern-book/` (about 1 MB each, not committed, `target/` is
  ignored). CI does not upload them yet: that needs a fourth third-party
  action (`actions/upload-artifact`), which ADR 0004 limits; the critic
  produces them locally with `just ext-test`.

- **The critic's probe:** `tests/review.spec.ts` is the first design
  critique's own measurement script, adopted with credit. Its findings are
  asserted now: real popup size, no external requests, every font loaded,
  a 2 px ring with 2 px offset on every focusable element, spacing on the
  4 px grid, outer shadows only on floating layers, the slip's live region.
- **Popup checks (critique B1):** the cut-off test covers the popup's
  scroll area too; a second test opens the popups at 380 × 560 and 200 %
  text and scrolls every button, hint, title and hostname into view below
  the sticky line, and requires hostname labels never to wrap.

## Consequences
`just ci` fails on an accessibility regression or a raw value in a
component. Pixel-diff testing was not added: the screenshots are for human
and agent critique, not regression.
