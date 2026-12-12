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
- **hex/px lint:** `design/check-ui-values.mjs` (no dependencies) scans
  `apps/extension/src` for hex colours, `rgb()/hsl()`-style colours and px
  values in TS, TSX, JS, CSS and HTML. There is no allow-comment; a needed
  value goes into `tokens.json`. `just design-lint` first runs
  `--self-test`, which plants five faults in a temporary directory and
  fails unless all five are found and clean fixtures pass, so the check
  cannot silently stop working. A plain ESLint rule was rejected because
  most values live in CSS, which ESLint does not read.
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

## Consequences
`just ci` fails on an accessibility regression or a raw value in a
component. Pixel-diff testing was not added: the screenshots are for human
and agent critique, not regression.
