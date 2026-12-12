# 0447 — Component details the design spec leaves open

- Status: accepted
- Date: 2026-12-12
- Work package: D-01

## Context
Building the blocks of `09` §6 raised questions the spec does not answer.
Order of priorities: security, data preservation, ease of use, simple code.

## Decision
- **Masked secrets** show a fixed 12 dots, so the mask does not leak the
  length. The Field component never touches the clipboard; it calls
  `onCopy` and shows "Kopiert" on the button for 2 s; the owner copies,
  clears after 30 s and shows the toast.
- **Docht:** in the last 5 seconds the line turns vermilion **and** the
  remaining seconds appear as a number beside it, so the warning is not
  colour alone (`09` §2 rule). Under reduced motion there is no line and
  no flip, only "noch N s". The Docht accepts a frozen `remaining` for
  screenshots.
- **Status thread:** the untrusted state shows the banner text of `09` §6.6
  once in the banner and the short word "Server nicht vertrauenswürdig"
  (from `09` §2.1) on the thread, instead of the same sentence twice.
  Dot shapes differ too: filled (connected, untrusted), ring (pending,
  offline); pending is a dashed line.
- **Brass thread:** the "feine Messinglinie" of `09` §5 that joins the page
  sigil with real matches is drawn in the left gutter with a tick into
  each matching sigil (`.pr-chain`); related sites get no line and no sigil
  comparison, only both hostnames with the differing labels in vermilion,
  bold and underlined, and a warning symbol.
- **Focus** is drawn for `:focus`, not only `:focus-visible`, because `09`
  §4 wants it visible for mouse use too.
- **Key hints** use words (Alt, Umschalt, Esc, Strg) and the `key-return`
  icon for Enter; the bundled fonts have no ⌘ ⌥ ↵ glyphs (ADR 0441).
- **Dialog** uses the native `<dialog>` with `showModal()`: focus trap,
  Esc and focus return without our own code. No shadow (only floating
  menus have one); a `scrim` token darkens the backdrop.
- **Pattern book** (`patterns.html`) is part of the extension build: it is
  static, has no permissions and no data, and is the page the design
  critique opens. E-00 may drop it from release packages. With two entry
  points Preact moves into a shared chunk; `vite.config.ts` names it
  `preact`, and the accepted `innerHTML` warning of ADR 0006 in
  `tools/web-ext/lint-extension.mjs` now matches `popup-*.js` or
  `preact-*.js`, still with at most one occurrence.
- **Theme attribute** is applied before the first paint, otherwise the
  colour transitions visibly run from the system theme into the chosen one.

## Consequences
These are refinements inside `09`; none changes a token value or a rule.
