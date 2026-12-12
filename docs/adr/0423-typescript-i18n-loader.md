# 0423 — User texts in the extension: `@fluent/bundle`, bundled by Vite

- Status: accepted
- Date: 2026-12-12
- Work package: I-01

## Context
The extension must read the same `i18n/*.ftl` files as the Rust clients,
with no network loading and with as few dependencies as possible. The
options were `@fluent/bundle`, the Rust loader through WASM, or an own
parser.

## Decision
- One runtime dependency: `@fluent/bundle` 0.19.1, exact-pinned. It is the
  reference JavaScript implementation by Project Fluent, Apache-2.0, has
  no dependencies of its own (the lockfile gains one package), contains no
  `eval`, `new Function` or network calls (checked with grep), and leaves
  `npm audit` at zero findings. Plural rules come from the browser's
  `Intl.PluralRules`.
- Rejected: an own parser (Fluent selectors and plurals are easy to get
  subtly wrong, and its tests would have to be written from scratch);
  `@fluent/langneg` and `@fluent/dom` (negotiation is ten lines; we render
  with Preact); the Rust loader through WASM (the popup would wait for the
  WASM module before it can show any text).
- `src/i18n/core.ts` is pure and gets the texts as strings; `src/i18n/index.ts`
  inlines `i18n/*/*.ftl` with `import.meta.glob(..., { query: "?raw", eager: true })`
  at build time. Negotiation, the English fallback per key and the key as
  last resort behave as in `pr-i18n` (ADR 0420).
- Tests: `tests/i18n.spec.ts` runs the loader on the repository files in
  Playwright's Node process (no extra test runner); `tests/smoke.spec.ts`
  opens the built popup with browser languages de-DE, en-US and fr-FR and
  checks the language and that no `.ftl` file is requested. For this the
  skeleton popup now shows its placeholder note from `popup.ftl`.

- Same visible output as Rust, proven by a golden file: a Rust test
  (`golden_file_matches_the_rust_output`) formats every message in both
  locales with fixed argument sets (strings with bidi controls and HTML,
  numbers 0, 1, 2, 1234, 65535, 1.5, 1000000) and writes
  `i18n/testdata/golden.json` when `PR_I18N_BLESS=1` is set, failing when
  the file is stale. `tests/i18n.spec.ts` formats the same cases with the
  TypeScript loader and requires identical text; the file also carries the
  negotiation table both loaders must agree on.
- Numbers: `@fluent/bundle` would print 8443 as „8.443“/“8,443” through
  `Intl.NumberFormat`, fluent-rs prints „8443“. The loader wraps every
  number argument in a `FluentNumber` subclass whose `toString` is
  `String(value)` — no grouping, dot as decimal separator, exactly like
  fluent-rs — while plural selection still uses `Intl.PluralRules`.
  Messages that show a number as an identifier (`$port`) take a string.
  If a later screen needs localised numbers, it formats them before
  passing them, the same way in both loaders.
- `tryFormat` reads attributes as own properties only and returns
  `undefined` if formatting throws (an argument whose `toString` throws);
  `negotiate` ignores anything that is not an array of strings.
- ESLint forbids HTML sinks in `src/` (`innerHTML`, `outerHTML`,
  `insertAdjacentHTML`, `srcdoc`, `document.write`,
  `dangerouslySetInnerHTML`): texts and arguments reach the page only as
  text through Preact.

## Consequences
Known difference: `@fluent/bundle` puts isolation marks around every
placeable, `fluent-rs` not around term and message references. Both
isolate variables, which is what matters for untrusted values; the visible
text is identical. The texts of both languages ship in the popup bundle
(about 24 kB of the 48 kB bundle, uncompressed, comments included), which avoids any loading step.
