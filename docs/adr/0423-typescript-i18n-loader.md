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

## Consequences
Known difference: `@fluent/bundle` puts isolation marks around every
placeable, `fluent-rs` not around term and message references. Both
isolate variables, which is what matters for untrusted values; the visible
text is identical. The texts of both languages ship in the popup bundle
(about 24 kB of the 48 kB bundle, uncompressed, comments included), which avoids any loading step.
