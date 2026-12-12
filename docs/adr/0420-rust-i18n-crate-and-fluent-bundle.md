# 0420 — User texts in Rust: crate `pr-i18n` on `fluent-bundle`

- Status: accepted
- Date: 2026-12-12
- Work package: I-01

## Context
docs/07 §3 and §5 fix Fluent files as the one source of user texts, German
and English from day one, with a fallback to English for missing keys. The
Rust clients (CLI, admin tool, later Android through UniFFI) need a loader.
The card leaves open whether this is a crate or a module, and which library.

## Decision
- A small crate `crates/pr-i18n` (MPL-2.0), not a module of `pr-client`:
  the admin tool must not depend on the client core, and a crate keeps the
  Fluent dependencies out of crates that show no text.
- Library: `fluent-bundle` 0.16.0, `unic-langid` 0.9.6, exact-pinned in
  `[workspace.dependencies]`. It is the reference implementation of the
  format both loaders read, maintained by Project Fluent (Mozilla), MIT OR
  Apache-2.0, and passes `cargo deny`.
  Writing our own resolver (plural rules, selectors, number formatting) would be more code to review than the dependency.
- The concurrent bundle (`fluent_bundle::concurrent`) so that `Localizer` is
  `Send + Sync` and can be shared by a server-side admin tool.
- Files are embedded with `include_str!` from `i18n/<lang>/<file>.ftl`. A
  test fails if the embedded list and the directory differ.
- Negotiation looks at the language subtag only (`de-AT`, `de_CH.UTF-8` →
  German), skips tags that do not parse, and falls back to English. A lookup
  tries the chosen locale, then English, then returns the key itself, so a
  missing text is visible but never fatal. Loading never panics: `new()`
  degrades to English or to keys if an embedded file were broken, which
  `just i18n` and the tests rule out.
- Unicode isolation marks around placeables stay on (Fluent default), in
  Rust and in TypeScript alike. Variables carry host names and item names
  that a site or another person controls; an RTL override inside them must
  not reorder the surrounding sentence (display spoofing). Security ranks
  above the cosmetic cost of invisible marks in terminals.
- The 34 new crates (fluent and its dependencies, plus `toml` for the check,
  ADR 0421) are recorded as `cargo vet` exemptions, generated with
  `cargo vet regenerate exemptions`. Importing audits from other
  organisations is a project-wide policy decision and is left to the
  coordinator.

## Consequences
Terminal output contains U+2068/U+2069 around placeables; if a terminal
shows them, the CLI package can decide to strip them for output that never
contains untrusted text. A new locale means a new directory, a new `Locale`
variant and an `embed!` line. Rejected: `fluent-templates` and `i18n-embed`
(more dependencies, macros, and runtime loading we do not need).
