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
  German) and falls back to English (details below). A lookup
  tries the chosen locale, then English, then returns the key itself, so a
  missing text is visible but never fatal. Loading never panics: `new()`
  degrades to English or to keys if an embedded file were broken, which
  `just i18n` and the tests rule out.
- Unicode isolation marks around placeables stay on (Fluent default), in
  Rust and in TypeScript alike. Variables carry host names and item names
  that a site or another person controls; an RTL override inside them must
  not reorder the surrounding sentence (display spoofing). Security ranks
  above the cosmetic cost of invisible marks in terminals.
- Supply chain: `supply-chain/config.toml` imports the audits of Mozilla
  and Google; they cover `fluent-bundle`, `fluent-syntax`,
  `intl_pluralrules`, `intl-memoizer`, `unic-langid(-impl)` and `quote`.
  The rest are exemptions (Mozilla's `fluent-langneg` audit does not reach
  0.13.1). The `toml` stack that only the check binary uses (`toml`,
  `toml_*`, `serde_spanned`, `winnow`, and `indexmap`/`hashbrown`/`equivalent`
  from its optional features) is exempted as `safe-to-run`, and
  `[policy.pr-i18n]` requires only `safe-to-run` for `toml`. `serde`,
  `serde_core` and `serde_derive` stay `safe-to-deploy` because cargo-vet's
  all-features graph reaches them from shipped crates too.
- Negotiation accepts one tag, a POSIX locale, a colon list (`LANGUAGE`) or
  an `Accept-Language` value ordered by `q`; whitespace and a trailing `-`
  are ignored, `deu`/`ger`/`eng` are recognised. The TypeScript loader has
  the same rules, proven by a shared table (ADR 0423).

## Consequences
Terminal output contains U+2068/U+2069 around placeables; if a terminal
shows them, the CLI package can decide to strip them for output that never
contains untrusted text. A new locale means a new directory, a new `Locale`
variant and an `embed!` line. Rejected: `fluent-templates` and `i18n-embed`
(more dependencies, macros, and runtime loading we do not need).
