# 0421 — The i18n check: a Rust binary behind the feature `check`

- Status: accepted
- Date: 2026-12-12
- Work package: I-01

## Context
I-01 asks for a CI check that fails on missing keys, on variables that
differ between German and English, on exclamation marks, and on forbidden
words and deprecated forms from `i18n/terms.toml`. It needs a real Fluent
parser (variables hide in selectors and plural variants) and a TOML parser.

## Decision
- The check lives in `pr-i18n` as module `check` and binary
  `pr-i18n-check`, both behind the cargo feature `check`. It uses
  `fluent-syntax` (already a dependency of `fluent-bundle`) for the AST and
  `toml` 1.2.3 (features `std`, `parse`, `serde`, no derive macros) for the
  term list. Clients never enable the feature, so `toml` is not in their
  build. A Node script was rejected: it would need its own Fluent and TOML
  parsers and could disagree with the Rust loader.
- `just i18n` runs the binary on `i18n/`; it is part of `just ci` (first
  group, with the other repository checks) and of the Rust CI job.
- Rules: syntax errors; files present in one language only; duplicate ids;
  messages, terms or attributes missing in one language; variables used in
  one language but not the other (reported both ways: unused there,
  undefined here); references to undefined messages or terms; `!` and its
  look-alikes (`¡ ！ ‼ ❗`) in any message text, comments excepted;
  forbidden words per language, whole-word, case-sensitive or not per list;
  and fixed-term pairs: if a message uses a fixed term in one language, the
  other language must use its equivalent. Longer forms are matched first
  and mask what they cover, so "home seal" does not count as "seal".
- Every rule has a test with a planted fault in `src/check/tests.rs`; a
  further test runs the check on the real files, so `just test` catches a
  regression even without `just i18n`.

## Consequences
The term-pair rule is strict: a translation that paraphrases a fixed term
away fails and must be rephrased. The check knows the languages from
`pr_i18n::Locale`, so a third language is checked as soon as it is added
there (the term pairs then need a column for it).

## Addendum: coverage
Following ADR 0002, `pr-i18n` gets its line-coverage threshold now: 85 %,
checked by `tools/ci/check-coverage.sh` at the end of `just coverage`
(88.85 % at the time of writing; the check binary's `main` is not covered
by unit tests, its logic in `check` is).
