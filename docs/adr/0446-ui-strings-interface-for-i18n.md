# 0446 — UI texts behind a small Localizer interface until I-01

- Status: accepted
- Date: 2026-12-12
- Work package: D-01

## Context
Fluent loading comes from I-01, built in parallel. Components need texts
now, and `09` §11 point 10 asks for German and English.

## Decision
- `src/ui/strings.ts` defines `Localizer { locale; t(id, args) }`, a
  `LocalizerContext` and `useT()`. Components only call `t()` with a typed
  message ID; nothing else knows where texts come from.
- A built-in German and English catalogue stands in. IDs are Fluent-style
  and placeholders use Fluent's `{ $name }` syntax, so the entries can move
  into `.ftl` files unchanged. The four example sentences of `09` §6.7 are
  quoted verbatim ("Dein Tresor ist zu.", "Kopiert. In 30 Sekunden wieder
  weg.", …).
- I-01 replaces `builtinLocalizer` with its loader and provides it through
  `LocalizerContext`; the catalogue in `strings.ts` is then deleted.

## Consequences
The pattern book has a language switch and its English page is checked by
axe. The pattern book's own captions (plate titles, notes) are German
documentation and are not translated.
