# 0446 — Component texts through I-01's localizer

- Status: accepted (revised in the D-01 fix round after I-01 merged; the
  pending IDs moved into `i18n/` before the D-01 merge)
- Date: 2026-12-12
- Work package: D-01

## Context
The first round shipped its own German and English catalogue behind a
small interface. The critique (M6) asked for one source of texts for all
clients (`07` §3): I-01's Fluent files and its loader, which is now merged.

## Decision
- Components get I-01's `Localizer` (`format` / `tryFormat`) through
  `TextContext` (`src/ui/text.ts`) and call it with I-01's message IDs
  (`popup-*`, `lock-*`, `status-*`, `conn-*`). The product UI has no
  catalogue of its own. Without a provider every text shows its ID.
- `I01_IDS` lists every ID the components use; all of them are in
  `i18n/{de,en}/*.ftl`. The 48 IDs the components needed beyond I-01's
  first catalogue (`common-cancel`, `dialog-close`, `field-*`, `key-*`,
  `totp-*` in `common.ftl`; `device-revoke-*` in `setup.ftl`; `lock-empty`;
  `popup-*`; `status-untrusted-short`) were first supplied to the pattern
  book by `src/patterns/pending-{de,en}.ftl` and moved into `i18n/`, under
  the wording check of `just i18n`, before D-01 was merged; the pending
  files and `PENDING_IDS` are gone. A test fails when an ID in use is
  missing from `i18n/`; another fails if any ID shows up as raw text.
- The pattern book's own captions (plate titles, notes, state names) live
  in `src/patterns/captions.ts`, marked as not part of the product UI and
  German only.
- Fluent isolates placeables with U+2068/U+2069; tests compare text
  without those marks.

## Consequences
Components and the pattern book load only I-01's files. Wording follows I-01's files, so the English texts differ from the
first round's (for example "Copied. Cleared from the clipboard in 30
seconds.").
