# 0446 — Component texts through I-01's localizer

- Status: accepted (revised in the D-01 fix round after I-01 merged)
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
- `I01_IDS` lists the IDs used that exist in `i18n/`; `PENDING_IDS` the 35
  the components need that I-01 does not have yet. They were requested
  from I-01. Until they land, the pattern book alone loads
  `src/patterns/pending-{de,en}.ftl` after the real sources. A test fails
  when an ID in use is missing from `i18n/`, when a pending ID has arrived
  in `i18n/` (so the pending entry gets deleted), or when the pending files
  and `PENDING_IDS` disagree; another fails if any ID shows up as raw text.
- The pattern book's own captions (plate titles, notes, state names) live
  in `src/patterns/captions.ts`, marked as not part of the product UI and
  German only.
- Fluent isolates placeables with U+2068/U+2069; tests compare text
  without those marks.

## Consequences
Once I-01 adds the pending IDs, `pending-*.ftl` is deleted and nothing else
changes. Wording follows I-01's files, so the English texts differ from the
first round's (for example "Copied. Cleared from the clipboard in 30
seconds.").
