# 0622 — Item merge on canonical bytes; precise readings of the merge table

- Status: accepted
- Date: 2026-12-14
- Work package: C-04

## Context
`docs/08` §5 / `spec/protocol.md` §7.2 give the merge table and four
properties (convergence, no concurrently written value lost, idempotence
and commutativity, unknown keys survive). Several points are open:
"R wins" cannot be commutative in the strict sense; the conflict value of a
field "per sub-value"; whether min/max apply only on conflict; what counts
as a "content change" against a trash; the order and identity of set
elements; the time and device of conflict entries.

## Decision
- **Representation.** The merge encodes B, L and R with `pr-format`,
  splits them into keys and list elements (`src/raw.rs`, length-checked,
  no panics, wiped buffers) and compares raw bytes. Known and unknown keys
  go through one code path; the result is decoded again, so it is always a
  valid `ItemBody`.
- **Generic rule first** for every key and element: `L == R` or `L == B` →
  R; `R == B` → L; only if both changed differently the table rule applies.
- `created_at` min, `modified_at` and `schema_version` max, **always**
  (they are commutative and idempotent; "one side changed → take it" would
  let an older device lower `modified_at`).
- **Scalars and unknown keys:** R wins; the L value goes to `conflicts`
  with `ref = key`. A deletion (key absent on L) is not a value and makes
  no conflict entry; except where the user can clear the value (`notes`,
  `sigil_override`, a field's `section`): there the entry holds the empty
  value (ADR 0730).
- **Fields:** a field changed on both sides is merged per sub-key (known
  and unknown); the losing sub-values go into **one** conflict entry
  `{ref: field_id, value: {sub_key: losing value, …}}` — the map makes it
  unambiguous which sub-value lost (`value` of §7.2 is "the losing value";
  for a field that is this map). A losing sub-key 4 of a field whose L kind
  is `password` and whose value is text also goes to `password_history`.
- **Sets** (`uris` by `uri`, `attachments` and `passkeys` by id,
  `app_links` by `package ‖ cert`, `tags` by value, history by
  `(H(value), time)`, conflicts by `(ref, H(value))`): an element present
  on one side only is kept unless the other side deleted it and this side
  left it unchanged against B; an element changed on both sides: R wins,
  for `uris`/`attachments`/`passkeys`/`app_links` the L element goes to
  `conflicts` with `ref = key`. Equal identities within one list are told
  apart by occurrence, so nothing merges away. Order: R's, then new L
  elements. History is capped at the 20 newest by `(time, H(value))`.
- **Trash:** a trash on one side (a time where B had none) against a
  content change on the other (any key except `modified_at`,
  `trashed_at`, `conflicts`) and no trash there → `null` plus notice
  (`trash_cleared`); otherwise a scalar where R wins without conflict.
- **Conflict entries** name L's device and L's `modified_at`, so a merge is
  deterministic and a repeated merge adds nothing (dedup by identity).
- **Record level:** a tombstone against an unchanged other side applies;
  against a content change it loses (change wins, as for trash and §6.1).
- **Commutativity**, as tested: `merge(B, L, R)` and `merge(B, R, L)` hold
  the same values (item ∪ conflicts, per field sub-key, ignoring list order
  and the side of a conflict entry) and are equal when no conflict arises;
  password-history entries the merge adds for a losing password differ by
  side, their values are in `conflicts` either way. **Idempotence**, as
  tested: `merge(B, X, X) = X` and `merge(B, L, merge(B, L, R)) =
  merge(B, L, R)`.

## Consequences
- The property tests (`tests/merge_props.rs`) use an independent CBOR
  splitter; each property was seen to fail on a deliberately broken merge.
- Account-vault bodies (keys ≥ 20) merge as unknown keys: a `VaultKeysBody`
  key map changed on both sides keeps R's map and preserves L's in
  `conflicts` (no key is lost).
- Rejected: a deterministic winner by byte order (would contradict "R wins"
  in the spec), merging typed structs (every unknown key would need its own
  path).
