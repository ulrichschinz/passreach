# 0105 — API bodies, paging and limits

- Status: accepted; amended 2026-12-12 by SCR-03 / ADR 0123 (see the note at the end)
- Date: 2026-12-11
- Work package: F-02

## Context
`08` §8 lists endpoints with field names but no encoding, no page sizes and no detail for
blob upload, events and audit.

## Decision
- Bodies are CBOR maps with integer keys (ADR 0100); field lists in `spec/api.md`,
  schemas in `spec/cddl/70-api.cddl`. Errors: `{1: code, 2: detail|null}`.
- `POST /v1/accounts` carries `k_auth`; the server stores only
  `HMAC-SHA-512(pepper, k_auth)`. `first_device_entry` of `08` is part of the genesis entry
  (the genesis payload contains the first `DeviceCert`), so there is no separate field.
- Pages: at most 500 chain entries, commits, records or audit events per response. The
  bootstrap response pages the chain the same way.
- Snapshot cursor: `item_id` of the next record, or null.
- Blob upload: create (`blob_id`, `vault_id`, exact size) → chunks of 4 MiB (`n` from 0)
  → complete with SHA-512 of the whole blob. The create response returns the number of
  chunks already stored (resume).
- SSE `data:` lines carry the lowercase hex of a CBOR map (`VaultEvent`, `ChainEvent`).

## Consequences
Every endpoint has a closed schema with vectors; paging limits are advertised in
`ServerLimits`.

## Amendment 2026-12-12 (SCR-03, ADR 0123)
The bullet "Snapshot cursor: `item_id` of the next record, or null" is replaced: the
snapshot cursor is **exclusive** like every other cursor. The query parameter is renamed
from `page` to `after`; a page holds the records with `item_id > after`, and `next` is the
item id of the **last record delivered** when more follow, else null (as the vector
`SnapshotResponse/first-page` already had it). The bootstrap chain page may be empty when
`after ≥ head_seq`. Paging rules for all listings: `spec/api.md` §1.8. The text above is
kept as written on 2026-12-11.
