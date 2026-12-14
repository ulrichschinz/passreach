# 0522 — Size bounds for every structure

- Status: accepted (revised after security critique round 1; amended 2026-12-14 for SCR-08, see "Amendment 2026-12-14")
- Date: 2026-12-12
- Work package: C-02

## Context
A decoder must not walk an input larger than its structure can be.
`spec/protocol.md` §2.4 gives limits for item bodies (256 KiB), records
(279 KiB), commits (8 MiB) and request bodies (9 MiB), but none for
responses, for the local sealed index container or for `RekeyPending`.
The first version gave every other structure a 160 MiB ceiling: a 160 MiB
array of zeros cost 1.2 s in `validate` and 1.4 s more in
`SealInfo::decode`, although a `SealInfo` is at most 97 bytes.

## Decision
- **Derived bound.** Every schema type carries `MAX`, the largest
  encoding its CDDL allows, computed at compile time from its parts
  (heads, `.size` and `.le` bounds, `[MIN*MAX]` counts, fixed arrays,
  tag 24, signatures, the 1024-entry id maps); a plain `tstr`/`bstr`,
  `any`, an unbounded array or an open map is unbounded.
  `Wire::MAX_BYTES = min(MAX, cap)`, where the cap is the §2.4 limit
  (item bodies and their elements 256 KiB, `Record` 279 KiB, commits
  8 MiB, request bodies 9 MiB) or the 160 MiB response ceiling. Examples:
  `SealInfo` 97 B, `Commit` 39 160 B, `Record` 278 788 B, `RekeyRequest`
  4.2 MB, `ChainListResponse` 38.9 MB; `pr_format::max_bytes(name)` lists
  them all.
- **Order of checks.** Before the profile pass, input longer than
  `min(2 × MAX_BYTES + 64, cap)` is refused (`TooLarge`): the walk is
  bounded by the structure's own size. The factor leaves room for a
  non-canonical encoding of a valid value (a few bytes longer), which must
  still fail at the encoding stage as `spec/tools/validate.py` orders the
  stages (26 spec encoding vectors are longer than their structure's
  bound). After the schema, input longer than `MAX_BYTES` is refused, which
  enforces the caps of structures the CDDL does not bound.
- Inside a structure the count limits of §2.4 are checked when the count
  is read, before allocation; preallocation is capped at 16.

## Consequences
- Structures still at the cap because the spec gives no byte limit
  (spec questions for G0, with proposals):
  - `CommitsResponse` (derived 161 MB: 500 commits and 500 records of
    279 KiB) and `SnapshotResponse` (derived 139 MB): proposal 16 MiB per
    page; the server ends a page early before it would exceed it (one
    record of 279 KiB and one signed commit of 43 899 B always fit).
  - `LocalSealed`: derived 67 108 992 B (64 MiB index + 128 B); proposal:
    state "≤ 64 MiB + 128 bytes" in §2.4.
  - `RekeyPending`: derived 9 437 420 B (a 9 MiB request + 236 B);
    proposal: state it in §2.4.
  - `StateList` is unbounded in the CDDL (no item limit per vault) and
    stays at the 160 MiB ceiling; it is computed by the client, not
    received. Proposal: a limit of items per vault.
- `tests/size_bounds.rs` checks that maximal values encode to exactly
  `MAX_BYTES` and that oversize input is refused before the profile.

## Amendment 2026-12-14 — caps from SCR-08
`spec/protocol.md` §2.4 now states the limits proposed above (SCR-08 §4
item 1, ADR 0528 item 1). The size table becomes:

| Structure | Cap (`limits::`) | `MAX_BYTES` | Was |
|---|---|---|---|
| `CommitsResponse` | 16 MiB (`MAX_PAGE_RESPONSE_BYTES`) | 16 777 216 | 160 MiB ceiling (derived 161 MB) |
| `SnapshotResponse` | 16 MiB (`MAX_PAGE_RESPONSE_BYTES`) | 16 777 216 | 160 MiB ceiling (derived 139 MB) |
| `LocalSealed` | 64 MiB + 128 B (`MAX_LOCAL_SEALED_BYTES`) | 67 108 992 | 64 MiB + 1024 B |
| `RekeyPending` | 9 MiB + 236 B (`MAX_REKEY_PENDING_BYTES`) | 9 437 420 | 9 MiB + 4096 B |
| `StateList` | derived from 100 000 items (`MAX_VAULT_ITEMS`) | 6 100 005 | 160 MiB ceiling (unbounded) |

Decisions on the open points (security > data preservation > simple use >
simple code > features):
1. **Exact caps for `LocalSealed` and `RekeyPending`.** The caps equal the
   derived bounds, as §2.4 states them; the old slack of 1024 / 4096 bytes
   allowed nothing valid. With cap = bound, the guard is the cap, so a
   non-canonical encoding of a value near the cap fails as `TooLarge`
   instead of at the encoding stage (as for item bodies already). No spec
   vector is that large; the verdict is a refusal either way.
2. **`StateList` from the item limit.** `StateList::MAX` is derived from
   `[0*100000 CommitOp]`: a 5-byte array head and 100 000 entries of
   61 bytes. The count is checked when the array head is read, before any
   element, and a count above 100 000 is `TooLarge`, not `CountRange`:
   the item limit is a size limit of §2.4 (not a CDDL count), and the
   server answers a commit beyond it with `413 TooLarge` (`api.md` §1.7),
   so client and server report the same reason. A list of 100 001 short
   entries (below the byte bound) is refused by the count check.
3. **Pages.** The 16 MiB cap is also the guard (2 × the derived bound is
   above it), so a page longer than 16 MiB is refused before the profile
   walk. The derived bounds (161 MB, 139 MB) stay as `Schema::MAX` and do
   not matter, because the cap is smaller.
4. **The 160 MiB ceiling stays** as a safety net for structures whose
   CDDL a later change might leave unbounded; no structure reaches it now
   (largest: `ChainListResponse`, about 38.9 MB). Lowering it would change
   nothing today and needs no decision now.

Tests (`tests/size_bounds.rs`): for each of the five structures an input of
exactly the cap is accepted and re-encoded to the same bytes, and an input
one byte above is refused as `TooLarge`; `StateList` also at 100 001 short
entries and with a wrong-typed 100 001st element (the count check comes
first). The inputs come from the independent byte builder of
`tests/common`; pages are filled with padded records and tuned to the byte
by purged ids and the signature length.
