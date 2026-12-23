# 0804 — Accounts of older test versions are refused, not converted

- Status: accepted
- Date: 2026-12-23
- Work package: `spec/protocol.md` §5.2, `spec/errors.md`; C-05, C-07, S-01 (SCR-22)

## Context
SCR-22 changes the genesis entry, which is signed and pinned, so an old account cannot become
a new one. No installation holds real data. Test installations exist, and their data must
neither be misread nor harmed.

## Decision
1. A genesis payload with exactly the keys 1 to 6 is recognised, and only then, and only if
   the hash of its bytes is the pinned Genesis hash, the client reports `AccountFormatOld`.
   Otherwise a server could make a client say so of a current account; that stays
   `GenesisMismatch`.
2. A local store with an account of the old format gives the same error before anything is
   written. The version of the store itself does not go up, because the older program has to
   open it to export.
3. The message names the way: export with the version that made the account, remove the data of
   this device, create a new account, import.
4. `passreachd` refuses to start on a database with such an account, names the reason and
   leaves the file as it is.

## Consequences
- No code for conversion, and no chance to convert wrongly.
- From G0 on, a change of this kind needs a migration instead.
