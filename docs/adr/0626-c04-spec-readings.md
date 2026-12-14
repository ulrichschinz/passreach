# 0626 — C-04 readings of open points in §4/§5 of docs/08 (spec/protocol.md §6–7)

- Status: accepted
- Date: 2026-12-14
- Work package: C-04

## Context
While implementing §6.1–6.9 and §7.2, points came up that the spec does not
settle. Decided by the ranking security > data preservation > simple use >
simple code > features; spec/ is unchanged.

## Decision
1. **A purged id the state does not hold** is ignored by the client (the
   state root decides; removing nothing changes nothing). Not an error.
2. **Re-use of a purged `item_id`** is not tracked by the client: the server
   rejects it while it holds the purge (§6.7), and after its retention an
   honest server could accept it, so a client check would brand an honest
   server untrusted. Revision uniqueness per `(item_id, revision)` still
   holds through step 6 (an item not in the state starts at any revision).
3. **Epochs:** the client checks no relation between `Commit.epoch` and
   record epochs; records of several epochs may coexist (§8.1) and the AAD
   binds each record to its epoch.
4. **Commit time** is not checked for monotony or plausibility (informational,
   §2.5); the 180-day purge judgement uses it and only reports.
5. **Tombstones are not opened** when received: their content is fixed and
   unused; their kind is covered by the record hash in the signed commit.
6. **A pinned cut-off** (ADR 0621) is enforced as part of "commits of a
   revoked device are valid only up to that head"; this is stricter than a
   literal reading that checks only the device's own commits.
7. **Snapshot record order** across pages must be strictly ascending; a
   violation is `StateRootMismatch`.

## Consequences
None of these needs a spec change; points 1, 2 and 6 could be stated in a
later SCR for other implementations.
