# 0823 — A server that asks for a pause is not shown as offline

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: extension

## Context
After about ten sign-ins in a minute the server answers `429 RateLimited` (`spec/api.md` §1.6).
The client core knows two connection states, so the extension said "offline". The user then
looks for a fault in the network or the server, and unlocks again, which prolongs the pause.

## Decision
1. The background remembers whether the last sync failed because of a 429 and adds
   `serverBusy` to the status it gives the pages, as long as the core says "offline". Any other
   error, a successful sync or a connection clears it.
2. The status line and the diagnosis have a text of their own for it. Waiting changes are
   counted as before.
3. The client core, its interface and the pauses between the attempts stay as they are.

## Consequences
- After an unlock the line may say "offline" for a moment, until the first sync names the cause.
- Tests: `tests/unit/busy.spec.ts`, and `tests/ext/first-day.spec.ts` against a server with its
  default limits.
