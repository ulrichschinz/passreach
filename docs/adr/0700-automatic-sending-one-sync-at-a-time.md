# 0700 — The extension sends on its own; one sync at a time

- Status: accepted
- Date: 2026-12-22
- Work package: C-07, E-03 (findings of the owner's test round 1)

## Context
The extension kept a saved change until the user ran `> sync` or locked the
vault. Until then it was in one browser only and in no server backup. The
owner looked for a sync button several times. Sending late has no security
benefit: the server sees the same ciphertext either way.

Sending after every save makes two syncs at the same time common: the
server's change hint starts the live sync while the push that caused it is
still waiting for its answer. A test showed that this already failed before
this change: the live sync fetched the pushed commit, and the client then
reported "server not trusted" (`CommitSignature`) although nothing was wrong.

## Decision
1. `pr-client` runs one sync at a time (`real/gate.rs`). Syncs, a key
   rotation and the opening of the vaults at unlock hold the same gate;
   waiting for a change hint does not.
2. The background sends after every request, command and menu action that
   leaves a change unsent (`background/outbox.ts`). After a failure it
   tries again with the live sync's pauses (1 s doubling to 60 s), at once
   when the browser reports a connection or when another change is made. A
   locked vault stops it.
3. The status line of popup and vault has a sync button next to the state.
   The commands `sync` / `> sync` stay.
4. A change still counts as saved only when it is in the local outbox
   (ADR 0680). Sending is separate and never blocks a save.

## Consequences
- The server learns the time of each change more exactly than before; the
  CLI and the live sync already behave this way.
- Locking does not wait for a sync that is under way: it ends it (ADR 0710,
  which corrects the first version of this ADR).
- Tests: `syncs_at_the_same_time_do_not_disturb_each_other` (fails without
  the gate), `unit/outbox.spec.ts`, `ext/sync-address.spec.ts`,
  `ext/real.spec.ts` against a real `passreachd`.
