# 0827 — A session reads the local store before every command

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: H-5
- Extends ADR 0697, ADR 0721

## Context
Commands that ask something run in a process of their own beside the session
of `passreach unlock`. The session synced before `ls`, `search`, `match`,
`get` and `copy` only, and a sync reads the store only once the server has
answered. So `fav X` right after `add X` said that there is no such item, and
without a server not even `ls` showed it: it looked lost.

## Decision
1. `RealClient::take_from_disk` brings the open vaults, the account chain and
   the settings to what the store holds. It asks no server. If nobody has
   written meanwhile, it reads a few rows.
2. The session calls it before every command. If the store cannot be read,
   it hands the command back to the caller's process, as for everything it
   cannot do.
3. If another process on the device has renewed the keys (`rotate`, or `passwd` with the
   answer of ADR 0830), the new ones open with the master password only. The session then
   ends instead of working with replaced keys, and hands the command back
   (`RealClient::needs_unlock_for_new_keys`). It tries a sync first, which is how it gets the
   keys of a renewal on another device. A new password without new keys changes nothing.
4. The sync with the server before the five commands stays as it was.

## Consequences
- What another device sent is still first seen by one of the five commands
  or by `sync`.
- The method is not part of the `Client` trait, which is frozen; the fake
  client has no store to share.
