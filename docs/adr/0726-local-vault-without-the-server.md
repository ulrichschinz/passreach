# 0726 — The local vault opens whatever the server does

- Status: accepted (extends ADR 0680 step 4)
- Date: 2026-12-22
- Work package: C-07 (review findings M2, M3, M4, M8, M11)

## Context
Start and unlock used the stored copy only for "no connection". An unsigned
`502` of a proxy, a rolled-back chain or a failed sync step kept the user
out. After a chain change the pinned head was stored without the bootstrap
pages that reach it, so the next offline start reported a rollback. A client
started offline never learned the server key and could not sync any more.

## Decision
1. **Start.** The stored chain is verified from the pinned Genesis hash and
   must reach the pinned head. The server's chain replaces it only if it
   contains the local head, reaches the pinned head and names the envelopes
   delivered with it. In every other case the local chain is used, and the
   status shows `ServerBehind`, `ServerUntrusted`, `ServerIdentityMismatch`
   or offline. Without a usable local copy the start fails as before.
2. **Unlock.** First the stored pages and outbox are opened, then the server
   is asked. If the local part succeeded, a failure of the second part is
   shown in the status only. Exception: `DeviceRevoked`, which only the
   pinned server can sign.
3. **Rotation elsewhere.** If a locked device cannot fetch its grant, the
   old keys open the local vault; a later sync takes the new keys over. For
   this the device keeps the newest password envelope of the epoch its keys
   are sealed in (`meta/local-pw-envelope`; for a switch that was cut off,
   the key set of ADR 0722). It is written in the
   transaction that writes the device keys, and moved on in the one that
   writes the chain: a new envelope of the same epoch replaces it, one of a
   newer epoch does not. If the password was changed and the keys rotated
   while the device was closed, only the last password it knew opens it; the
   sync then takes the new keys over and the new password applies. That
   gives nothing to a thief that the old password, the device's files and
   its valid grant do not give anyway; the answer to a stolen device is to
   revoke it.
4. **One transaction** writes the pinned head and the bootstrap pages that
   reach it, before any commit that depends on them is stored. The rotating
   device writes them together with its new key set, before its secret key
   changes (ADR 0722).
5. **Stored pages** are verified like server pages, but their head counts as
   "not the vault's head": a newer chain may already name a later commit as
   a cut-off. The next pull checks that.
6. **Server key.** `pr-sync` fetches and checks `GET /v1/server` before the
   first other request, whenever that is.
7. **Unsigned `502`, `503`, `504`** are discarded like every unsigned answer,
   but reported as "not reachable" instead of as another server's identity.
   Whoever can send them could also drop the connection.
8. **Author position ahead of the chain** (`spec/protocol.md` §6.4 step 3):
   the client reads the chain again and repeats the page.
9. **Time limits.** A request waits 15 s for the answer's headers plus the
   time its body needs at 32 KiB/s, natively and in the browser.

## Consequences
- With a server that accepts and never answers, start and unlock take up to
  15 s each before the local vault opens.
- A store written by an older version whose pinned head is ahead of its
  bootstrap pages needs one start with the server; then it is repaired.
- Tests: `crates/pr-server/tests/restored_server.rs`, unit tests of
  `real/chainstate.rs` and `pr-sync`.
