# 0797 — A lost removal comes back together with the commits it names

- Status: accepted; decisions 1 and 5 changed by ADR 0798, decision 6 extended by ADR 0838
- Date: 2026-12-23
- Work package: server, client, `spec/protocol.md` §6.9, `spec/api.md` §2.6, §2.7 (SCR-20)
- Changes decision 2 of ADR 0777

## Context
`device_revoke` and `rotation_begin` name vault heads. After a restore a device uploaded
the lost chain entries first and the commits afterwards, because the server checks the
author of a commit against its chain. The server took an entry whose heads it had not
reached in the restore phase, or from a device with a session.

If the device went away in between and did not come back, the chain named heads nobody
could supply. The others wrote other commits at those counters. From then on every device
that verified the vault from the start refused it (`CommitAfterRevoke`): no new device
could sign in, and there was no way back.

Commits first is no general answer. A commit may need an earlier entry that was lost as
well, and entries cannot always be sent in parts: only the current envelopes are kept, so
an entry that names an older envelope can go only together with the latest one.

## Decision
**The rule: the server only moves from one state every device can verify to the next.**

1. **The server takes an entry that ends devices only if every head it names is in the
   history of its vault**, for every caller, in and outside the restore phase. Otherwise
   it answers `HeadsStale` and nothing changes.
2. **It keeps commits it cannot judge yet.** A commit that follows the head, or the last
   one kept, and whose author position is beyond the server's chain head is kept aside and
   answered with `503 Restoring`. It is not part of the vault, and nobody sees it.
3. **`POST /v1/account/restore` takes both in one step.** Before an entry that ends devices
   it adds the kept commits up to the heads that entry names, each with all checks of a
   normal upload. If anything fails, nothing changes.
4. **The client sends the commits first**, up to the heads the lost entries name, then the
   entries, then the rest (`real/named_heads.rs`). `Restoring` never counts as accepted:
   the device keeps its commits as before.
5. **With an `enroll_token` commits can only be kept**, never written. A device the server
   lost can thus bring back a removal it signed itself.
6. **A device that knows such an entry but lacks its commits does not send it.** It waits
   in the restore phase like any other. If the user ends the phase without the device that
   has them, it has a branch of its own and is offered the way back of ADR 0776.

Kept commits are in memory only, for one hour after the last one, count against the quota,
and go as soon as the vault's head moves elsewhere. If they are gone, the client gets
`HeadsStale`, sends them again once, and only then speaks of a fork.

## Consequences
- An interruption at any point leaves the server as it was or with everything. The tests cut
  the connection after every upload.
- Outside a restore a commit ahead of the server's chain now gets `Restoring` instead of
  `BadSignature`. No client makes one, because an entry is on the server before a commit
  refers to it.
- A removal nobody has the commits for is lost with them. The removed device is active
  again until the user removes it once more; ADR 0777 already makes a late device ask for
  that.
- An older client uploads entries first and gets `HeadsStale`. No release has the restore
  phase yet; clients and server are updated together.
- Rejected: refusing to end the phase while a head is missing. It needs a second way out if
  the device never returns, and does not help outside the phase. Also rejected: commits in
  the body of `/restore`. A long history does not fit in one request, and the format would
  change.
