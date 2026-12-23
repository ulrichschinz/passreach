# 0798 — A device only the lost entries know proves its key

- Status: accepted
- Date: 2026-12-23
- Work package: server, client, `spec/protocol.md` §6.9, `spec/api.md` §2.5, §2.6 (SCR-20)
- Changes decisions 1, 5 and the last paragraph of the decision of ADR 0797

## Context
A new phone N replaces the old one, A: N is paired, A is removed, the password was changed
on the way. Then the server comes back from a backup made before all that. N is the only
device left, and the server does not know it.

- The entry that added N cannot go to the server alone if the password envelope of its time
  is gone. The entries up to the latest envelope include the removal.
- The removal needs commits first (ADR 0797).
- Commits need a login, and the server does not know N.

N waited for ever for a device that does not exist. The kit login was no way out for a
paired device, because nothing told the user to use it, and it needs the old password.

## Decision
1. **The server keeps the entries it had to refuse**, next to the commits: those of an
   upload without a token that lacks commits, up to the first `device_add_recovery`.
2. **A device that is active at their end may prove its key** with the existing calls: a
   nonce from `auth/identity-challenge` for the account, then `auth/device`. It gets an
   `enroll_token`. That lets it have commits kept and send the entries, nothing else.
3. **The token and the kept entries end as soon as the account's chain changes**, and
   neither is stored on disk. Otherwise a device removed in the meantime could go on.
4. **`/restore` answers `Restoring` while commits are missing** and `HeadsStale` only if
   the vaults went on differently. One code for both made a client without a token wait for
   something that could not come, or call a fork what was only missing.
5. **A device that signed in with the kit still needs the password of the backup.** Its
   entry is signed by the identity key alone, which a removed device keeps, so nobody
   vouches for it (ADR 0740). The client now says that the server does not know the device
   and asks for the password from the time of the backup (`ReanchorPreview.needed`).

## Why this lets nobody in
Every kept entry is signed by a device active at its position. So whoever is let in has
been let in by a device the restored server knows, directly or through others. The same
entries without a missing commit would have been accepted without any login (ADR 0122),
and the device could have logged in right after.

## Consequences
- A paired phone brings everything back by itself, with or without new keys, in and
  outside the phase, and after an interruption at any upload.
- A kit-joined phone needs one more step by the user if the password was changed.
- If the keys were changed too, a kit-joined phone cannot come back: the kit secret of the
  backup is gone from it. It says so, stays readable, and the way is an export.
- A device that knows a removal but not all commits before it, and that the server does not
  know either, still waits (ADR 0797, decision 6). The administrator can end the phase.
- Rejected: taking commits from anyone (an open store for strangers); keeping older
  password envelopes on every device (more old secrets, and entries could still not be
  split around a rotation); taking the removal without its commits (ADR 0797).
