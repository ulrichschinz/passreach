# SCR-26 — A restored server replaces commits by those the newer chain names

- Status: **accepted** by the owner 2026-12-28, to be built after the start with real passwords.
  Nothing of it is built. Until then the way out is in the handbook, chapter 3.
- Origin: seventh live check (data loss and lock-out), seed 700013; ADR
  [0838](../adr/0838-a-given-up-line-sends-nothing.md).
- Would affect: `spec/protocol.md` §6.4, §6.7, §6.9, `spec/api.md` §2.6, §2.7,
  `spec/cddl/70-api.cddl`, vectors of `RestoreUploadRequest`, `crates/pr-format`,
  `crates/pr-sync`, `crates/pr-client`, the server and the mock server, the threat model.

## Why
After a restore a device that does not know the newest entries can put its own commits on the
server first. If the lost entries include `device_revoke` or `rotation_begin`, they name commits
that can then never be part of the server's history. All devices that know them report
`ChainFork`; after new keys, no device can bring its changes over. The only ways out are another
restore of the backup, or the kit from before the key renewal. ADR 0838 keeps a device that
knows better from causing this. It cannot keep a device from it that knows nothing yet, and it
does not repair an account where it has happened.

## Proposed change
1. `RestoreUploadRequest` gets an optional key `replaces: {vault_id: [counter, commit_hash]}`:
   for each vault the last commit both lines have.
2. The server accepts it only if **all** of this holds, and in one step:
   - the caller has a session of a device that is active at the server's head and at the end of
     the uploaded entries;
   - the entries continue the server's chain, and at least one names vault heads that are not in
     the server's history;
   - each named commit in `replaces` is in the server's history, and the commits from there up to
     the named heads were sent before and kept aside (ADR 0797), each with all checks of §6.7;
   - every other rule of `/restore` holds at the end.
3. For this, `POST /v1/vaults/{id}/commits` keeps a commit aside whose parent is any commit of
   the vault, not only its head, if its author position lies beyond the server's chain.
4. The commits that were replaced are not deleted. They stay for 400 days in a list of their own
   that a device of the account can read, with the id of the device that asked for it.

A sentence for §6.9 that needs none of the above, because the client follows it already (ADR
0838): "While the server lacks an entry whose `vault_heads` this client does not have on its own
line, the client **MUST NOT** upload commits of its own to it."

## What the client would do
The step is offered only to a device whose verified chain contains the server's, and never by
itself. It asks for the master password, which opens the device's own envelope. Before it sends
anything, it:
- reads the server's line since the fork and verifies it from its own chain, which knows every
  author there; it has the vault roots of all earlier epochs, so it can read the contents;
- lays what those commits changed on its own line, as "Bring changes over" does in the other
  direction: what differs on both sides becomes a conflict. Commits by a device its chain has
  removed are not taken over but named (`WrittenByRemoved`), and stay in the list of item 4;
- writes both in one local transaction, and only then replaces the line on the server.

Every other device with the newer chain then fits the server again. A device whose commits were
replaced finds `CommitFork` and can bring its changes over; the merge finds them there already.

## Attackers
- **A removed device** is active on the restored server. It cannot use the step to get rid of
  others' commits unseen: whoever has seen them has them on disk and reports the fork, and they
  stay in the list. It cannot forge a chain that a device with the newer chain accepts.
- **A hostile server** can already show any older state. It gains no rollback: the device never
  leaves its own chain and only adds to it.
- **An active device that is hostile** could now replace commits that nobody else has read yet.
  Item 4 is what makes that visible, and the reason why the rule must not be built without it.
  This is the point the review should look at first.

## Alternatives
- Keep the identity key, the secret key and the URK of earlier epochs on every device, so that it
  can go on from the older state with new keys. It needs no change of the format, but keeps old
  secrets for good, and all other devices with the newer keys would have to sign in again.
- A command of the administrator that puts one account back to its last restore. It does what
  another `passreachd restore` does already, without the choice of the device.

## Compatibility
An old server refuses the unknown key (`BadRequest`), and the client then names the way in the
handbook. No stored format of the client changes.
