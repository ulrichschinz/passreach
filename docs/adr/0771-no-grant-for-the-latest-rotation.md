# 0771 — A grant of an earlier rotation counts as none

- Status: accepted
- Date: 2026-12-23
- Work package: R-02 (final review, data loss)

## Context
A server restored to a time before a rotation gets the chain back from the
devices, but not the grants. A device that had not taken the rotation over got
the grant of an earlier one, or none. It answered with a technical error, showed
the state "ok" after a restart, and did not say that its unsent changes exist
nowhere else.

## Decision
- A stored grant below the chain's epoch is treated like a missing one. The
  device that rotated then still takes its keys from its own record (ADR 0121).
- Without usable keys every sync ends with a text that names the way out: export,
  sign in again with the new emergency kit, import. The trust state is
  `GrantRejected` until a sync succeeds, also after a restart with the server
  reachable.
- If another process on the same store has rotated and confirmed, its keys are on
  this disk, and only the master password opens them. The sync then asks to lock
  and unlock, and the trust state does not change.
- The local vault stays open and usable as before (ADR 0726). The master password
  that opens it is also enough to export and to confirm access there. Before,
  the export the text asks for refused the right password, because the current
  envelope needs the Account Secret Key this device never got. This holds only
  while the device has no keys of the chain's epoch; nothing else that asks for
  the master password changes.

## Consequences
Bringing grants back after a restore would spare the user this. It needs a new
request and a decision on who may make a grant; not done here.

Test: `a_grant_of_an_earlier_rotation_tells_the_way_out` in
`crates/pr-server/tests/restored_server.rs`;
`a_second_process_unlocks_again_after_a_rotation_of_the_first` in
`crates/pr-client/tests/real_rotation_order.rs`.
