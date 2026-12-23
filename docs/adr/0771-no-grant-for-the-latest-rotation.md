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
- The local vault stays open and usable as before (ADR 0726).

## Consequences
Bringing grants back after a restore would spare the user this. It needs a new
request and a decision on who may make a grant; not done here.

Test: `a_grant_of_an_earlier_rotation_tells_the_way_out` in
`crates/pr-server/tests/restored_server.rs`.
