# 0809 — An open rotation is resumed only if no device has left since it began

- Status: accepted; the reminder in that case is in ADR 0817
- Date: 2026-12-23
- Work package: `spec/protocol.md` §5.6, §8.1; C-03 (SCR-22)
- Restricts ADR 0803, decision 3

## Context
A client resumed an open rotation if the active devices were the ones the user had confirmed.
A device that was removed with "revoke only" after the rotation had begun was no longer
active, so the list fitted. But it had got the new keys with its grant, or had chosen them.
The user was told that the keys were renewed, and the removed device could read on.

## Decision
A client resumes an open rotation only if the active devices are the confirmed ones **and no
device has left the chain after `rotation_begin`**, whether or not the user saw it leave.
Otherwise a new rotation replaces the open one.

## Consequences
- After a device was removed during an open rotation, the next key change makes one more
  emergency kit. The one of the replaced rotation is worthless.
- The extension and `passreach rotate` offer a new rotation in that case instead of the end of
  the open one (`RealClient::open_rotation_is_outdated`, outside the frozen API).
- The fake client has the same rule.
- Tests: `tools/evil-server/tests/attacks/open_rotation.rs`, `crates/pr-account/tests/stay.rs`,
  and a contract test for the fake client.
