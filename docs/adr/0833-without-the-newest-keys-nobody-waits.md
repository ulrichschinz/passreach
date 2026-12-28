# 0833 — A device without the newest keys does not wait for a restore

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: client, C-07 (final review, alarms of seeds 42006 and 42023)
- Extends ADR 0771 and 0803

## Context
A device can know a key rotation from the chain without having its keys or its grant. If the
server is then restored to a time before the rotation, the device does not bring the rotation
back (ADR 0803, decision 5) and answered `Restoring`: wait for the others. It went on saying so
after the restore phase had been ended, and nobody was left to wait for.

Waiting never helps this device. A device that has the keys can bring the rotation back, but not
the grants (ADR 0771).

## Decision
In this place the device answers `GrantRejected`, during the restore phase and after it. The text
exists and names the way out: export, sign in again with the newest emergency kit, import. If
another process on the same disk has the keys, it asks to lock and unlock, as in ADR 0771.

## Consequences
- The device still sends nothing. The others see it as missing in the restore phase and can give
  it up, as before.
- The state is judged anew at every sync. If the server gets a state the device can follow, it
  goes on.
- Test: `a_device_without_the_newest_keys_does_not_wait_for_a_restore` in
  `crates/pr-server/tests/restored_server.rs`.
