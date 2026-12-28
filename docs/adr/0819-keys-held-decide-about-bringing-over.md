# 0819 — The keys a device holds decide whether it can bring its changes over

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: C-07
- Extends ADR 0776

## Context
A device refuses to join the server's branch if the keys differ. It compared the key envelopes
that both chains name. A device can know a rotation from the chain without ever having got its
keys, because grants do not survive a restore. If the branches part after that, both chains name
the same envelope, and the device offered "Bring changes over". No password opens the server's
envelope there, so it answered "wrong password" to the right one too.

## Decision
The device also has to open the key envelope with the User Root Key it holds. If it cannot, the
answer is `KeysDiffer`: export, then sign in again.

## Consequences
Test: `a_late_device_that_never_got_the_new_keys_is_told_to_export` in
`crates/pr-server/tests/restored_server.rs`.
