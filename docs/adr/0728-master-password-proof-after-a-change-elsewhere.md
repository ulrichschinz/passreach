# 0728 — The master password as proof after a change on another device

- Status: accepted
- Date: 2026-12-23
- Work package: C-07, R-02 (open point of the vault review)

## Context
Actions that need the master password (ADR 0126) opened the password
envelope this device held. If the password had been changed on another
device since the last sync, a running device refused the new password and
took the old one. A key rotation then synced and sealed the new envelope
under the password that had been typed: the old password was back, without
a word, although it had perhaps been changed because someone knew it.

## Decision
1. A rotation and a revocation sync first, in the sync gate, and check the
   password afterwards against the envelope of the current chain. Nothing has
   been changed at that point. The gate stays held until the end.
2. Every other proof is checked against the envelope at hand. If it does not
   open, the device syncs once and tries again only if there is a new
   envelope.

## Consequences
- A wrong password costs one sync, and without the server a rotation or
  revocation says "offline" before it looks at the password.
- A password that is no longer valid is still accepted for a confirmation
  that needs no server (items with "ask again", passkeys) until the next
  sync. Without the server nothing else is possible.
- Tests: `a_running_device_rotates_after_a_password_change_elsewhere`,
  `a_running_device_takes_the_new_password_as_proof` in
  `crates/pr-client/tests/real_offline.rs`.
