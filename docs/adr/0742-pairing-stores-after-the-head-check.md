# 0742 — A new device stores nothing before the heads are checked

- Status: accepted
- Date: 2026-12-22
- Work package: C-07 (account review, finding M4)

## Context
At the end of a pairing the new device compared the vault heads with the
handed-over ones after it had stored the account. When the server withheld
the newest commits, the device reported it, but stayed unlocked and opened
normally after a restart.

## Decision
The new device opens the vaults in memory, checks the heads, and only then
stores account, device keys and Account Secret Key. The check refuses a
lower counter, another commit at the same counter, and a vault the device
does not get to see. On a refusal it forgets everything and is again a
device without an account.

The check runs in a client of its own whose store and secure slots are in
memory (`real/staging.rs`). Pages, chain, envelope and keys then go to the
disk in one transaction, so the device can start without the server from
that moment on (ADR 0726), and a cut at any point leaves nothing behind.

## Consequences
- The chain already lists the device at that point. The user removes it in
  the device list and pairs again.
- Opening the vaults is tried up to five times if the connection fails, so
  that a short interruption does not cost the pairing.
- Tests: `pairing_with_a_rolled_back_vault_fails_closed`,
  `the_handed_over_chain_head_is_required`,
  `a_hand_over_the_server_does_not_confirm_is_refused` (each refusal through
  a whole pairing).
