# 0113 — Rotation: excluded devices, current identity key, order, mandatory new ASK

- Status: accepted (provisional with ADR 0303/0111)
- Date: 2026-12-11
- Work package: F-02 (security critique, Majors 1, 2, 5, 7)

## Context
The F-02 critique found: (1) a device left off `rotation_begin.remaining` could keep
signing, so a device forged between revocation and rotation would survive it (Z3);
(2) "the IK_sig" that signs `device_add_recovery` and the "old IK" of `identity_rotate`
were not defined after a rotation; (5) after a rotation with an unchanged ASK, a server
could serve an emergency-kit device a chain prefix ending before `identity_rotate`, whose
old envelopes still open, so new data would be written under keys a revoked device knows;
(7) a rotation grant could be replayed.

## Decision
- **Exclusion:** from the `rotation_begin` entry on, every device of the chain that is not
  in `remaining` counts as revoked. Its `DK_sig` signs nothing any more: no chain entry of
  any type and no commit. Its commits remain valid only up to the vault heads of the
  `rotation_begin` seq (recorded by the client like a `device_revoke`).
- **Current IK_sig:** the `IK_sig_pub` of the latest earlier `identity_rotate`, or of
  genesis if there is none. It signs `device_add_recovery` and the "old IK" slot of
  `identity_rotate`.
- **Order and epochs:** `rotation_begin(e)` requires no open rotation and
  `e = account epoch + 1`; its signer must be in `remaining`; `identity_rotate` must carry
  epoch `e` and follow `rotation_begin(e)`; `rotation_end(e)` follows it. The account epoch
  is the epoch of the latest `identity_rotate` (0 before). Vault epochs are separate: each
  vault's `VK` epoch counts per vault, starting at 0.
- **New ASK is mandatory on every rotation**, and the client checks `ASK_new ≠ ASK_old`.
  An old-prefix chain then has envelopes that the new ASK cannot open, and envelopes that
  open are anchored after `identity_rotate`. The UI demands a new emergency kit and tells
  the user to destroy the old one.
- **Grant replay:** a device accepts a `RekeyGrant` only if its `epoch` is that of the
  latest `identity_rotate` of its verified chain and higher than its current account epoch.

## Consequences
Every rotation requires a new kit (more user effort; security first). The validator checks
these signer rules on full chains with placeholder signatures (ADR 0117).
