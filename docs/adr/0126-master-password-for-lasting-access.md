# 0126 — The master password guards every action that hands out lasting access

- Status: accepted (spec change SCR-08)
- Date: 2026-12-14
- Work package: second spec job (SCR-08), from F-04 (ADR 0572 amendments)

## Context
`08` §7.1 asked only for an unlocked device to approve a pairing, and `08`
§10.1 did not say what proof sets up a PIN or a passkey. F-04's pre-merge
check found that a PIN session could pair an attacker's device (and with it
hand out URK and ASK) or turn itself into a lasting unlock. The client contract
therefore requires `AccessProof::Password` for `Devices::confirm_pairing`
(accept), `Account::set_pin` and `Account::register_platform_key`, in addition
to the calls that reach G3 secrets (`emergency_kit`, `create_recovery_code`,
`remove_recovery_code`, `rotate_keys`, `Devices::revoke`). F-04 also asked
whether showing the emergency kit is written to the security log.

## Decision
- `protocol.md` §9.4 lists the actions that need the master password in the
  same user action: approving a pairing, setting or changing a PIN,
  registering a platform key or passkey for unlock, showing or exporting the
  emergency kit, creating or removing a recovery code, key rotation, revoking
  a device. Rejecting a pairing and removing a PIN or passkey need no proof.
  Another proof is refused before it is checked; a wrong password counts
  toward the unlock pause. This adopts the contract and is stricter than `08`
  §7.1 before SCR-08.
- Every showing, printing or export of the emergency kit writes a local
  security-log entry `EmergencyKitShown`.

## Reasons
Security first (`docs/02` Z3, G3 secrets): a PIN or passkey protects access
at the running device only; anything that outlasts the session or hands keys
to another device must need what the account itself is protected by. The cost
is small: these actions are rare and normally follow a password unlock.
Logging the kit is consistent with `04` §3.1 ("explicit, audited") for
revealing secrets; the kit holds the ASK.

## Consequences
The F-04 contract already enforces the proofs. Still to do (SCR-08 work list):
`SecurityEventKind::EmergencyKitShown` in the contract and the fake (F-04
owner, before G0, as the contract freezes at G0), C-07 implements it, I-01
text for the log entry.
