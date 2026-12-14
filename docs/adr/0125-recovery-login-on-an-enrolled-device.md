# 0125 — Recovery login on a device that is already in the account

- Status: accepted (spec change SCR-08)
- Date: 2026-12-14
- Work package: second spec job (SCR-08), question from F-04 (ADR 0570)

## Context
The client contract lets a locked device with an account start a recovery
login (main case: the password is forgotten on one's own device). F-04 asked
whether that device keeps its `device_id` or gets a new one through
`device_add_recovery` (`protocol.md` §4.4).

## Decision
- The device **keeps its `device_id`** if it is still active in the verified
  chain and its local `DeviceKeys` open under the URK that the recovery
  envelope yields. It then holds everything a normal unlock gives: it logs in
  with its own `DK_sig` and sets the new password envelope with
  `PUT /v1/account/envelope`. It needs no enroll token and writes only the
  `pw_envelope_hash` entry of that password change, signed with its own
  `DK_sig` (`EnvelopeUpdateRequest` key 3), as any password change does.
- Otherwise (revoked or excluded, or the device keys do not open, for example
  after a rotation the device missed) it enrols as a **new device**: identity
  login and `device_add_recovery` with a new `device_id`. It then revokes its
  old id with a `device_revoke` signed by the new one **only if the old id is
  still active** at the chain head; an id that is already revoked or excluded
  is left as it is, because `device_revoke` names only an active device
  (§5.3 rule 4). A device id is never re-added.
- Local data stays usable throughout; the outbox is re-sealed under the keys
  the device ends up with.

## Reasons
Security: the same secret (the recovery code) is needed either way, and
keeping the id adds no entry beyond the password change's own
`pw_envelope_hash`, and nothing that a revoked device could abuse (its
`DK_sig` signs nothing, §5.3 rule 1); the
identity path stays closed without the recovery code (ADR 0118). Data
preservation: the device keeps its outbox, history and conflict state.
Simplicity: no second device entry for one physical device, so the device list
and the next rotation's `remaining` stay correct.

## Consequences
C-07 implements both branches; C-03 checks that a kept id is active at the
chain head before it uses the local keys. No vector changes.
