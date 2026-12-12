# 0118 — Atomic rekey, revocation by rotation, recovery-code gate

- Status: accepted (provisional with ADR 0303/0116)
- Date: 2026-12-12
- Work package: F-02 (security critique round 2, Majors 1 and 2)

## Context
Round 2 of the F-02 critique found two holes opened by ADR 0113 and 0116:
1. `POST /v1/auth/identity` needed only a signature by the current `IK_sig`. Every device
   of the current URK generation holds it, including a revoked device not yet rotated
   out. In the default flow (`device_revoke`, then `rotation_begin`) such a device could
   enrol a helper through the honest server, the helper could land in `remaining`, receive
   `URK_new`/`ASK_new` and defeat the rotation (BW02, Z3).
2. ADR 0113 forbade adding devices between `rotation_begin` and `identity_rotate`. If all
   listed devices were lost in that window, kit login and recovery failed forever.

## Decision
- **Recovery-code gate.** `recovery_auth = HKDF(recovery_code, "passreach/v1/recovery-auth")`
  is sent with `PUT /v1/account/recovery`; the server stores `HMAC(pepper, recovery_auth)`.
  `POST /v1/auth/identity` issues an enroll token only while a valid recovery envelope
  exists, the verifier matches (constant time) and the `IK_sig` signature (label
  `passreach/v1/recovery-login`, own label) verifies. Without a recovery code the identity
  path is closed; kit login and pairing remain. Devices never store the code.
- **Revocation by rotation.** When a rotation follows a revocation, `rotation_begin` is the
  revocation: the assistant writes no separate `device_revoke`, shows all active devices,
  and lists in `remaining` only devices the user confirms. "Revoke only" stays possible,
  and the spec and threat model say plainly that it does not stop a device that knows the
  URK.
- **Atomic rekey.** `PUT /v1/account/rekey` carries `rotation_begin`, `identity_rotate` (the
  very next entry, same signer and epoch), both envelopes, the new `k_auth` and one grant
  per remaining device except the signer. The server appends both entries together or
  nothing; a chain whose head is a `rotation_begin` is invalid. `rotation_end` follows
  after re-encryption; adding devices in between is allowed again. This supersedes the
  "no enrolment during an open rotation" clause of ADR 0113; the rest of 0113 stands.
- The label of the identity login is `recovery-login`, not `auth-identity`: the latter
  would have the registered label `auth` as a prefix (label rule 2).

## Consequences
No window exists in which a rotation is half done. Recovery needs the code and is not
weakened by a revoked device's identity key. Validator rules `rekey-atomic`,
`rekey-grants` and the stricter `chain-rotation-order` have planted-fault vectors.
