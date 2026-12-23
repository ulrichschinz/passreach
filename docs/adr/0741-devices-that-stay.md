# 0741 — The user confirms the devices that stay

- Status: accepted
- Date: 2026-12-22
- Work package: C-03, C-07, E-03, L-01 (account review, findings B3, M7, M8;
  SCR-15)

## Context
Before a revocation or rotation no client showed which devices would stay.
The default rule, "left out if added after the first revoke-only", kept the
helper of a stolen device and removed a phone that the owner had paired
himself. "Revoke only" was presented as sufficient, and the CLI's `--yes`
chose it.

## Decision
1. **Default.** Suspect devices are the one being removed and every device
   revoked since the last rotation. Left out are: devices added by a suspect
   one, directly or through others; and kit or recovery logins after the
   first suspect device joined, because that entry does not show who wrote
   it. Everything else stays. The device that signs always stays and is
   never suspect, however it joined: it is in the user's hand, so the devices
   it paired stay too.
2. **Explicit choice.** The client API gives the list with date and origin of
   each device and takes back the list the user confirmed, with the chain
   position it was made from. If a device was added or removed meanwhile, the
   call changes nothing and fails with `DevicesChanged`.
3. **"Revoke only"** revokes every unconfirmed device as well. Its text says
   that the keys stay the same and that it does not stop anyone who has them.
   The named device is revoked last, so after an interruption it is still in
   the list and the call can be repeated.
4. CLI: `--yes` takes the rotation and the default list. The weak variant
   needs `--revoke-only`; `--keep` and `--drop` change the list.
5. **Open rotation.** Its list is fixed. `rotate_keys` resumes it only if it
   keeps exactly the confirmed devices and none of the others got the new
   keys; otherwise it fails with `InvalidState`. A revocation follows the same
   rule. The CLI refuses `--keep` and `--drop` then.

## Consequences
- An owner who signed in with the kit on another device, after pairing the
  one he now removes, has to tick that device. The list says why.
- Date and name of a device come from the entry its adder signed; a stolen
  device can invent both. The adder itself cannot be invented.
- To remove a device that an open rotation keeps, the user finishes that
  rotation first and then revokes the device, which rotates once more.
