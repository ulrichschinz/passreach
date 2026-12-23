# SCR-15 — The user confirms the devices that stay

- Status: **proposed and implemented** 2026-12-22, from the findings of the
  account review; accepted by the owner with the merge.
- Decision and reasons: ADR 0741.
- Affected: C-03 (`pr-account`), E-01/C-07 (client API and real client), CLI,
  extension, I-01.

## Why
`spec/protocol.md` §5.6 already asked for a list that the user confirms. No
client showed one: a revocation gave the new keys to a helper that the
stolen device had just paired, and a rotation silently removed a new phone
that had been paired after an earlier "revoke only".

## Change
- `spec/protocol.md` §5.6: which devices are left out by default is now a
  rule every client can compute from the chain, instead of "after the device
  was last trusted", which nobody knows. The choice belongs to one state of
  the chain. "Revoke only" also revokes every device that is not confirmed,
  the named one last. The signing device is never suspect. An open rotation is
  resumed only if it keeps exactly the confirmed devices.
- `crates/pr-client/src/api.rs`, `model.rs`, `lib.rs`: new call
  `Devices::stay_preview`; `Devices::revoke` and `Account::rotate_keys` take
  a `StayChoice`; new types `StayPreview`, `StayDevice`, `AddedBy`,
  `StayDoubt`.
- `crates/pr-client/src/error.rs`: new error `DevicesChanged`.
- No wire format, CDDL or vector changes.

## Tests
`crates/pr-account/tests/stay.rs`; `crates/pr-client/tests/real_account_rules.rs`
(helper of a stolen device, revoke only, its interruption, an open rotation
of another device, phone paired later); the contract
suite of the client API; `choosing_the_devices_that_stay` (CLI);
`tests/ext/devices-stay.spec.ts` (extension).
