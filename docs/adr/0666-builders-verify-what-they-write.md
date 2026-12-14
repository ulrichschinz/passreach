# 0666 — Builders verify what they write; rotation and grant readings

- Status: accepted
- Date: 2026-12-14
- Work package: C-03

## Context
The client writes chain entries (account creation, devices, password and
recovery changes, rotation). An entry the server or another device would
refuse must never leave the device.

## Decision
- Every builder signs, then runs the receiver's checks (`extend` and the
  request checks) and returns the entry or request with the grown state.
- `prepare_rekey` builds the atomic request (§8.1): `rotation_begin`,
  `identity_rotate` signed by the device, the current IK and the new IK,
  new URK, new ASK (refused if equal to the old one), new IK, envelopes,
  `k_auth`, grants sealed with `seal_to_bounded(limits::REKEY_GRANT)`.
- `accept_rekey_grant` checks the three conditions of §8.2 and opens with
  `open_from_bounded(limits::REKEY_GRANT)` (SCR-08). Stricter than the
  text: the receiving device must be **active** in the verified chain (an
  excluded device has no grant to accept).
- `suggested_remaining` leaves out every device added after the earlier of
  "last trusted" of the removed device and the first revoke-only since
  the last rotation (§5.6).
- Recovery on an enrolled device (ADR 0125): `recovery_path` keeps the id
  only if it is active at the verified head and its keys open; otherwise
  enrol and revoke the old id only if it is still active.

## Consequences
The write-ahead record (`RekeyPending`), the kit confirmation, local
device-key storage and the server calls are C-07's; re-encryption of the
vaults is pr-vault's.
