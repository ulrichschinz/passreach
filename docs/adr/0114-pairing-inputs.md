# 0114 — Pairing MAC input includes the device id; hand-over names the existing device

- Status: accepted
- Date: 2026-12-11
- Work package: F-02

## Context
`08` §7.1 MACs "keys ‖ name ‖ platform" and leaves the new device's `device_id` out,
although the existing device writes it into `device_add`. The hand-over is
`{kem_ct, sealed_payload}` without saying which existing device sealed it, which the
transcript and the new device's checks need.

## Decision
- `PairingMacInput = [suite, "pairing-mac", device_id, dk_sig_pub, dk_kem_pub, name,
  platform]`: the device id is MACed, so the server cannot swap it.
- `SasInput` is a closed CBOR structure (ADR 0102) of `ps`, both new-device keys,
  genesis hash and account id.
- `PairingHandover = {existing_device_id, kem_ct, sealed}`; `existing_device_id` is part
  of `PairingTranscript` and of `PairingPayload`, and the new device checks that it is an
  active device in the chain it verifies.

## Consequences
A server cannot attribute the new device's keys to another id or the hand-over to
another existing device without failing the MAC or the AEAD.
