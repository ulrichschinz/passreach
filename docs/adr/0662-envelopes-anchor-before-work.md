# 0662 — Envelopes are used only when anchored, checked before any work

- Status: accepted
- Date: 2026-12-14
- Work package: C-03

## Context
ADR 0112 replaces a remembered "highest KDF value" by the chain anchor:
an envelope is used only if its hash is the latest one the chain names.
The order of checks decides what a hostile server can make a client do.

## Decision
- `open_pw_envelope`: account id, then `H(enc(envelope))` against the
  latest anchored hash, then the KDF floor (m ≥ 64 MiB, t ≥ 3, p = 1),
  and only then Argon2id. A weaker, older or foreign envelope is refused
  without running the KDF (`EnvelopeNotAnchored`).
- `open_key_envelope` additionally requires the envelope epoch to be the
  account epoch; `open_recovery_envelope` requires the hash of the latest
  `recovery_set` after the latest `identity_rotate` and no later
  `recovery_revoke` (the state clears it on both).
- Every sealed value is opened with its structure's bound
  (`limits::SEALED_KEY`, `IDENTITY_KEYS`, `REKEY_GRANT`).
- `check_create_account` requires epoch 0 for the genesis key envelope
  (the account epoch before the first rotation).

## Consequences
A KDF downgrade needs a chain entry signed by an active device. The kit
login runs Argon2id only after the chain from the kit's genesis hash has
verified.
