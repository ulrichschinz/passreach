# 0111 — Authenticated rotation and recovery grants; `seal_to` info

- Status: accepted (provisional with ADR 0303); amended 2026-12-12 (see the note at the end)
- Date: 2026-12-11
- Work package: F-02

## Context
ADR 0303 (F-03c) uses HPKE Base: anyone who knows `DK_kem_pub` can seal to a device. The
F-03c critique found that the rotation grant `(URK_new, ASK_new)` of `08` §4.8 and
`GET /v1/account/grants` are therefore unauthenticated, that the MLKEM1024-P384 combiner
does not bind the full public key, and that ChaCha20-Poly1305 is not key-committing.
`08` registers `seal/recovery` but never defines its use.

## Decision
- **Rotation grant:** a device accepts `URK_new` only if it opens the key envelope whose
  hash is in the `identity_rotate` entry (signed by a valid `DK_sig` and both `IK_sig`),
  and accepts `ASK_new` only if it equals the ASK inside that envelope. For that,
  `IdentityKeys` carries the ASK. `RekeyGrant.epoch` must equal the entry's epoch.
  The alternative (an extra `DK_sig` signature over each grant) is not used: the chain
  already authenticates the envelope.
- **`seal_to` info** is `SealInfo = [suite, "seal-info", label, H(recipient kem_pub),
  scope, epoch]`: the full 32-byte hash of the 1665-byte public key, and only fields that
  the grant's authentication covers (rekey: account and epoch from `identity_rotate`,
  recipient key from the chain; vault-key: fields of the signed `VaultKeyGrant`).
- **Recovery:** `seal/recovery` is used symmetrically, as HKDF info for the key derived
  from the 256-bit recovery code; no `seal_to`. The envelope hash is in the
  `recovery_set` entry; the URK it yields must open the current key envelope.

## Consequences
A malicious server cannot plant a URK or ASK through a forged grant. Keeping ASK in the
key envelope does not lower security: whoever has the URK can already decrypt everything.
Key-envelope ciphertext grows by 34 bytes.

## Amendment 2026-12-12 (F-03c critique round 2, applied with SCR-03)
"`RekeyGrant.epoch` must equal the entry's epoch" is not enough: a server could re-serve an
older, genuine grant together with the chain, and the device would roll back to an
earlier URK generation. A device accepts a rotation grant only if its epoch is the epoch
of the **latest** `identity_rotate` in the device's verified chain **and higher than the
device's current account epoch** (replay protection), in addition to the checks above.
Otherwise the grant is discarded (`GrantRejected`). `spec/protocol.md` §8.2 rule 1,
`spec/api.md` (`GET /v1/account/grants`) and `spec/errors.md` (`GrantRejected`) state the
same; `docs/08` §4.8 already says it. The text above is kept as written on 2026-12-11.
