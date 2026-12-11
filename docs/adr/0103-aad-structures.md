# 0103 — Every AAD is a closed structure with its own struct type

- Status: accepted (provisional with ADR 0305)
- Date: 2026-12-11
- Work package: F-02

## Context
ADR 0305 (F-03e) requires: every AAD starts with `[suite_id, struct_type]`; the two seals
of a record get distinct struct types; the envelope AAD excludes `commit`, `nonce`, `ct`.
`08` §3.2 gives the key-envelope AAD as `[account_id, epoch]`, §7.1 uses "Transkript-Hash"
as AAD, and `03` §3.2 lists `commit_tag` inside the header.

## Decision
- AADs are: `RecordKeyAad` (`"record-key"`), `RecordBodyAad` (`"record-body"`),
  `PwEnvelopeHeader`, `KeyEnvelopeHeader`, `RecoveryEnvelopeHeader`, `PairingTranscript`,
  `LocalSealedHeader`, `PinSlotHeader`, `PrfSlotHeader`, `AttachmentChunkAad`.
- An envelope's AAD is the envelope **without** its sealed triple. Its hash in the
  account chain covers the **whole** envelope including the triple.
- The pairing hand-over uses the **encoding of `PairingTranscript`** as AAD, not its hash:
  `aead_seal` already hashes the AAD (`h_aad`), and a raw hash would not start with
  `[suite, struct_type]`.
- `Commit` carries `suite` (0 in the draft), not the literal 1 of `08` §4.1.

## Consequences
A sealed value can never be accepted in another role. AAD encodings have test vectors
like any other structure.
