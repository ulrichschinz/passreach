# 0543 — AAD of `aead_seal`: at most 64 KiB, registered `[suite, struct_type]` prefix

- Status: accepted
- Date: 2026-12-12
- Work package: C-01

## Context
ADR 0305 item 10 asks for "a fixed AAD length cap in the spec, checked
before hashing, same single error", and item 8 states that every AAD is a
closed structure beginning with `[suite_id, struct_type]`;
`spec/protocol.md` §3.2 lists the AAD structures of suite 0. The spec has
no number for the cap, and nothing checks the prefix rule.

## Decision
- `MAX_AAD_LEN` = 64 KiB. The largest AAD of suite 0 is a header of a few
  hundred bytes (`PairingTranscript`, `PwEnvelopeHeader`). `aead_seal`
  returns `InvalidInput` above the cap; `aead_open` returns `Decrypt`
  before hashing.
- `aead_seal` accepts only an AAD whose CBOR prefix is an array of at least
  two elements, `suite` = `SUITE_ID`, and a `struct_type` from
  `AAD_STRUCT_TYPES` (`record-key`, `record-body`, `pw-envelope`,
  `key-envelope`, `recovery-envelope`, `pairing-transcript`, `local-sealed`,
  `pin-slot`, `prf-slot`, `attachment-chunk`); otherwise `InvalidInput`.
  Only the prefix is checked; the encoding of the rest is `pr-format`'s.
- `aead_open` does not check the prefix: the spec's step list stays as it
  is, and a foreign AAD fails the commitment anyway.

## Consequences
A new AAD structure needs an entry in `AAD_STRUCT_TYPES` in the same
change as its CDDL rule. The cap should be written into `spec/protocol.md`
§3.2 with the next SCR (listed in the C-01 report). The F-03e spike vectors
with arbitrary AADs still run through the hazmat entry points (ADR 0541).
