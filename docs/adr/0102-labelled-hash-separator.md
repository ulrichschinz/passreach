# 0102 — Labelled hashes use `label ‖ 0x00 ‖ data`

- Status: accepted
- Date: 2026-12-11
- Work package: F-02

## Context
`08` writes labelled hashes as `H("passreach/v1/pairing-id" ‖ ps)` and
`H("passreach/v1/sas" ‖ ps ‖ ...)`, i.e. without a separator, while signatures
(`label ‖ 0x00 ‖ msg`, `08` §2) and the AEAD (ADR 0305) use `0x00` after the label.
Without a separator, a label that is a prefix of another label could collide; the label
register forbids that, but the rule should not depend on it.

## Decision
Every labelled hash in suite 0 is `H(label ‖ 0x00 ‖ data)`. Where several values are
hashed, `data` is the deterministic CBOR encoding of a closed structure that starts with
`[suite, struct_type]` (`SasInput`) or a single fixed-length value (`pairing-id`, the ASK
check bits). Labels are printable ASCII without `0x00`, so `(label, data)` is injective.

## Consequences
`pairing_id = H("passreach/v1/pairing-id" ‖ 0x00 ‖ ps)[0..16]` deviates from the
literal text of `08` §7.1 by one byte. All hashing follows one rule.
