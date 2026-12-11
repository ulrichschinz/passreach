# 0117 — Attributable placeholder signatures in the draft vectors

- Status: accepted (until real crypto vectors replace them)
- Date: 2026-12-11
- Work package: F-02

## Context
Draft vectors use placeholder bytes for signatures, so the validator could not test who
signed a chain entry (current IK, excluded devices, genesis signer).

## Decision
Chain-entry signatures in `spec/vectors/` are mock signatures
`SHAKE256("passreach-mock-sig" ‖ 0x00 ‖ H(pub) ‖ label ‖ 0x00 ‖ msg, 4729 bytes)`.
`validate.py` recomputes them to check the signer rules of `protocol.md` §5.3 on full
chains (pages starting at genesis) and on self-contained entries (genesis,
`identity_rotate` new-IK signature). They are marked `"crypto": "placeholder"`. They are
not a signature scheme; implementations must verify real signatures and get real vectors
when F-03b's vectors are adopted.

## Consequences
Signer-rule violations have planted-fault vectors now; vectors must be regenerated when real
signatures arrive.
