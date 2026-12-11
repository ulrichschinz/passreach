# 0107 — Signature length 4635 to 4730 bytes

- Status: accepted (provisional with ADR 0302)
- Date: 2026-12-11
- Work package: F-02

## Context
ADR 0302 states `4635 ≤ len(sig) ≤ 4731` and requires low-S. With `s ≤ (n−1)/2` the
INTEGER `s` never needs a leading zero byte, so the DER part is at most 103 bytes.

## Decision
The CDDL type `signature` is `bstr .size (4635..4730)` (4627 + 8 … 4627 + 103). A 4731-byte
value is rejected at the schema stage; it could only carry a high-S signature, which the
verifier rejects anyway.

## Consequences
Schema and verifier agree; no behaviour changes.
