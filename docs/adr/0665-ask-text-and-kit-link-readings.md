# 0665 — Readings for the ASK text and the kit link

- Status: accepted
- Date: 2026-12-14
- Work package: C-03

## Context
`protocol.md` §9.3 fixes the printed ASK (13 groups of 4, upper case) and
the kit link. People type the ASK from paper; the spec vector `lowercase`
is invalid as *printed text*. The URL rule of `validate.py` allows ports up
to 99 999.

## Decision
- `AccountSecretKey::from_text` and `from_compact` are strict (spec
  vectors). `from_typed` is for what a person typed: it ignores spaces and
  `-` and accepts lower case, but still needs 52 characters and the 4
  check bits, so a typo is caught 15 times in 16 and a different key never
  passes as the same one (simple use over strictness, no security loss).
- Kit link: strict order and canonical percent-encoding, as in
  `validate.py`; ports must be 1–65 535 (stricter than the reference regex;
  no spec vector has a larger port).
- Only the kit link is implemented here; pairing and invitation links are
  C-07's.

## Consequences
The kit's QR payload is `EmergencyKit::link()`; rendering the QR image and
the printable page is the client's.
