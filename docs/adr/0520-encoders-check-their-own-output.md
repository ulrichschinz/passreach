# 0520 — Encoders decode their own output

- Status: accepted
- Date: 2026-12-12
- Work package: C-02

## Context
`pr-format` types are plain Rust values with public fields. A caller can
build a value the decoder would refuse (a list over its limit, a field id
twice, an "unknown" entry that holds a value with a typed form, a raw key
that shadows a typed one). Writing such a value would produce bytes that a
peer rejects, or two encodings of the same meaning.

## Decision
Every `Wire::encode` writes the canonical bytes, decodes them again with
the strict decoder of the same structure and requires the same value back.
A decode error becomes `EncodeError::Invalid(reason)`; a different value
becomes `EncodeError::NotCanonical`. The schema writers themselves never
fail; all checking lives in one place (`codec::encode_top`).

## Consequences
- Encode and decode cannot drift apart: the decoder is the only definition
  of validity, and `decode(encode(x)) == x` holds for every `x` that
  encodes. Fuzz targets and property tests use it as an oracle.
- Encoding costs one extra decode. Acceptable for a password manager's
  data sizes; nothing encodes in a hot loop.
- Callers learn *that* a value is invalid with the decoder's reason, not a
  separate list of builder errors.
