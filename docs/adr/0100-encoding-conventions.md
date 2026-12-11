# 0100 — Encoding conventions of the v1 draft

- Status: accepted
- Date: 2026-12-11
- Work package: F-02

## Context
`08` §1 fixes deterministic CBOR, closed outer and open inner schemas, and says "every
outer structure begins with `[suite_id, struct_type]`". It does not say whether a
structure is an array or a map, how `struct_type` is written, or what an API body looks
like.

## Decision
- Outer structures (signed, hashed, used as AAD, or plaintext of a seal) are **CBOR
  arrays** `[suite, "struct-type", ...]`; `struct_type` is a short ASCII text string,
  unique across the spec. Positional arrays make a closed schema trivially closed.
- Payloads that may grow inside a closed structure (chain payloads, `DeviceCert`) and all
  API bodies are **maps with small unsigned integer keys**; unknown keys are rejected.
- Inner item content (`ItemBody` and its elements) is a map with integer keys and an
  **open** schema (`* uint => any`), preserved byte for byte.
- Maps keyed by 16-byte ids (`vault_heads`) sort keys bytewise on their encoding.
- `suite = 0` in every structure until release 1.0 (`08` §1); a vector with suite 1 is
  invalid. The validator (`spec/tools/validate.py`) checks determinism itself (shortest
  form, sorted unique keys, no floats, no indefinite lengths, only tag 24, no trailing
  bytes) because CDDL cannot express it.

## Consequences
One decoder pattern for outer structures; API maps can gain optional keys only through a
spec change (closed schema). Text keys are never used, which keeps encodings small.
