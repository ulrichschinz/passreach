# 0501 — Strict CBOR and closed schemas inside the mock until pr-format

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
API bodies are deterministic CBOR with closed schemas (`protocol.md` §2.1, §2.2).
`pr-format` (C-02) will own the codec, but does not exist yet; the CBOR spike
(ADR 0306) is still in critique. The mock must reject exactly what a server
rejects, and the contract tests must check every response body.

## Decision
- The mock crate carries a minimal codec (`cbor.rs`, about 450 lines with tests, no
  dependency): a `Value` tree, a decoder that enforces all eight rules of
  §2.1 (shortest form, no indefinite lengths, no floats or other simple values,
  only tag 24 with a recursively checked embedded item, ascending uint or
  16-byte id keys never mixed and at most 1024 ids, no trailing bytes, UTF-8,
  depth ≤ 32 with tag 24 counting one level) and a deterministic encoder.
  Embedded (tag 24) bytes are kept as received, so hashes and re-encodings are
  exact. `minicbor` was not used: its decoder is not strict on these rules and
  we would have wrapped it anyway.
- `schema.rs` transcribes the CDDL of every API body and the structures inside
  them (chain entries by type, commits, records, envelopes) into a small type
  language with closed maps, tuples, ranges and lists. Arrays whose bound is an
  advertised limit are marked, so that exceeding them is `TooLarge`, not
  `BadRequest`.
- The contract tests reuse both modules to decode and check responses.
- Both are explicitly temporary: when `pr-format` lands, the mock and the tests
  switch to it and these modules are deleted.

## Consequences
All 112 encoding and schema invalid vectors of the 19 request structures are
rejected by the mock (contract test `vectors::…`). Two transcriptions of the
CDDL now exist (validator, mock) until C-02 — a CDDL change must touch both;
the vector test catches drift in the request direction only.

## Amendment 2026-12-14 — SCR-08
`PairingConfirm` is transcribed; `PairingStatusResponse` key 3 is optional
(absent, never `null`); `DeviceGrant`, `StoredGrant` and the grants of
`RekeyRequest` use `sealed-rekey-grant` (ct 116 … 120). The replay now covers
the 120 encoding and schema invalid vectors of 20 request structures, and
`vectors::schemas_agree_with_the_scr08_vectors` checks the response direction
for the structures SCR-08 changed (valid vectors match, `cddl` ones do not).
