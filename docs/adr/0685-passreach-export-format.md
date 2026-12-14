# 0685 — Encrypted PassReach export: format decision (not built)

- Status: proposed
- Date: 2026-12-14
- Work package: H-2

## Context
H-2 asks for an encrypted full export and re-import as the owner's backup
independent of the server: `age` or an own format sealed with pr-crypto
per `08`.

## Decision (proposed)
Use the own format **PRX1** that `spec/labels.md` already reserves
(`passreach/v1/export`, HKDF info, 08 §9) instead of adding `age`: no new
crypto dependency and the same primitives as the vault (Argon2id with
`KdfParams` bounds, `aead_seal` with commitment). Sketch: header
`["PRX1", suite, KdfParams, salt]` as CBOR; key = HKDF(argon2id(password,
salt), info `passreach/v1/export`); body = `aead_seal` of the padded CBOR
item list with the header as AAD.

## Why it is not built in this round
`aead_seal` accepts only AAD of a registered struct type
(`AAD_STRUCT_TYPES`); reusing `local-sealed` would break domain
separation. Adding an `export` struct type changes `spec/` and pr-crypto
(crypto gates), both outside this round's time box. The export and
`passreach export --out` / `import --passreach` remain open.
