# 0109 — Passkey PRF unlock slot

- Status: accepted (provisional until F-03g/F-03i)
- Date: 2026-12-11
- Work package: F-02

## Context
`08` §10.1 says "PRF output wraps the URK in `storage.local`" with the server host as RP
ID. The bytes are not defined; ADR 0305's AAD rule must hold.

## Decision
`PrfSlot = [suite, "prf-slot", account_id, rp_id, credential_id, prf_input, sealed_urk]`.
`prf_input` is 32 random bytes per slot, passed as the PRF `eval.first` input.
`K_prf = HKDF-SHA-512(ikm = PRF output (32 bytes), salt = empty,
info = "passreach/v1/prf-unlock", L = 32)`; `sealed_urk = aead_seal(K_prf,
aad = PrfSlotHeader, URK)`. The 14-day password re-entry is local policy (last password
unlock time in the local store), not part of the slot. A dedicated structure replaces the
earlier generic `LocalSealed` purpose `prf-unlock`.

## Consequences
The slot binds account, RP and credential; moving it to another account or credential
fails to open.
