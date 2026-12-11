# 0108 — Labels added by the specification draft

- Status: accepted
- Date: 2026-12-11
- Work package: F-02

## Context
`08` §9 is the original label register. Writing the structures needed further domain
separation, and three Phase-4 signatures need labels now so that the register is stable.

## Decision
Added to `spec/labels.md` (origin "F-02"):
`device-keys` (local seal of device private keys), `prf-unlock` (passkey PRF slot),
`kit-check` (ASK check bits, ADR 0104), `member-log`, `vault-grant`, `contact-card`
(Phase 4, provisional). The draft label `attachment` is dropped: attachments use
`aead_seal` with their own AAD (ADR 0110), which needs no extra derivation.
`08` §7.3's `server-response` is registered with its prefix. CI checks uniqueness,
prefix-freedom and that every `passreach/v1/...` string in `spec/` is registered.

## Consequences
Each label has one primitive and one purpose. New labels still need a register row first.
