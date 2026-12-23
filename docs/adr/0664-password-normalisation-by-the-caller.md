# 0664 — Password normalisation (NFKC) is the caller's

- Status: superseded by ADR 0743
- Date: 2026-12-14
- Work package: C-03

## Context
`protocol.md` §4.1 hashes `UTF-8(NFKC(password))`, untrimmed. No NFKC
implementation is in the workspace; adding one (`unicode-normalization` or
ICU) needs supply-chain entries outside this package's ownership.

## Decision
`Password::from_nfkc(String)` takes text the caller has normalised; this
crate does not normalise and does not trim. The browser has
`String.prototype.normalize("NFKC")`; native clients need a normaliser.

## Consequences
Security unchanged as long as every client normalises the same way; a
client that forgets it locks out users with non-ASCII passwords on other
devices (no security loss). Open question: who adds the native normaliser
(C-07 or a shared crate) with its cargo-vet entry.
