# 0743 — `pr-account` normalises the master password

- Status: accepted (replaces ADR 0664)
- Date: 2026-12-22
- Work package: C-03 (account review, finding M5)

## Context
`spec/protocol.md` §4.1 asks for NFKC. ADR 0664 left that to the caller, and
no caller did it: a password with "ü" typed on a system that decomposes it
did not open an account created on one that composes it.

## Decision
`pr_account::Password::new` normalises, and there is no other way to make a
`Password`. The browser's separate KDF worker gets the normalised bytes too.
The crate is `unicode-normalization` (MIT or Apache-2.0, tables
Unicode-3.0, `no_std`; one dependency, `tinyvec`), pinned like the others.

## Consequences
- The derivation changes for passwords that are not NFKC already. There are
  no real accounts yet, so there is no migration; a test account with such a
  password has to be made again.
- NFKC is stable for assigned characters, so a later Unicode version does not
  change an existing password. A password with a character that was assigned
  later could change; nobody types one.
- Vectors `text/MasterPasswordNfkc`.
- The export password (`pr-import`) is not covered.
