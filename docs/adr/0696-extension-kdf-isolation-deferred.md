# 0696 — Extension KDF isolation (H-4 part 2, item a): not done in H4B

- Status: proposed (open)
- Date: 2026-12-14
- Work package: H-4 part 2 (H4B), item (a)

## Context
The extension still runs Argon2id inside the long-lived core WASM instance
(feature `dev-inproc-kdf`), against ADR 0304/0544, which ask for a fresh,
then discarded instance per derivation (`crates/pr-crypto/kdf-wasm` with
`kdf-host.mjs`; Chromium in the service worker, Firefox in a dedicated
worker started by the event page).

## Decision
H4B delivered items (b) and (c) (ADR 0694, 0695) within its time box. Item
(a) is **not** implemented; `dev-inproc-kdf` remains in the extension build.
It stays a blocker for using the extension as a primary password manager
and is carried over to the next round unchanged.

## Consequences
Until (a) lands, the master-password derivation leaves its memory in the
long-lived core instance; the risk described in ADR 0304/0544 stays open.
