# 0696 — Extension KDF isolation (H-4 part 2, item a): not done in H4B

- Status: resolved (feature hour, branch `f-ext-core`, 2026-12-14)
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

## Resolution (2026-12-14, branch `f-ext-core`)
Item (a) is implemented. `pr-account` takes the password as a
`PasswordKey`: `Password` (in-process Argon2id, native targets only) or
`DerivedPassword` (an output computed elsewhere, bound to one salt and one
parameter set; any mismatch fails closed with `KdfMismatch`). `pr-client`
asks `Platform::password_kdf` first and runs Argon2id in-process only off
wasm32; on wasm32 without an external KDF it refuses. `pr-wasm` forwards to
an optional `kdf` callback of its slot object. The extension
(`src/background/kdf.ts`) implements it with `kdf-host.mjs`: a fresh
`pr-crypto-kdf-wasm` instance per derivation, in the Chromium service worker,
or in a dedicated worker started from the Firefox event page and terminated
afterwards. The feature `dev-inproc-kdf` is removed; `just
crypto-feature-gate` checks every feature set of `pr-wasm`. Verified:
Playwright `real.spec.ts` on ext-chromium (create, kit login, unlock, unlock
after restart). Not yet verified: Firefox.
