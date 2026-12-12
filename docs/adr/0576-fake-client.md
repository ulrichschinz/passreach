# 0576 — `FakeClient`: deterministic, in memory, behind a feature

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
`05` §2.1: "fakes first: `FakeClient` (sample vault with 200 items of all
types, conflict, pending changes, all status states)", so that UI packages
never wait for the core. The fake must behave like the API documentation
says, including errors, or UI code written against it breaks on the real
client.

## Decision
- `pr_client::fake::FakeClient` implements every API trait in memory. It
  lives in `pr-client` behind the cargo feature `fake`; release builds of
  the apps do not enable it.
- Everything is derived from a seed with SplitMix64; the same seed gives the
  same vault, ids and "random" values (`DEFAULT_SEED` for the standard
  vault). Futures are ready at once (ADR 0571).
- The sample vault: 200 items over all 11 templates (110 logins), every
  field kind, an unknown kind, sections, a valid and a broken `linked`
  field, tags with hierarchy, favourites, archive, trash (one item 29 days
  old), reprompt, TOTP, passkeys (one passkey-only login), attachments,
  password history, app links, a two-entry conflict, pending changes and a
  damaged item. Special logins cover the matching rules on T-03 hosts
  (`www.mail.test`, `login.shop.test`, `:8443`, `http://`, IP, `ts.net`,
  `github.io`, IDN, every match mode) and an equivalent-domain pair.
- Fixed credentials as constants: `PASSWORD`, `PIN`, `INVITE_LINK` (plus an
  expired and a used one), `PAIRING_CODE`, `EMERGENCY_KIT`.
- Switches beyond the API for UI states: `set_trust`, `set_connection`,
  `lock_for`, `advance` (clock: idle lock after the settings' timeout,
  expiry of pending saves, pairings and 30-day trash), `fail_next(error)`.
- Rules the spec leaves open and the fake fixes (to be confirmed by C-07):
  master password at least 12 characters (`MIN_PASSWORD_LEN`); a PIN "word"
  is at least four letters; five failed unlocks give a 30-second pause.

## Consequences
- UI packages can show every screen and every error without a server.
- The fake does no cryptography: its passkeys, exports and TOTP codes are
  stand-ins (ADR 0577) and must never see real data.
