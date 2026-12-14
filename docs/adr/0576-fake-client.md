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
  the apps do not enable it, `pr-wasm` has no default feature, CI checks
  the release WASM for fake markers (ADR 0575), and `FixedPlatform` (the
  deterministic platform) exists only with `fake` or in tests. Its `Debug`
  shows only a summary, never the master password or item values.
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
  expired and a used one, all in the spec's link format with the sample
  `SERVER_ID`; the fake's "server" decides by the token), `PAIRING_LINK`
  (a simulated existing device that confirms at once), `EMERGENCY_KIT`,
  `RECOVERY_CODE`, `SERVER_URLS`, `SERVER_ID`, `GENESIS_HASH`. An account
  made with `create_account` gets its own random kit key; only the sample
  account exists on the fake "server" for kit and recovery logins.
- `with_clock(platform)` makes a fake read its time from a `Platform`, as
  C-07 does; the contract fixture gives all its fakes one clock and moves
  it with `advance`.
- Fakes in one process share pairing mailboxes, so a fake that starts a
  pairing and a fake without account pair with each other like two devices
  through a server; `simulate_new_device` plays the new device for one
  fake. `seed(Scenario)` prepares the sync states the contract fixture
  needs, and `sample_vault_json` writes the sample vault as neutral data.
- Switches beyond the API for UI states: `set_trust`, `set_connection`,
  `lock_for`, `advance` (clock: idle lock after the settings' timeout,
  expiry of pending saves, pairings and 30-day trash), `fail_next(error)`.
- Rules the spec leaves open and the fake fixes (to be confirmed by C-07):
  master password at least 12 characters (`MIN_PASSWORD_LEN`); five failed unlocks give a 30-second pause;
  confirmation tokens live 120 seconds, at most 64 are kept (a new dialog
  for the same fill replaces older ones), and at most 8 import plans stay
  open (the oldest is dropped). Tests of these numbers are marked
  fake-only and live in `tests/contract/fake.rs`.
- Wrong PINs, also in `confirm_access`, count toward the PIN slot (five
  delete it) and never toward the password pause.


- Amendment 2026-12-14 (F-04 follow-up to SCR-08): the PIN rule is the
  spec's now (`spec/protocol.md` §11.2: at least 8 digits or a passphrase
  of at least 4 words) and part of the contract, so the fake-only "word of
  four letters" is gone; `FakeClient::PIN` is `24681357`. New switch
  `FakeClient::foreign_pairing_decision(link, accept)`: someone else holding
  the link stores a decision (it ignores the mailbox's expiry, having no
  clock). `simulate_new_device` now also accepts the safety number, so the
  existing device's approval completes.

## Consequences
- UI packages can show every screen and every error without a server.
- The fake does no cryptography: its passkeys, exports and TOTP codes are
  stand-ins (ADR 0577) and must never see real data.
