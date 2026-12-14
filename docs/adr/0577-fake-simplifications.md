# 0577 — What the fake simplifies

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
The real behaviour of matching, templates, TOTP, passkeys, import and export
belongs to later packages (C-08, C-09, C-10, C-11, `pr-vault`). The fake
needs enough of each to make the UI honest, without duplicating them.

## Decision
- **Matching** follows `08` §6 and SCR-02 rules 1, 2 and 5 with a built-in
  list of 13 public suffixes (including the private entries `github.io` and
  `ts.net`) instead of the Public Suffix List; unknown TLDs use the default
  rule. `prefix` compares the page address of the `Site`; the `regex` mode
  never matches in the fake (no regex engine). Apps match by package and
  certificate digest.
- **Fill confirmations** are computed per fill: the item's level (related,
  unrelated, insecure scheme), payment data off a hit, a plain-http frame
  or top page, a frame of another origin than the top page, a cross-site
  form target and an http target from an https page. All are returned at
  once; tokens are random, kept in memory, bound to item, frame, top
  origin, form target, mode, requested kinds, warning kind and both texts,
  used up by the next fill that carries them and dropped on lock. Answers
  confirmed by the coordinator: an `https` page for an `http` item is
  unrelated (`OtherScheme`, no insecure warning since the page is
  secure); a cross-site form target on plain `http` asks both
  `CrossSiteFormAction` and `InsecureScheme`.
- **Pairing** between two fakes runs through process-wide mailboxes. A
  late "no" from the new device is published to the existing device as
  `PairingRejected` at once; the existing fake keeps the device (round 3:
  the keys were already handed over, ADR 0570). *Superseded 2026-12-14
  (SCR-08, ADR 0124):* the mailbox holds the new device's decision; the
  existing fake's approval waits for it and hands over only on "yes".
  The fake's MAC is right by construction, so a forged or wrong MAC is not
  modelled (T-01/T-03 test it). A rejection on the existing device ends
  the new fake's wait at once with `PairingExpired`, where the real client
  sees the mailbox expire. A recovery login on a locked fake keeps its id
  unless the server revoked it or it missed a rotation (counted per
  account, synced at each unlock), ADR 0125.
- **Templates** are the 11 of `spec/protocol.md` §7.1, in code, with
  English default labels; the real client reads `pr-vault/templates/*.toml`.
  Localised labels are the UI's job (I-01 keys), not the core's.
- **TOTP** codes are deterministic in secret and time step but not RFC 6238;
  `parse_setup` checks the `otpauth://totp/` form.
- **Passkeys** check the origin rules (https, RP id = host or registrable
  parent, never a public suffix) and return placeholder keys and signatures
  with counter 0.
- **Import** plans CSV files (browser, Bitwarden, LastPass) and its own
  encrypted format; other formats return `Unsupported` after the password
  check. Duplicates are items with the same template, name, user name and
  addresses. **Export** writes plain CSV/JSON, a minimal CXF-like JSON, and
  for the encrypted format a scrambled stand-in (`PRX1-FAKE`, NOT
  encryption: a SplitMix64 keystream from the password) that only exists so
  exports and the reanchor safety export can be read back with the right
  password and fail with a wrong one.
- **Health**: "weak" is a length and character-class rule; "old" uses the
  item's modification time.
- **Diagnostics** decide by host name (`timeout.*`, `tls-expired.*`, …, see
  the rustdoc), so the connection screens can be shown.
- **Sync** marks the outbox as pushed; it pulls nothing.

- **Server answers** (amendment 2026-12-13, SCR-03): `FakeServer` stands
  in for the server where its answers decide what an API call returns.
  Fakes built with the same `FakeServer` share it (the contract fixture
  does so); a fake built alone has its own. `ServerCondition` switches it:
  dropped session tokens (`401`, or `429` behind a busy source; the fake
  authenticates again and reports nothing), a busy source alone (never
  affects a valid token), withheld commits or chain entries (`CommitGap`,
  `ChainGap`; a new device's kit login gets `GenesisMismatch`),
  `SnapshotRequired` with a higher or an equal snapshot head, a restore
  behind the client or into its snapshot gap, and a lost or racing
  response to `POST /v1/accounts` or an Enroll append. The fake measures
  "the last pull that reached the head" by its last successful sync; a
  snapshot load only marks that a gap exists. Invitations are consumed per
  server: the request is identified by a process-wide counter, standing in
  for the hash of a request with fresh keys. Enroll tokens are spent with
  the append; the own-entry search compares device ids. The re-append
  after a not-applied Enroll append is unreachable in the fake (its
  appends always apply); the mutant that drops it is equivalent.
- **Server answers, fix round 3** (amendment 2026-12-13, critique round
  3): the fake's server state decides more of what a call returns, so the
  contract tests can fail against a faulty fake. A session token carries
  the server's token epoch; a request with an old one is refused (`401`,
  or `429` behind a busy source) and the client authenticates again once,
  so a fake that skipped that step would report `SessionExpired` or
  `RateLimited`. `POST /v1/accounts` loses its response inside the server
  (`None`), and the client repeats the identical request. The server keeps
  the Enroll entries as a list; a kit or recovery login builds its device
  list from the sample account's devices plus those entries, so a device
  appended twice would show twice. A new device enrolled this way gets a
  fresh device id (also among fakes of one seed). The server also keeps
  the ASK generations per account (keyed by the account's first kit key,
  standing in for the `account_id` in the kit): a rotation (`rotate_keys`,
  or `revoke` with rotation) makes a new kit, retires the old one and
  stays open until the new kit is confirmed; it drops the recovery code.
  The fake's kit login knows only the sample account (a kit of another
  account is `InvalidInput`, as before). Identity logins (recovery code)
  count per account: more than 10 within a minute get `RateLimited` until
  the minute is over; the real server's exponential lock-out up to 15
  minutes is not modelled, and the contract test waits the 15 minutes.
- **Server answers, fix round 4** (amendment 2026-12-13, critique round
  4): the server also keeps the master password behind the account's
  password envelope (same key as the kits). A password change and a
  recovery login write it (`PUT /v1/account/envelope`, `spec/protocol.md`
  §4.4), and a kit login on a new device must give it; before, the kit
  login compared against the sample password, so "forgot the password,
  recovered, later a new device with the kit" failed in the fake. A
  device's own unlock still uses the password it last set or received:
  the fake does not sync envelopes between devices that already hold the
  account.
  The device list follows the chain on the server: `Devices::list` and
  `Devices::revoke` first add the Enroll entries of the account that
  another device appended (a kit or recovery login elsewhere) and mark
  the devices the chain revokes; a revocation is recorded on the server.
  Before, only the device that enrolled saw its entry (round 4, mutant
  E01). Pairing hand-overs between two fakes still travel through the
  mailboxes, not the server. Two mutants of round 4 stay equivalent:
  `check_token` always accepting (re-authentication is not visible
  through the API) and a rotation that does not forget the shown kit
  (every rotation makes a new kit, so the old "shown" mark never matches
  it).

## Consequences
- The contract suite only asserts behaviour both implementations share;
  fake-only promises live in `tests/contract/fake.rs`.
