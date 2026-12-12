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
  rule. The `regex` mode never matches in the fake (no regex engine).
- **Templates** are the 11 of `spec/protocol.md` §7.1, in code, with
  English default labels; the real client reads `pr-vault/templates/*.toml`.
  Localised labels are the UI's job (I-01 keys), not the core's.
- **TOTP** codes are deterministic in secret and time step but not RFC 6238;
  `parse_setup` checks the `otpauth://totp/` form.
- **Passkeys** check the origin rules (https, RP id = host or registrable
  parent, never a public suffix) and return placeholder keys and signatures
  with counter 0.
- **Import** handles the CSV formats (browser, Bitwarden, LastPass); other
  formats return `Unsupported`. **Export** writes plain CSV/JSON; the
  encrypted format writes no item data at all, since the fake cannot
  encrypt.
- **Health**: "weak" is a length and character-class rule; "old" uses the
  item's modification time.
- **Diagnostics** decide by host name (`timeout.*`, `tls-expired.*`, …, see
  the rustdoc), so the connection screens can be shown.
- **Sync** marks the outbox as pushed; it pulls nothing.

## Consequences
- The contract suite only asserts behaviour both implementations share;
  fake-only promises live in `tests/contract/fake.rs`.
