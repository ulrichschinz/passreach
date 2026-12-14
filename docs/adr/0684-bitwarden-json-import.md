# 0684 — Bitwarden JSON import

- Status: accepted
- Date: 2026-12-14
- Work package: H-2

## Context
H-2 asks for an import of Bitwarden's JSON export, unencrypted and
password-protected, with a report of everything not taken over.

## Decision
- `pr-import::bitwarden::import(bytes, password)` returns neutral
  `ImportedItem`s (kind, title, fields with a `secret` mark, notes, tags)
  plus an `ImportReport`; values are `Zeroizing<String>`. The report holds
  titles and field/type names only, never values.
- Password-protected export, per Bitwarden's public format description:
  PBKDF2-SHA256 (salt = salt string) or Argon2id (salt = SHA-256 of the
  salt string, memory in MiB) to 32 bytes, HKDF-Expand-SHA256 with info
  `enc`/`mac`, EncString type 2 (`2.iv|ct|mac`), HMAC-SHA256 over iv || ct
  verified in constant time (`hmac::verify_slice`) **before** AES-256-CBC
  decryption; the validation string is checked first. Any failure yields
  one error and no partial import (fail closed). Account-key exports are
  refused with a hint.
- Primitives: `aes` 0.9.4 (already in the lockfile), `hmac`, `hkdf`,
  `sha2`, `argon2` (workspace entries). PBKDF2 (one output block) and the
  CBC chaining are a few lines in `bitwarden.rs` rather than two new
  crates; PBKDF2 is checked against the RFC 7914 §11 vectors. These are
  used only to *read* a foreign file, never to protect PassReach data, so
  they sit outside pr-crypto.
- KDF parameters from the file are bounded (PBKDF2 5 000..10 000 000;
  Argon2id 16..1024 MiB, t 2..10, p 1..16) so a hostile file cannot hang
  or exhaust the machine.
- Mapping: type 1 → `login` (username, password, totp, every URI), 2 →
  `note`, 3 and 4 → `note` with labelled fields (until a typed card and
  identity mapping exists; reported); custom fields text/boolean → text,
  hidden → secret, always as custom fields whatever their name; folder →
  tag; favourite and re-prompt kept. URI match rules map onto MatchMode
  (0 domain, 1 host, 2 prefix, 3 exact, 4 regex, 5 never; unknown → never).
  Reported and skipped: other item types (SSH key), linked fields,
  password history, passkeys, attachments, collections.
- CLI: `passreach import --bitwarden <file>`, items created through the
  public client API (`vault().create`), so they are sealed like any item.

## Consequences
Collections and passkeys are lost on import (reported). Tests use
synthetic exports built in the test (both KDFs, wrong password, tampered
MAC, hostile KDF parameters); no real Bitwarden file is in the tree.
