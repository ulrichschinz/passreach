# 0623 — Item templates as TOML data files compiled into a static table

- Status: accepted
- Date: 2026-12-14
- Work package: C-04

## Context
`docs/07` §5: item types are templates over `fields[]`, kept as data files
in `crates/pr-vault/templates/*.toml`; new types need no protocol change.
`pr-vault` is `no_std` (with `alloc`) for WASM; a TOML parser at run time
would add `std` and code size.

## Decision
- One file per template: `id` (= file name, stored as the item's `type`),
  `order`, optional `uris = true`, `name = { de, en }`, and `[[fields]]`
  with `kind`, `label = { de, en }`, optional `sensitive`.
- `build.rs` reads them into `$OUT_DIR/templates.rs` with a strict parser
  for exactly the TOML subset the files use (comments, `key = "string" |
  integer | true | false | { de = "…", en = "…" }`, `[[fields]]`, escapes
  `\"` and `\\` only) and fails the build on anything else, on unknown
  keys, missing German or English text, an `id` that is not the file name,
  duplicate ids or orders. The `toml` crate is not a build dependency: as
  one of a shipped crate it would need `safe-to-deploy` audits of nine
  crates in `supply-chain/` (first `just ci` run: `cargo vet` failed). A test
  parses the same files with `toml` (dev-dependency, `safe-to-run`, already
  vetted) and compares with the table, and checks every `kind` against
  `pr-format`'s known kinds and that every template yields a valid body.
- Eleven templates: login, card, identity, note, ssh-key, wifi,
  software-license, bank-account, id-document, api-access, custom.
- `Template::instantiate` writes labels in the caller's language (the
  label is user data from then on) and fresh random 8-byte `field_id`s. An
  item whose `type` is unknown to this version is shown like `custom`.

## Consequences
- Adding a type is adding a file; no code change.
- Labels are not in the Fluent files: they become item data at creation
  and must not change with the UI language afterwards.
