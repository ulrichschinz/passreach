# 0745 — Moving in and out: one import path, whole items, no silent loss

- Status: accepted
- Date: 2026-12-22
- Work package: H-1, H-2 (C-09 in part)

## Context
CLI and extension each had their own import code over `vault().create`. It
took drafts, and a draft has no place for a password history, passkeys,
times, linked fields or the trash. The two disagreed (cards became typed
items in one and notes in the other), dropped unknown keys of a file
without a word, created everything twice on a second run, and stopped in the
middle on an error. The encrypted export PRX1 left the trash out, listed
the history but could not restore it, and the extension could not read it.

## Decision
1. **One record.** Every reader in `pr-import` yields `Records`: entries as
   `ExportItem`, the record of PRX1, plus notes. `pr_import::body` turns an
   entry into an `ItemBody` and back. CLI and extension share all of it.
2. **The `Transfer` API is the only way in.** `RealClient` implements the
   existing trait (`real/transfer.rs`): plan, then apply. Applying creates
   all items at once and saves them together; if saving fails, none stays.
   Plans live beside the vault keys and go with them at lock.
3. **Nothing is dropped silently.** The Bitwarden reader takes each key out
   of the JSON as it uses it; whatever is left over is named in the report.
   Lines hold titles, field names and file names, never a value. A test
   walks every value of a synthetic export with all item types and fails if
   one is neither in the vault nor in the report. The KeePass reader names
   every filled element it does not use, by entry or group, and settings in
   one line per file. A Bitwarden CSV does not mark commas inside an address;
   a guess about them is named.
4. **Duplicate means same content.** An entry is left out only if the vault
   has an item with the same name, fields, addresses, notes, history and
   passkeys. Tags, favourite mark, archive, trash and times do not count; if
   tags, favourite or archive differ, the report says so. An entry with the
   same name, user name and addresses but, say, another password is
   imported and named. This is narrower than the comment on
   `ImportEntryStatus::Duplicate`: leaving out such an entry could lose the
   only copy of a password. Two equal entries inside one file are both kept.
   The CLI has `--include-duplicates`.
5. **PRX1 payload version 2** adds times, trash, history times, passkeys,
   links, app links and own signs, and a list of what the export could not
   carry (attachment contents, items this device cannot read). Version 1 is
   still read. The container, its header and the crypto are unchanged.
6. **Export always asks for the master password**, also in an unlocked
   vault: with passkeys in it the file is worth the whole account. This
   replaces the question per item with "ask again". CLI and extension open
   the finished file once before they hand it out.
7. **Never a plaintext export.** `Transfer::export` of the real client
   refuses every format but PRX1. The CLI's Bitwarden export is made from a
   PRX1 that exists in memory only, and is written password-protected.
8. **Items with "ask again" keep it.** As long as the real client has no
   `Account::confirm_access`, their secrets cannot be opened, so the report
   names each one. A test ties the line to the state of the client.
9. **The Bitwarden export names each change per item**: another item type,
   sections, own labels, field types, match rules it cannot keep. A test
   compares every item before and after and requires a line per difference.

## Consequences
- Bitwarden passkeys use a signature counter; PassReach always sends 0. A
  website that checks the counter may refuse a passkey that had been used
  with a counter above 0; the report names those.
- Report lines are English in both languages, as the API's `reason` is.
- KDBX, 1PUX, CXF and LastPass stay `Unsupported`.
- The fake client reads CSV and its own export only, so the demo has no
  Bitwarden import. Tests of the full way use the real client.
- A Bitwarden export protected with Argon2id is still derived in the
  extension's core instance (as before; ADR 0304 covers our own KDF).
