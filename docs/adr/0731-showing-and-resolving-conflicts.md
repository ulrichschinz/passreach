# 0731 — Showing and resolving conflicts

- Status: accepted
- Date: 2026-12-22
- Work package: C-07 (vault review, finding M1)

## Context
Merges keep losing values in `conflicts[]`, but the real client could not
list or resolve them. The public API types are frozen; an entry of a field
can hold several losing sub-values, and an entry can hold data this version
does not know.

## Decision
- `pr-vault` splits the entries (`conflict_parts`) and resolves one part
  (`resolve_conflict`) on the canonical bytes, like the merge. Each losing
  sub-value of a field is a choice of its own.
- **Use other** puts the value into the item: a key is replaced, a list
  element (address, attachment, app, passkey) replaces the one of the same
  identity or is added. A password it replaces goes to the history. If the
  field was deleted, its value comes back as a hidden field. A part that
  cannot be put back is refused and can only be dropped. **Keep** drops the
  part. Both are ordinary edits and sync as such.
- **Names.** `ConflictRef::Field` is the field's value. `ConflictRef::Key`
  is `name`, `notes`, `template`, `uris`, `favorite`, `reprompt`,
  `archived`, `attachments`, `sigil_override`, `app_links`, `passkeys` or
  `unknown-<n>`; for another part of a field
  `field-<label|kind|sensitive|section|unknown-n>:<field id>`. An address is
  shown as `address (mode)`.
- A field's losing value is a handle if the field is sensitive now, was on
  the losing side, or is gone.
- **Ids** are 8 bytes of `H(salt ‖ target ‖ value ‖ current value)` with a
  random salt per unlock, so an id does not help to guess a hidden value.
  With the current value in it, a choice made on an old view fails with
  `NotFound(Conflict)` and never replaces a value the user did not see. The
  vault page follows changes of the open item and, if a choice came too
  late, says so and shows the new values.
- **CLI.** `--use-other` without `--number` is refused if one value has more
  than one other value: taking them in turn would leave only the last. As
  the item can change between `conflicts` and `conflicts resolve`, the
  command prints the visible value it replaced.
- **Count.** `Status::conflicts` is the number of items with open conflicts,
  without the trash; `Conflicts::list` returns the same items.
  `SyncReport::new_conflicts` is the number of items that got an entry in
  this sync, here or on another device, and of the changes that became an
  item of their own because the merged item would be too large.

## Consequences
- The current value is read from the item view, as the frozen `ConflictView`
  has only the other one. For attachments, apps, passkeys, sigils and
  unknown keys only the other value can be shown.
- Items with "ask again" list their conflicts. Revealing a hidden value and
  every choice, also to keep the current value, need the window of
  `Account::confirm_access` (ADR 0714): a choice may switch the protection
  off or show a value in the clear. Extension and CLI ask for the master
  password and repeat the request.
