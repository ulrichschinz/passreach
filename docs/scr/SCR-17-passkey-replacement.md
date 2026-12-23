# SCR-17 — A registration never replaces a passkey silently

- Status: **decided by the owner 2026-12-22, implemented with this file**.
- Affected: client contract (`crates/pr-client/src/api.rs`, `model.rs`),
  fake and real client, extension. No change to `spec/`, CDDL, vectors or
  any stored or sent format.

## Why
An item keeps one passkey per relying party and user handle
(`pr_vault::passkey::store`). When a website registered a second passkey for
the same account and the user kept it in the same login, the real client
dropped the stored one without a word; the fake kept both. If the website
then does not finish the registration, the user has lost the passkey that
worked. Decision of the owner: warn first (which login, which user name),
replace only after the user confirms, keep the old one on cancel, and offer
a new item instead.

## Change
- `PasskeyCreateRequest` gets `replace: Vec<String>`: the credential ids of
  the passkeys in `item_id` the user agreed to replace. Optional at the
  WASM boundary (missing means none).
- `Passkeys::create` fails with `InvalidState` and changes nothing if the
  item has a passkey for the same relying party and user handle that is not
  in `replace`. The check and the write are one step, so a passkey that a
  sync brought in after the user was asked is not replaced either. Ids in
  `replace` that would not be replaced anyway have no effect.
- `PasskeyCandidate` gets `user_handle`, so the UI can tell beforehand which
  passkey a registration would replace. It is not a new disclosure: the
  website itself chose the handle and gets it back at every sign-in.
- The fake replaces like the real client.

## Extension
`passkey.pending` lists for every offered login the passkeys it would lose;
`passkey.decide` carries `replace`. The dialog shows a second step with the
login, the account and four answers: save as a new login (default), replace,
back, cancel. The answer guard (`motion.guard`) keeps a double click or a
held key on "Save" from answering it.

## Tests
Contract suite `a_passkey_is_replaced_only_when_the_request_names_it` (fake),
the same for the real client in `tests/real_api.rs`,
`tests/unit/passkeys.spec.ts`, and `tests/ext/passkeys.spec.ts` in Chromium
and Firefox.
