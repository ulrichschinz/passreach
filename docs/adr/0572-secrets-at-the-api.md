# 0572 — Secrets at the API: handles, `SecretString`, `SecretBytes`

- Status: accepted
- Date: 2026-12-12
- Work package: F-04
- Spec: the rule that pairing approval, setting a PIN and registering a
  platform key need the master password is adopted into `spec/protocol.md`
  §9.4 by SCR-08 (ADR 0126); `emergency_kit()` writes `EmergencyKitShown`
  to the security log (ADR 0126).

## Context
`04` §3.1: list and get return display fields only, sensitive fields as a
handle; `reveal` is explicit and audited. `02` asks that secrets do not end
up in logs, and that memory holds them no longer than needed.

## Decision
- `ItemView`, `ItemSummary` and everything that lists items never contain a
  sensitive value. A sensitive field, an old password and the other side of
  a conflict are `SecretHandle { item_id, target }`; only `Vault::reveal`
  turns a handle into a value. Other functions that hand out secrets say so
  in their documentation: `Autofill::fill_payload`, `Totp::code`,
  `Vault::attachment`, `Generator::*`, `Onboarding::create_account` (the
  kit), `Account::create_recovery_code`, `Transfer::export`.
- Secret values are `SecretString` / `SecretBytes`: no `Display`, `Debug`
  prints `<hidden>`, the memory is wiped on drop (`zeroize`), reading needs
  an explicit `expose()`.
- Edits need no reveal: `FieldInput::Keep` keeps a stored value.
- Items with `reprompt` refuse `reveal`, `attachment`, `fill_payload` and
  `totp().code` with `RepromptRequired` until `Account::confirm_access`
  opened a 5-minute window; `lock` closes it.
- `reveal` and `attachment` are audited: each writes a `SecretRevealed` /
  `AttachmentOpened` entry with the item id into the security log
  (`04` §3.1 "explicit, audited").
- What a fill hands out is decided by trusted UI, not by the content
  script (`04` §6.2 rules 1 and 4; coordinator decision, critique round
  2). A `FillRequest` carries the `FillMode` the user chose (login, card,
  identity); it must fit the item's template, and items of other
  templates never fill (`InvalidInput`). The payload is the intersection
  of the kinds the content script asks for (`fields`, which only
  narrows), the kinds of the mode and the kinds that may be filled at all
  (`pr_client::fillable`): `secret`, `pin`, `ssh_private` and `multiline`
  never; neither `ssh_public`, `boolean`, `linked` or unknown kinds, nor
  `text`-like fields the user marked sensitive. A login gives its user
  name (or e-mail), password, current TOTP code (never the secret) and
  its non-sensitive `text` fields by label; nothing else, so a page that
  adds hidden `cc-*` inputs to a login form gets no card data. A card
  gives cardholder, number, security code, expiry, IBAN; an identity its
  names and address parts, e-mail, phone and dates.
- Payment kinds (card number, security code, expiry, IBAN) leave an item
  only in card mode and, on a page that is not a hit for the item, only
  with a `PaymentData` confirmation of their own; a site warning does not
  cover it.
- Confirmation tokens are bound to item, target (without the page
  address), mode, requested kinds, warning kind and both dialog texts: a
  token from a fill of `[password]` does not fill `[password, username,
  totp]`, and a token stops counting once the item's address changed. A
  new dialog for the same fill replaces older tokens; lock drops them.
- Duties only E-05 can enforce, because only the content script sees the
  page at fill time: a password goes only into a field that is
  `type=password` at that moment (SCR-02 rule 6, else the whole fill is
  refused); nothing goes into hidden or zero-size fields; one payload
  fills one frame and is dropped afterwards.
- Passkey user verification comes only from an `AccessProof` carried in
  the ceremony's request, never from the caller and no longer from the
  confirm-access window: one window had set UV on any number of
  ceremonies for any relying party for five minutes (critique round 2).
  A single-use grant bound to `rp_id` and challenge was the alternative;
  a proof in the request does the same with less state. The window still
  opens `reprompt` items for passkey ceremonies, as a proof does; items
  in the trash are never used, and `create` refuses them. `list` takes the
  page origin and applies the same rpId rules as `create` and `get`, so
  no page can enumerate the user names of another relying party.
- A wrong master password given as a proof (also through a passkey
  ceremony) counts toward the same pause as a wrong unlock. Proofs come
  only from trusted UI, never from a page, so a page cannot use this to
  lock the user out; counting them separately would give an attacker at
  the UI more guesses.
- Which proof is enough depends on what the call reaches. A PIN or a
  passkey only guards access at the running browser (`08` §10.1: six
  digits, session only). It confirms access to items ("confirm again",
  passkey UV, export), which a PIN unlock already gives. It does not
  reach the G3 secrets of `docs/02` (master password, Account Secret Key,
  recovery code) or the account's keys. `Account::emergency_kit`,
  `create_recovery_code`, `remove_recovery_code`, `rotate_keys` and
  `Devices::revoke` accept only `AccessProof::Password`; another proof
  gives `InvalidInput` (`proof`, `NotAllowed`) before it is checked, so
  the refusal counts toward neither the PIN slot nor the password pause
  (the UI never offers it there; it is a caller error). Critique round 4
  showed why: with only the PIN, `create_recovery_code` gave a code, and a
  recovery login with it set a new master password (`spec/protocol.md`
  §4.4), an account takeover past the rule that a password change needs
  the old password; `emergency_kit` handed out the ASK. A rotation (also
  the one in `revoke`) writes a new password envelope
  (`PUT /v1/account/rekey`), which needs the password anyway, and a
  revocation removes the owner's other devices; `revoke` therefore takes
  a proof argument.
- Amendment 2026-12-13 (pre-merge check of F-04): the same rule covers
  the calls through which a PIN or passkey session would reach those
  secrets or outlast the session; each takes an `AccessProof` that must
  be `Password`, with the same refusal as above.
  - `Devices::confirm_pairing` with `matches = true`: the hand-over gives
    the new device URK and ASK (`08` §7.1 step 4), and with them lasting
    access to future data on a device the attacker may own, until a
    revocation with rotation. Before this amendment a PIN session could
    pair such a device. The proof is asked at the approval, not at
    `start_pairing`: that is where the keys leave and where the user has
    just compared the safety number; the link alone hands out nothing
    that reaches the vault. It is checked after the new device answered
    and before anything is handed over; a refused or wrong proof leaves
    the pairing open until it expires. An abort (`false`) checks no
    proof, so saying "no" never needs the password. `08` §7.1 only asks
    for an unlocked device; the contract is stricter (spec point next to
    "proof strength for G3 secrets").
  - `Account::set_pin` and `Account::register_platform_key`: a PRF slot
    lives in `storage.local` and unlocks for up to 14 days (`08` §10.1),
    the PIN only for the session; a new PIN would also replace the
    owner's. A PIN session must not turn itself into a lasting unlock
    with a passkey of its own, nor change the PIN. Setting either up is
    rare and follows a password unlock in the normal flow (onboarding,
    settings), so asking for the password costs little. Removing a PIN or
    passkey needs no proof: it only takes access away.


- Amendment 2026-12-14 (F-04 follow-up to SCR-08, ADR 0126): the
  proofs above are now `spec/protocol.md` §9.4. `set_pin` needs at least
  8 digits or a passphrase of at least 4 words (§11.2; "6 digits or one
  word" is withdrawn), and the extension does not offer PIN unlock until
  the owner decides (its bindings refuse `setPin`, ADR 0575). Every
  handing-out of the emergency kit writes `EmergencyKitShown` (ADR 0570
  amendment 2026-12-14, item 5).

## Consequences
- Copies made by `String` growth before wrapping are not wiped; this is
  best effort, as `02` N1 (memory readout) is a non-goal.
- Across the WASM boundary a `SecretString` becomes a JS string; JavaScript
  cannot wipe it. The extension must keep such values short-lived
  (background only, never in content scripts except the fill payload).
