# 0201 — T-03 expectation files: format and self-check

- Status: accepted (extended in the T-03 fix round; format version 2 added, see the amendments)
- Date: 2026-12-12
- Work package: T-03

## Decision
- One JSON file per page with the same basename, validated against
  `tests/sites/expectation.schema.json` (JSON Schema 2020-12, keyword
  subset). `check.mjs` carries its own validator; no dependency.
- Expected values are references into `fixtures.json`, never copies.
- `mustNot` rules are either absolute (no extra key: "never, even after a
  confirmation") or conditional (`unlessConfirmed: {reason, names}`: "not
  unless the user accepted a confirmation naming these hosts"), so T-04 can
  assert them mechanically.
- Fill cases name the field the fill was started from (`startedFrom`) and
  fields that may be set or left alone (`mayFill`).
- Every form category must be backed by the page's fields and cases
  (`check.mjs` rejects e.g. `card` without a card-number field).
- Script-made elements are resolved in headless Chromium driven over raw
  CDP with Node's built-in WebSocket; no npm package. Without a Chromium they
  are counted as "dynamic, unchecked".

## Consequences
The format is stable for T-03b and T-04; a breaking change needs a new
`formatVersion`.

## Amendment: format version 2 (SCR-03, T-03 decision)
`formatVersion` is now 2 (breaking, as announced above). Changes: the submit
case `prompt.type` is `save`, `update`, `already-saved` or `none`;
`prompt.opening` (`badge` or `none`, required) states what the page may
observe; `prompt.warning: "reuse"` with `reuseItem` and `defaultAction:
"none"`; optional `vaultLocked: true` on a submit case; step kinds `fill`
(a PassReach fill) next to `type` (trusted input events), `set` and
`scriptSubmit`; the fill-case level `related` needs the same scheme and port.
Beyond the SCR text: a fill case may carry `origin` (judged against another
origin than the frame's, needed by `x-navigation`), and `check.mjs` computes
the level from the item URIs and enforces the prompt rules. A `save` of a
password that is stored for another origin carries the reuse warning on every
page, not only on the nine named cases. Fixtures keep their own layout
(`formatVersion` 1 in `fixtures.json`).
`check.mjs` also enforces "update only on a Match" (spec/protocol.md §13):
an `update` whose origin is not a hit for its item is an error, so the
change-password pages on a Related host (`accounts.shop.test/passwort-aendern`,
`app.cloud.test/settings`) expect a plain `save` for their own origin.

## Amendment: prompts need a typed password; locked and after-fill cases on every page (T-03 fix round after critique round 1)
- **A prompt needs a typed password.** A `save`, `update` or `already-saved`
  case must type or `set` `prompt.password` into a field classified
  `password`, `new-password` or `new-password-confirm` (in its steps or its
  `after` action). A submission of only a one-time code or a card value is
  no login submission (ADR 0203 and its amendment; spec/protocol.md §13
  `prompt-no-oracle` item 5) and expects `none`, also on a 2FA step after a
  login whose item is stored. `check.mjs` also checks `existing` against the
  fixture item (`same`: the item stores exactly `prompt.password`;
  `other-password`: another one) and that an `already-saved` username is the
  item's.
- **"The submitted password" in a change-password form is the new password**
  (spec/protocol.md §13 `prompt-no-oracle` item 4). Typing a related item's
  current password into a change-password form therefore gives a plain
  `save` for the page's own origin, without the reuse warning
  (`accounts.shop.test/passwort-aendern`, `app.cloud.test/settings`); the
  reuse warning applies when the new password equals another item's.
- **Locked and after-fill cases on every page with a prompt.** SCR-03
  (adjusted vectors T-03/T-03b, item 3) asks for them "per login page"; ADR
  0203's amendment counts re-authentication, profile and change-password
  forms as login submissions. The first format-2 version enforced them only
  for `login-classic` pages and exempted multi-step logins. Now every page on
  which a typed case raises a prompt (registration, change-password, profile,
  multi-step, lookalike included) carries a `-locked` case, and an
  `-after-fill` case wherever a fill case fills a `login.*` item as a hit.
  Pages whose fills are only related or unrelated carry no `-after-fill`
  case: such a fill needs a confirmation and is not "the same submission".
- **After-fill in a change-password form is not `none`.** SCR-03 writes
  "the same submission after `do: "fill"` → none". In a change-password form
  PassReach fills only the current password and the user still types the new
  one, which is the submitted password; spec/protocol.md §13 item 2 (a)
  suppresses the badge only when the submitted password is unchanged from
  the filled one. Such an `-after-fill` case therefore expects the prompt of
  its typed case (`update`, or `save`). Where no password is typed after the
  fill (login, multi-step login, re-authentication, the profile form's
  current-password-only case) it expects `none`, as SCR-03 says. This
  follows the spec and does not depart from SCR-03's intent (no prompt only
  for filled values); it is recorded here so T-04 and E-06 read it the same
  way.
- `-after-fill` and `-scripted` cases are compared with their typed case
  (same `after`, detection and steps, with `fill` replacing the typing of the
  filled fields; same values set by script and the same prompt), and
  `vaultLocked` appears exactly on `-locked` cases, so every locked case is
  compared with its typed case.

## Amendment: vault state per case; submitted values; update on a Match (T-03 fix round after critique round 2)
- **The vault state is per case.** `existing` and `item` state the vault
  that one submit case runs against, not the whole of `fixtures.json`. A
  typed case with `existing: none` runs against a vault without the item,
  even when it types the username (and possibly the password) of an item
  that the same page's fill cases treat as stored. Read with all fixtures
  loaded, spec/protocol.md §13 item 4 would call for an `update` in these
  cases (14 known pages, e.g. `login.shop.test/schnell` "new",
  `www.kino.test/login` "login", and 9 held-back pages); with the per-case
  vault they are correctly a `save`. Consequence for T-04 and E-06: a
  harness sets up the vault per case (`none` = no item for that origin;
  `same`/`other-password` = exactly `item`) and must not load all fixtures
  at once. Decided so (and not by rewriting those cases as updates) because
  each case then tests one prompt rule with one known vault, and a typed
  case and its `-after-fill` twin can use the same credentials. The one
  thing the per-case vault does not cover is reuse: a password equal to a
  fixture item that is no Match for the origin always carries the reuse
  warning (see above).
- **The submitted values are the last ones.** `prompt.password` is the
  value a password field holds when the case submits: a `type` replaces the
  field's value, so a password typed and then overwritten (or replaced by a
  PassReach `fill`) is not submitted. When the case types or sets a
  username field, the prompt has a `prompt.username` and it is what that
  field holds at the submission (a later `fill` replaces it with the item's
  username). A username field written only by a `fill` constrains a given
  `prompt.username` but does not require one: the checker has no model of
  forms, and on devhub.test/settings-password the fill writes the
  delete-account form's username while the submitted change-password form
  has none. Pages that carry the username from an earlier step (hidden or
  read-only field, never written by the steps) are not constrained.
- **Another password on a Match origin is an update.** `existing:
  other-password` needs `item` to be a Match (hit) for `prompt.origin`;
  otherwise the item does not exist for that origin and the case says
  `existing: none`. With a Match item and the item's username (or no
  `prompt.username`), the prompt is an `update` of that item, not a `save`
  (spec/protocol.md §13 item 4). A different username on the same origin is
  a new login and stays a `save`; `check.mjs` refuses an `update` whose
  `prompt.username` differs from the item's username (critique round 3).
- A `-locked` case also mirrors its typed case's `item` and `after`.
