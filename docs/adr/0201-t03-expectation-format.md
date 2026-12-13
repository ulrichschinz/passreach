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
