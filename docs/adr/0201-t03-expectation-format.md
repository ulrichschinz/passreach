# 0201 — T-03 expectation files: format and self-check

- Status: accepted (extended in the T-03 fix round; format version 2 added, see Amendment)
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
