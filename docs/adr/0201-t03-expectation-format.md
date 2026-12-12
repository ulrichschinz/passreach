# 0201 — T-03 expectation files: format and self-check

- Status: accepted (extended in the T-03 fix round)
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
