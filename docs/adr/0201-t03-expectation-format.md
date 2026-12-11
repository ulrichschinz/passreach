# 0201 · T-03 expectation files: format and self-check

Status: accepted (T-03) · Date: 2026-12-11

## Decision
- One JSON file per page with the same basename, validated against
  `tests/sites/expectation.schema.json` (JSON Schema 2020-12, restricted to a
  small keyword subset). `check.mjs` carries its own validator for that subset
  instead of a dependency, so the check runs with plain Node.
- Expected values are references into `tests/sites/fixtures.json`
  (`"pass": "password"` means "the `password` of the chosen item"), never
  copies, so one fixture change cannot leave stale values in 80 files. TOTP
  codes are computed references (`totp`, `totpDigit1..6`).
- Selectors use a documented CSS subset that `check.mjs` can resolve on the
  served HTML, including declarative shadow roots and static frame documents.
  Elements made by script are marked `"presence": "scripted"`; they are
  counted as "dynamic, unchecked" unless Playwright can be imported, in which
  case they are resolved in headless Chromium.
- Attack pages describe what must not happen as typed rules (`mustNot`), so
  T-04 can turn most of them into assertions; the rest are `manual`.

## Consequences
The format is stable for T-03b (held-back pages) and T-04; a change needs a
new `formatVersion`.
