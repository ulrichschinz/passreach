# 0007 — Audit policy for tools/web-ext

- Status: accepted; replaces the "not audited in CI" consequence of ADR 0003
- Date: 2026-12-11
- Work package: F-01

## Context
`tools/web-ext` was dev-only and not audited. Since ADR 0006 its add-on
linter runs in `just ci` on every change, so its dependency tree matters.
`npm audit` reports eight moderate findings from five advisories:
css-what (GHSA-2xp8-p559-r942, GHSA-4x64-245j-54h4, GHSA-9j36-46c5-8qff,
fixed in 8.1.0) via cheerio-select/css-select/cheerio/addons-linter, and
minimatch (GHSA-g3hv-75wg-m249, GHSA-c859-jr93-m5j4, fixed in 11.0.8) via
multimatch. web-ext 10.10.0, the latest release, was installed with an exact
pin; the findings stay, because cheerio-select requires css-what `^6` and
multimatch requires minimatch `^10`. `npm audit fix --force` would
downgrade web-ext to 10.8.0, which is no fix either.

## Decision
- `just webext-audit` (part of `ci`, in the CI extension job) runs
  `tools/web-ext/check-audit.mjs`: any high or critical finding fails, and
  any finding of lower severity fails unless its advisory ID is on the
  reviewed allow-list in that script. A plain `--audit-level` was rejected:
  `moderate` would always fail, `high` would silently accept new moderate
  advisories.
- The five advisories above are accepted. They are stack exhaustion or
  selector/glob mis-matching in code that only processes our own build
  output on a developer machine or CI runner, never user data or anything
  that ships.
- No `overrides` forcing css-what 8 or minimatch 11 outside the ranges
  their dependants declare: that would run the add-on linter on an
  untested dependency combination to silence moderate, non-applicable
  findings.

## Consequences
New advisories in this tree fail CI until someone reviews them. The script
prints a note when an accepted advisory disappears, so the list shrinks
with upstream fixes. Revisit when web-ext or addons-linter moves to fixed
versions.

## Addendum 2026-12-22: parse5
GHSA-wp8c-jm64-5g84 (high, denial of service in parse5 up to 8.1.0) came in
through addons-linter's cheerio, which asks for parse5 `^7`; the only fixed
version is 8.1.1. High findings are never accepted, so `package.json` has an
`overrides` entry for parse5 8.1.1. The rule against overrides above stays
for moderate findings. Checked with it: the linter reads the built extension
and reports the same result as before (`just ext-lint`). Remove the override
when cheerio asks for a fixed version itself.

## Addendum 2026-12-22: domutils
GHSA-42h4-gpjh-8xhf (high, excessive CPU use in domutils up to 4.0.2) came in
through the same cheerio. Version 4.1.2 has the fix, but css-select 5 looks
for six functions there that version 4 no longer passes on from domhandler,
and cheerio-select has no release for a newer css-select. The high finding is
not accepted. Instead `domutils-compat/` stands in for domutils: the fixed
4.1.2, unchanged, plus those six functions from domhandler. The override
sends every user of domutils there. Checked with it: the linter's report on
the built extension is the same as before. `check-npm-pins.mjs` accepts the
exact alias, the local folder and the reference this needs. Remove all of it
when cheerio uses a fixed domutils itself.

## Addendum 2026-12-30: node-forge
29 advisories, 13 of them high, were published for node-forge up to 1.4.x. It
comes in through web-ext's Android runner (`@devicefarmer/adbkit`), which uses
it for ADB keys; neither the linter nor the extension uses it. None is on the
allow-list. adbkit's range allows the fixed 1.5.0, so only the lockfile
changes, with no override. 1.5.0 was three days old, but it is the oldest
version with every fix; its changes were read before it was installed. The
newer 1.6.0 was left out: no known advisory applies to 1.5.0.
