# 0008 — Firefox smoke test on macOS and in CI

- Status: accepted; supersedes the Firefox part of ADR 0004
- Date: 2026-12-11
- Work package: F-01

## Context
ADR 0004 left the Playwright Firefox project out of `ci` because Firefox
exited with `Could not find profile folder.` on the reference Mac. The
critique of F-01 found the cause: Firefox keeps its profile root in
`~/Library/Application Support/<Profile>`, `<Profile>` defaulting to
`Firefox`, and macOS app-data protection blocked Playwright's unsigned
Firefox from *creating* `~/Library/Application Support/Firefox` (only the
Mozilla-signed `/Applications/Firefox.app` may create it). Whether using an
already existing directory is also blocked was not observed. Linux has no
such protection.

## Decision
- `tools/playwright-firefox-macos/setup.sh` (macOS only, a no-op elsewhere)
  builds `target/playwright-firefox-macos/`: a mirror of Playwright
  Firefox's `Contents/Resources` made of symlinks, whose `browser/`
  directory holds a symlink to `omni.ja` and a copied `application.ini`
  with an added `[App] Profile=PassReachPlaywrightFirefox` line, plus a
  wrapper script that runs `firefox -app <that ini> "$@"`. Firefox then
  uses `~/Library/Application Support/PassReachPlaywrightFirefox`.
- `playwright.config.ts` passes the wrapper as
  `launchOptions.executablePath` when it exists on macOS.
- `just ext-browsers` installs Playwright's Chromium and Firefox and runs
  the script; `just setup` and `just ext-test` call it. `just ext-test`
  runs both projects, so `just ci` and the CI extension job test Firefox.
- No system setting is changed and Playwright's installation is not
  modified; the mirror is rebuilt on every run, so Playwright updates need
  nothing.

## Consequences
The first Firefox run on a Mac creates
`~/Library/Application Support/PassReachPlaywrightFirefox` (empty apart
from what Firefox writes there; test profiles stay in temporary
directories). The workaround depends on Firefox honouring `-app` and the
`Profile` key, which are long-standing but internal; if a Playwright update
breaks it, `just ext-test` fails visibly instead of skipping Firefox.
On the machine where this was built, `~/Library/Application
Support/Firefox` already existed by the time of the fix (created earlier that
day, by a process not identified), so nothing had to be created and
Playwright's Firefox also started without the wrapper; the original
failure, which occurs only when the directory must be created, could not be
reproduced; the wrapper was verified to be
the binary Playwright launches and the smoke test passes through it.
