# 0604 — Tests drive both browsers with the extension loaded

- Status: accepted
- Date: 2026-12-14
- Work package: E-00

## Context
The card asks for screenshots of every view in both themes and languages,
the popup timing in both browsers, and running the extension in both.
Playwright loads extensions only in Chromium. With Playwright's Firefox
(Juggler) and the add-on installed over Firefox's debugging protocol, the
tab dies as soon as it loads a `moz-extension://` page (measured:
`page.goto` times out, the context closes). Marionette refuses to
navigate to `moz-extension://` URLs and refuses scripts in such tabs
("browsing contexts in privileged scope") unless
`MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` is set.

## Decision
- `tests/ext/driver.ts` gives one interface (open, evaluate, press,
  screenshot, stop background) over two drivers. **Chromium**: Playwright
  `launchPersistentContext` with `--load-extension` on the bundled
  Chromium, headless. **Firefox**: Playwright's Firefox binary (on macOS
  the wrapper of ADR 0008) started with `-marionette -headless`, a fresh
  profile and prefs (fixed add-on UUID, language, colour scheme), driven by
  a 100-line Marionette client (`tests/ext/marionette.ts`); the add-on is
  installed with `Addon:Install` (temporary). The way into the extension's
  origin is the setup tab the extension opens on install; the driver then
  navigates inside that origin. `MOZ_REMOTE_ALLOW_SYSTEM_ACCESS=1` is set
  for this test browser only, which loads no web content.
- Stopping the background: Chromium through the DevTools protocol
  (`ServiceWorker.stopWorker`, as Chromium stops an idle worker);
  Firefox through its remote debugging protocol
  (`terminateBackgroundScript`, the about:debugging button). The timing
  test checks the background's start time to prove each restart happened.
- Ports from the `PR_EXT_PORT` block: Marionette `PR_EXT_PORT + 1 + n`,
  Firefox's debugger 1 000 above; at most nine workers.
- Playwright projects `ext-chromium`, `ext-firefox` (and `unit` for pure
  tests) run in `just ext-test` next to the pattern-book projects.
- axe needs a Playwright page, so axe on the extension's views runs in
  Chromium; Firefox runs the same views for screenshots and the §11 checks
  (one brass fill, no sideways scrolling, no secret shown, 200 % text),
  and the components' axe runs in both browsers on the pattern book.

## Consequences
No new dependency. The Firefox driver depends on Marionette and the
debugging protocol, both stable, long-lived Firefox interfaces; a breaking
change fails the tests visibly. Rejected: `web-ext run` plus a separate
WebDriver client (adds geckodriver), and testing extension pages over HTTP
(no background, no sender checks).
