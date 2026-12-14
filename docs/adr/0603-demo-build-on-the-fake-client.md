# 0603 — The demo build: switches, scenario across restarts, no key holding

- Status: accepted
- Date: 2026-12-14
- Work package: E-00

## Context
The views must be shown in every state (no account, locked, unlocked,
offline, untrusted server) on the fake client, and screenshots and timing
need a known starting point. Key holding across background restarts is
E-01 (ADR 0310, SCR-06) and must not be built here. The popup budget of
`07` §3 is measured "after a restart of the background", unlocked, with
2 000 items.

## Decision
- **Switches**: `demo.reset` (scenario `noAccount`, `locked`, `unlocked`,
  plus up to 10 000 generated logins), `demo.trust`, `demo.connection`,
  `demo.page` (the page the popup shows when the active tab is no website).
  Only the vault page may send them (ADR 0601); the settings page shows
  the first three in a "Demodaten" section of the fake build (the page
  switch is for the tests only, to keep the catalogue small).
- **Scenario across restarts**: the background keeps the demo scenario
  (one word) and the number of generated items in `storage.session`. A
  restarted background creates the fake again in that scenario, and an
  unlocked scenario stays unlocked. This holds no key and no secret: the
  fake's "unlocked" is a constructor, not a decrypted vault. It stands in
  for E-01's restore so that the restart cost can be measured; it
  disappears with the fake. The fake's own data changes are lost on a
  restart.
- **First run**: an installation starts in `noAccount` and opens the setup
  (ADR 0600). The setup offers the fake server's sample invitation in a
  dashed "Demo" box.
- **Nothing persists**: the fake is in memory; `storage.local` holds only
  the theme choice (in `localStorage`, not secret, read before the first
  paint).

## Consequences
Every state can be reached by hand from the settings page and by the
tests through the same messages. E-01 removes the `demo.*` requests, their
table entries and texts (`demo-*` in `i18n/*/popup.ftl`) together with
the fake.
Rejected: URL parameters for states (any page that can open an extension
URL could set them) and test-only builds (the critique should see the
build the tests saw).
