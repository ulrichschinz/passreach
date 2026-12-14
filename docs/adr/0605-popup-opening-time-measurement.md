# 0605 — How the popup opening time is measured, and the E-00 result

- Status: accepted
- Date: 2026-12-14
- Work package: E-00

## Context
`07` §3: opening the popup until it can be used (unlocked, reference
machine = the development machine, 2 000 items) takes < 150 ms with the
background awake and < 600 ms after the background restarted. A headless
browser cannot click the toolbar button, and E-00 runs on the fake client.

## Decision
- **What is measured**: `popup.html` opened in a tab at popup size
  (380 × 560), from the start of the navigation to the popup's own
  performance mark `pr-ready`, which it sets when the list is drawn and
  the Reichweite line has the focus. This includes loading the page's
  three scripts, the `popup.open` round trip to the background and the
  first render. It does not include the browser's time to create the
  popup window after the click.
- **Data**: the 200 sample items plus 1 800 generated logins (ADR 0603);
  the page is `https://login.example.com/signin` (one hit, related and
  recent entries).
- **Warm**: one unmeasured opening, then 20 measured ones. **Restart**:
  8 times, stop the background (ADR 0604), open the popup; its first
  request wakes the background, which loads the WASM module, recreates
  the client and its 2 000 items, then answers. Each restart is verified
  by the background's start time.
- The test (`tests/ext/timing.spec.ts`) fails if a median exceeds the
  budget and writes all values to `target/extension-timing/<browser>.json`.

## Result (2026-12-14, Apple M4, load average 8–14 from other jobs)

| Browser | warm median / p90 / max | restart median / p90 / max |
|---|---|---|
| Chromium (Playwright 1.66 bundled) | 50.1 / 58.2 / 61.4 ms | 87.0 / 114.3 / 114.3 ms |
| Firefox (Playwright 1.66 bundled) | 39.0 / 51.0 / 55.0 ms | 103.0 / 115.0 / 115.0 ms |

Both are within the budget of `07` §3.

## Consequences
The numbers are for the fake client, whose items are in memory. E-01
measures again with the real core (loading the store, restoring the key
per ADR 0310), where the restart budget is the one at risk; the same test
then applies unchanged.
