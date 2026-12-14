# 0600 — Extension build: two manifests, two Vite passes, WASM fake in the package

- Status: accepted
- Date: 2026-12-14
- Work package: E-00

## Context
E-00 asks for a Chromium manifest (service worker) and a Firefox manifest
(background scripts), a Vite build with one bundle per entry point, no
remote code, the CSP `script-src 'self' 'wasm-unsafe-eval'`, and the WASM
core (pr-wasm with the fake, ADR 0576) in the background. ADR 0006 kept
one manifest "until the two really differ"; they now do (service worker
vs. event page, side panel vs. sidebar). `web-ext lint` (ADR 0006) reads
`apps/extension/dist`, accepts Preact's one `innerHTML` only in
`popup-*.js` or `preact-*.js`, and the design lint skips directories named
`dist`.

## Decision
- `npm run build` is `build/build.mjs`: `just wasm-fake`, then Vite mode
  `pages` (popup, vault, setup, pattern book) and mode `background` into
  `dist/`, then `dist/manifest.json` for **Firefox** and a copy of `dist/`
  with the **Chromium** manifest in `target/extension-chromium/`. Both
  manifests come from one function (`build/manifest.mjs`), so they cannot
  drift. `dist/` stays the Firefox build because the add-on linter and
  `web-ext run` read it.
- Chromium: `background.service_worker` with `type: module`, `side_panel`,
  `minimum_chrome_version` 121. Firefox: `background.scripts` with
  `type: module` (an event page), `sidebar_action`, Gecko ID of ADR 0006,
  `strict_min_version` 140 (ESR; `data_collection_permissions`) and
  Firefox for Android 142 (`gecko_android`, the linter's minimum for that
  key; Android is a later stage, `04` §6.4).
- Permissions: `storage`, `activeTab` (the popup reads its tab's origin),
  `sidePanel` in Chromium. No host permissions, content scripts,
  web-accessible resources or `externally_connectable`; a unit test keeps
  it so.
- CSP for extension pages: `default-src 'self'; script-src 'self'
  'wasm-unsafe-eval'; img-src 'self' data:; style-src 'self'; font-src
  'self'; connect-src 'self'; object-src 'none'; base-uri 'none';
  form-action 'none'; frame-ancestors 'none'`. Stricter than the card;
  `data:` images carry the sigils (ADR 0445); `frame-ancestors` is the
  measure ADR 0310 asks for. E-01 adds the server origin to `connect-src`.
- "One bundle per entry point": the background is one self-contained file
  (`background.js`, no imports, no dynamic import) plus the WASM file it
  fetches from the package. Each page has its own entry bundle; the pages
  share exactly two build-time chunks, `preact-*.js` (so the accepted
  linter warning stays at one occurrence) and `shared-*.js` (components,
  texts, page layer), announced by `modulepreload` in each page's HTML.
  Fully separate page bundles would put Preact's `innerHTML` into every
  page bundle and fail `just ext-lint`; changing the linter's allow-list is
  outside this package. The measured popup opening (ADR 0605) shows the
  two chunks cost no visible time.
- The package contains the **fake** client. That is what E-00 is, and the
  manifest name and description say "pre-alpha, demo data". `just wasm`
  and `check-no-fake.sh` keep the release bindings clean as before; E-01
  switches `src/shared/core.ts` and `src/background/core.ts` to them.
- A new installation opens `setup.html` (`runtime.onInstalled`, reason
  `install`), the first-run flow of `07` §4.1.

## Consequences
- The extension build needs Rust and `wasm-bindgen` (it builds the
  bindings). Locally `just ext-build` works as before; the CI extension
  job installs neither, so it needs the Rust toolchain, the wasm32 target
  and `wasm-bindgen` added (outside this package, reported to the
  coordinator). `npm run build -- --no-wasm` reuses an existing
  `target/wasm-pkg-fake`.
- `tools/web-ext`'s `chromium` script still points at `dist/`, which now
  holds the Firefox manifest; it should point at `target/extension-chromium`
  (reported, outside this package).
- ADR 0006's "one manifest serves both browsers" no longer holds; its
  Gecko ID and linter rules stay.
- The pattern book stays in the package (ADR 0447); E-12 can drop it from
  release packages.
