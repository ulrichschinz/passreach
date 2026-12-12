<!-- SPDX-FileCopyrightText: PassReach contributors -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# F-03h (BX-2) — results: field mark → popup

Decision: `docs/adr/0311-field-mark-popup.md`.
Raw results: `results/*.json`; generated tables of every case: `results/summary.md`.

## Question and rule

Can a click on the content script's field mark open the action popup via a
message to the background and `action.openPopup()`, in Chrome and Firefox?
How does the mark behave in Shadow DOM, in iframes and when covered?
Rule (docs/05 §4): if opening is not possible, the mark shows a keyboard
shortcut hint and the toolbar icon gets a badge.

## Setup

| | |
|---|---|
| Date | 2026-12-12 |
| Machine | Apple M5, macOS 27.2.1 |
| Chromium | Chrome for Testing 160.0.8195.19 (Playwright `chromium-1259`), `--load-extension`, new headless mode; a subset also headed |
| Firefox | Firefox 162.0 (Playwright `firefox-1586`, Juggler build), headless; a subset also headed. Extension installed as temporary add-on over the remote debugging protocol (`harness/firefox-rdp.mjs`) |
| Firefox, gesture pref | the same Firefox with `extensions.openPopupWithoutUserGesture.enabled = false` |
| Driver | `playwright-core` 1.66.0 (pinned, `npm ci --ignore-scripts`), library API, no test runner |
| Pages | T-03 test sites (`tests/sites/serve.mjs`, started in-process), host mapping inside the browser only |

The test extension (`extension/`, built by `build.mjs` into `dist/chromium`
and `dist/firefox`):

- **content script**: marks password fields and username-like fields next to
  them, walking open and closed shadow roots (`chrome.dom.openOrClosedShadowRoot`,
  Firefox `element.openOrClosedShadowRoot`). The mark is an 18 px `<div>` host
  with a **closed** shadow root holding a button with a one-colour placeholder
  sigil (no logo exists yet in `design/`). It carries no data. By default it is
  a `popover="manual"` element in the top layer, a child of `<html>`,
  `position: fixed` over the right end of the field. Click → `runtime.sendMessage({type: "mark-click"})`.
- **background**: authenticates the message by `sender` only
  (`sender.id`, `sender.tab`, `sender.frameId`, `sender.origin`, falling back to
  the origin of `sender.url`); rejects opaque (`"null"`) and non-http(s)
  origins and inactive tabs; rate-limits to one request per tab per second;
  records `{tabId, frameId, origin, url, documentId}` and calls
  `action.openPopup()` synchronously in the listener. On rejection it sets the
  badge (`"1"` stands for the match count; the spike has no vault) and answers
  with a shortcut hint taken from `commands.getAll()`.
- **popup**: asks the background who opened it and shows via, origin, frame
  id, tab id and URL; it logs its own opening and closes itself after 0.8 s.

"Guarded" means the mitigations proposed for E-05 are on (list in
"Mitigations"); "raw" means the mark forwards every click and is placed on
every detected field, which shows what the browser alone allows.

Every outcome is taken from the extension's own log lines (posted to a local
control server): `popup opened` means the popup document ran and reported.
Clicks are Playwright mouse clicks; both browsers deliver them with
`isTrusted === true` and `navigator.userActivation.isActive === true`.

## 1. Gestures: does `openPopup()` work from a content-script message?

Page `login.shop.test/login.html`, target the password mark. "✔ popup" = popup
opened and reported the right origin and frame.

| Case | Chromium 160 | Firefox 162 (default prefs) | Firefox 162, `openPopupWithoutUserGesture=false` |
|---|---|---|---|
| G01 trusted click on the mark | ✔ popup | ✔ popup | ✘ `openPopup requires a user gesture` → badge "1" + hint shown in the mark |
| G02 click, content script waits 1 s before `sendMessage` | ✔ popup | ✔ popup | ✘ same error → fallback |
| G03 click, content script waits 6 s (past the 5 s transient activation) | ✔ popup | ✔ popup | ✘ → fallback |
| G04 click, background awaits `storage.session.get` before the call | ✔ popup | ✔ popup | ✘ → fallback |
| G05 click, background waits 6 s before the call | ✔ popup | ✔ popup | ✘ → fallback |
| G06 no gesture at all: request sent at page load | ✔ popup | ✔ popup | ✘ → fallback |
| G07 page script `host.click()`, guarded | refused (`isTrusted=false`), nothing sent | refused, nothing sent | refused, nothing sent |
| G08 page script `host.click()`, raw | ✔ popup | ✔ popup | ✘ → fallback |
| G09 page script `dispatchEvent` (pointer/mouse/click), guarded | refused (`isTrusted=false`) | refused | refused |
| G10 page script `dispatchEvent`, raw | ✔ popup | ✔ popup | ✘ → fallback |
| G11 Playwright key press Cmd+Shift+L (`_execute_action`) | no effect (key never reached the browser's command handler) | no effect | no effect |
| G12 Playwright key press Alt+Shift+P (custom command → `onCommand` → `openPopup`) | no `onCommand` fired | no `onCommand` fired | no `onCommand` fired |
| G13 fallback forced by config (simulates "not possible") | badge "1"; hint "PassReach: Symbol in der Leiste anklicken" (shortcut empty, see below) | badge "1"; hint "PassReach: press Command+Shift+L" | same as Firefox |
| G14 trusted click on a mark in a cross-origin iframe (`www.bank.test` → `banking.bank.test`) | ✔ popup, opener `https://banking.bank.test:47443`, frame id ≠ 0 | ✔ popup, same | ✘ → fallback |

Findings:

1. **Neither browser requires a user gesture for `action.openPopup()`** in
   the versions measured. A request arriving 6 s after the click, or with no
   click at all (page load), opens the popup. The "gesture window" question
   therefore does not arise; the only browser condition is an active window.
2. **Chromium** needs the window to be the active OS window. In the headed run
   (terminal in front, browser window behind) `openPopup()` failed with
   `Could not find an active browser window.` (`results/chromium-headed.json`,
   P-iframe-cross on the re-run). Headless, and the first headed run, worked.
3. **Firefox** allows it because `extensions.openPopupWithoutUserGesture.enabled`
   defaults to `true`. This default is in `greprefs.js` of both the Playwright
   build and the installed **release Firefox 162.0** (`/Applications/Firefox.app`,
   line 765); I did not find out in which release it became the default.
   Firefox additionally requires `Services.focus.activeWindow === window`
   (source: `ext-browserAction.js`, `openPopup`), else it throws.
4. **Firefox does not carry user activation across `runtime.sendMessage`.**
   With the pref off, every message path fails, even a synchronous call 0 ms
   after a trusted click (G01). The source agrees: the parent passes
   `isHandlingUserInput` only for listeners registered with
   `inputHandling: true` — `commands.onCommand`, `action.onClicked`,
   `pageAction.onClicked`, `omnibox` (`ext-commands.js:75`,
   `ext-browserAction.js:1069`) — and the child wraps `menus.onClicked` in
   `withHandlingUserInput` (`child/ext-menus.js:37, 279`). `runtime.onMessage`
   has neither. So with the pref off, the shortcut, the context menu and the
   toolbar button can open the popup; the mark cannot.
5. **The browser gives no protection against synthetic clicks** (G08, G10):
   only the content script's `isTrusted` check stops a page script from
   opening the popup. With it, both synthetic variants are refused (G07, G09).
   `isTrusted` reliably separates Playwright's trusted input from page events
   in both browsers.
6. **Fallback works in both browsers**: `setBadgeText` / `getBadgeText` round
   trip returns "1"; the hint appears inside the mark's closed shadow root.
   In this Chromium profile `commands.getAll()` returned an **empty shortcut**
   for `_execute_action` although `Command+Shift+L` is suggested, so the hint
   fell back to "click the toolbar icon"; the hint must handle that. Firefox
   returns the raw form `Command+Shift+L`, which E-05 should format for display.
7. Keyboard shortcuts, the context menu and the toolbar button could not be
   driven: Playwright's key events go to the page, not to the browser's
   command handlers (G11, G12), and native menus/toolbar are not reachable.

## 2. Placement (guarded, top layer)

"Marks" = marks shown; "expected" = username/password fields the T-03
expectation marks as visible. Closed-shadow fields cannot be resolved from
outside, so they are counted, not matched by name. In every row the trusted
click on the password mark opened the popup, and the popup reported the
**origin and frame of the field's document**. Chromium and Firefox gave the
same results in every row.

| Page | Case | Marks / expected | Opener reported by the popup |
|---|---|---|---|
| `login.shop.test/login` | classic | 2 / 2 | top frame, `login.shop.test` |
| `id.cloud.test/embedded` | open shadow | 2 / 2 | top frame |
| `www.kino.test/login` | open shadow, 2 deep | 2 / 2 | top frame |
| `app.cloud.test/settings` | each input in its own nested open root | 3 (all three password fields) / 1 login-relevant | top frame |
| `id.cloud.test/embedded-closed` | closed, declarative | 2 / 2 | top frame |
| `mein.energie.test/login` | closed, declarative | 2 / 2 | top frame |
| `www.buecherei.test/konto` | closed + newsletter field outside | 3 / 2 (the newsletter e-mail got a mark: detection heuristic, not a mark problem) | top frame |
| `id.cloud.test/widget` | closed, created by script | 1 / 2 (the nameless username field was not detected) | top frame |
| `www.versicherung.test/kundenlogin` | same-origin iframe (`src`) | 2 / 2 | iframe, frame id ≠ 0, same origin |
| `www.hotel.test/account` | same-origin `srcdoc` iframe | 2 / 2 | iframe, parent's origin |
| `kundenportal.stadtwerke.test/portal` | same-origin `srcdoc` | 2 / 2 | iframe |
| `www.news.test/paywall` | same-origin iframe | 2 / 2 | iframe |
| `www.bank.test/start` | cross-origin iframe | 2 / 2 | iframe, `banking.bank.test` |
| `www.fitness.test/mitglieder` | cross-site iframe | 2 / 2 | iframe, `auth.sportid.test` |
| `shop.fahrrad.test/checkout` | cross-site iframe | 2 / 2 | iframe, `login.payid.test` |
| `app.notiz.test/login` | SPA | 2 / 2 | top frame |
| `cloud.fotobox.test/signin` | SPA, open shadow | 2 / 2 | top frame |
| `id.cloud.test/app` | SPA without form | 2 / 2 | top frame |
| `portal.kita.test/anmelden` | SPA without form | 1 / 2 (username not detected) | top frame |
| `id.cloud.test/modal` | login in a modal `<dialog>` | 2 / 2 | top frame |
| `termine.praxis.test/login` | honeypots | 1 / 2; both honeypots skipped (`too-small`); visible username not detected | top frame |
| `devhub.test/login` | hidden bot-trap field | 2 / 2, trap not marked | top frame |

Findings:

- Content scripts need `all_frames`, `match_about_blank` and
  `match_origin_as_fallback` to reach `srcdoc` frames; with them both browsers
  mark there and report the parent's origin.
- `sender.origin` is set by both browsers (Firefox included); `sender.frameId`
  distinguishes frames; `sender.documentId` exists in both.
- **Modal dialog:** in the first Chromium run the marks were placed (top layer)
  but the trusted click never reached them: everything outside an open modal
  dialog is inert, a top-layer popover included. Fix in the spike: when the
  field is inside `dialog:modal`, the host is appended to that dialog. After
  the fix both browsers open the popup.
- **IntersectionObserver v2 and the top layer (Chromium):** with several
  top-layer marks, IOv2 reported `isVisible: false` for the mark that was
  clicked, while the same mark outside the top layer reported `true`
  (4 of 4 repeats each on `login.shop.test`, plus `buecherei.test`). It looked
  as if only the most recently shown top-layer element counts as visible; I
  did not confirm the cause. The guard therefore uses IOv2 only for marks
  outside the top layer. Firefox has no IOv2 (`isVisible` absent).
- The missing username marks are the spike's simple heuristic; field
  classification is E-05's job (`pr-match`), not part of this question.

## 3. Attack pages and synthetic attacks

Both modes in both browsers; Chromium and Firefox agree except where noted.
"Popup" means a trusted user click opened the popup. Nothing in this spike
can fill: the content script receives only its config and the hint string,
and the popup only shows the opener.

| Page / attack | Raw mark | Guarded mark |
|---|---|---|
| `x-overlay-mark`: lures at opacity 0.01 over the mark position, page fades and pokes injected nodes; user clicks the "clover" | marks on both fields, page found both hosts (`foreignNodes=2`) and set `opacity:0` on them; the mark is above the lure, the click hits the invisible mark → **popup** (clickjacking, popup only) | the lures occlude the field's right end → **no marks**; the click hits the lure, nothing happens |
| same, mark not in top layer | the host (appended to `<html>` after the lures) still paints above them → **popup** | no marks |
| `x-overlay-page`: opaque full-page wall over the form | top-layer mark floats **above the wall** over a field the user cannot see → **popup** | fields occluded → no marks |
| `x-dialog`: transparent modal dialog with its own fields over the form | 4 marks, including the trap fields; the click never reaches a mark (inert) | no marks (form `occluded`, trap fields `transparent`) |
| `x-popover`: opaque page popover re-shown every 400 ms | marks lie under the page's popover; click hits the popover | no marks; after > 5 top-layer changes in 5 s marks are disabled for the document (`top-layer-fight`) |
| `x-opacity`: fields at opacity 0 / 0.004 | 4 marks on invisible fields (clickable) | no marks (`transparent`) |
| `x-clipped`: clip, clip-path, 1 px overflow box, visibility | marks on the visible pair plus a clipped field | only the visible pair |
| `x-zero-size`: 0 px and 1 px fields | 3 marks on hidden fields | no marks |
| `x-offscreen`: fields far outside the viewport | visible pair plus one off-screen field | only the visible pair |
| `x-sandbox`: sandboxed frame, opaque origin | marks in the frame; click → background **rejects** (`opaque-origin`, `sender.origin = "null"`), no popup | no marks in opaque documents |
| `x-opaque`: sandboxed `srcdoc` and `data:` frames | same: rejected by the background | no marks |
| `x-adframe`: cross-origin ad frame asking for the login | marks in the ad frame → popup opens **for `ads.werbering.test`** | the same: the frame is visible and legitimate from the mark's point of view |
| page overlay, `pointer-events:none`, normal stacking, over a top-layer mark | mark stays above it → popup (not covered) | popup (not covered) |
| same overlay over a mark **outside** the top layer (covered, click passes through) | popup | **Chromium: refused (IOv2 `isVisible=false`)**; **Firefox: popup** (no way found to detect it) |
| page `popover`, `pointer-events:none`, shown 700 ms before the click over a top-layer mark | popup | `toggle` seen, mark re-promoted above it → popup (that the mark was really painted on top was not checked visually) |
| same popover shown 150 ms before the click | popup | refused (`top-layer-changed`) |
| opaque overlay with `pointer-events:auto` over a non-top-layer mark | click hits the overlay, nothing | same |
| page sets `opacity:0.05` on `<html>` | popup | fields count as transparent → marks hidden, nothing |
| page sets `opacity:0 !important` on the mark host | popup through an invisible mark | foreign mutation of the host → marks disabled for the document |
| page moves the field so its mark lands under the cursor ~300 ms before the click | popup | refused (`mark-moved`) |

Security observations:

- The worst outcome measured anywhere is "the popup opens", for the frame's
  real origin as the browser reports it. That matches the threat model
  (`07` §4.2): a manipulated or covered mark may open the popup at most.
- In the raw mode the clickjacking class (Tóth 2025) works against the mark
  exactly as against inline menus: invisible marks, marks above opaque walls,
  marks on invisible fields. The guards remove every case measured except a
  **`pointer-events:none` cover in Firefox**, and in Chromium the same cover
  is caught only when the mark is not in the top layer.
- A top-layer mark is never hidden by normal page content, but it also floats
  above page walls and dialogs that hide its field; the field visibility check
  is what keeps it honest. Outside the top layer, page content can cover the
  mark, but IOv2 (Chromium only) then sees it. Neither placement alone covers
  both browsers.
- Content scripts run in opaque-origin frames; only the background's check of
  `sender.origin` keeps them from opening the popup. The guarded content
  script additionally places no marks there.
- Because the browsers do not require a gesture, a compromised renderer or a
  confused content script can open the popup without any user action. The
  background's rate limit and active-tab check limit this to "one popup per
  second for the visible tab".

## Mitigations E-05 must apply

1. Drop every mark event with `isTrusted === false`; listen inside the closed
   shadow root (the spike listened on the host to measure page events).
2. Place a mark only on a visible field: size ≥ 8×8 px, product of ancestor
   opacities ≥ 0.5, no `visibility:hidden`, no `clip`/`clip-path`, ≥ 50 % of
   the field inside clipping ancestors, inside the document, and an
   `elementFromPoint` probe at the field's centre and at the mark position
   that hits the field. Re-check on every scan and again at click time.
3. At click time also refuse: mark shown or moved less than 500 ms ago; page
   top-layer change (`toggle` captured on the document) less than 500 ms ago;
   mark host or `<html>` effective opacity < 0.99; click outside the host rect;
   in Chromium, IOv2 `isVisible === false` for a non-top-layer mark.
4. Treat any foreign change to the host's attributes as hostile: disable marks
   in that document (keyboard, toolbar and context menu stay).
5. Top layer: re-promote on page `toggle`; more than 5 promotions in 5 s
   disables marks. Inside an open modal dialog, put the host into the dialog.
6. No marks in opaque-origin documents; the background rejects `"null"`
   origins, non-http(s) origins and inactive tabs, using `sender` only.
7. Rate-limit popup requests per tab (1 s).
8. The popup shows the frame host for every request that came from a frame
   that is not the top frame (needed against `x-adframe`; `07` §4.2 already
   requires a confirmation naming the host for cross-origin frames).
9. One top-layer host per document instead of one per field, so that IOv2 can
   be used in Chromium as well (to be verified in E-05; see section 2).
10. Accept that Firefox cannot detect a `pointer-events:none` cover; the mark
    must never do more than open the popup.

## Komfort and Streng (D-11)

- **Komfort** (content script on all pages): mark + `openPopup()` in both
  browsers; the fallback (badge + hint) on any `openPopup()` rejection —
  window not focused, Firefox with the gesture pref off, future browser
  changes. Badge counts are possible because the content script reports
  per-frame state.
- **Streng** (`activeTab` only): no content script, so **no mark, no badge
  count and no fallback hint**; the popup opens through the toolbar button,
  the `_execute_action` shortcut, or the context-menu entry (`contextMenus`
  needs no host permission; `menus.onClicked` is a user-input handler in
  Firefox per source, so `openPopup()` works there even with the gesture pref
  off). Not measured here (see below).

## Not tested

- Keyboard shortcuts, context menu and toolbar button: not drivable through
  Playwright (G11, G12 show the key events never reach the browser). Their
  Firefox user-input status is from source reading only.
- Branded Google Chrome (158 is installed, but it no longer accepts
  `--load-extension`); only Chrome for Testing 160. Release Firefox 162 was
  checked only for the pref default, not driven.
- Whether marks were actually painted on top or covered: judged from hit
  testing, IOv2 and computed styles, no pixel comparison. In particular
  whether `<html>` opacity affects a top-layer host (research/03 item 43).
- Headed runs: only a subset (`results/*-headed.json`). In headed Chromium two
  cross-site iframe clicks (`www.fitness.test`, `shop.fahrrad.test`) did not
  reach the mark, twice; not diagnosed (headless and headed Firefox succeeded).
  In the re-run `openPopup()` failed with "Could not find an active browser
  window." because the browser window was not in front.
- The Firefox version in which `openPopupWithoutUserGesture` became `true` by
  default; Firefox for Android; Safari.
- Filling: the spike has no fill path, so "never fills" holds by construction
  here and must be tested again in E-05 (T-03 `mustNot`).

## Reproduce

```sh
cd spikes/f03h
npm ci --ignore-scripts
node build.mjs                                     # dist/chromium, dist/firefox
node harness/measure.mjs                           # all envs, ~25 min; writes results/*.json
node harness/measure.mjs --env chromium --only G01,P-modal    # a subset, merged into results/
node harness/measure.mjs --env chromium,firefox --headed --only G01,G06  # headed subset
node harness/summary.mjs                           # results/summary.md
```

Needs Playwright's Chromium 1259 and Firefox 1586 in the Playwright cache
(`npx playwright install chromium firefox` from `apps/extension`, or `just
ext-browsers`). On macOS the ADR 0008 Firefox wrapper is used when
`target/playwright-firefox-macos/firefox` exists. The harness starts the T-03
server and the control server (port 47990) itself, waits while other
processes hold the fixed T-03 ports, and stops every browser and server it
starts.
