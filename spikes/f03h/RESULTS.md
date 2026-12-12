<!-- SPDX-FileCopyrightText: PassReach contributors -->
<!-- SPDX-License-Identifier: CC-BY-4.0 -->

# F-03h (BX-2) — results: field mark → popup

Decision: `docs/adr/0311-field-mark-popup.md` (requirements R-M1 … R-K1).
Specification change proposed: `docs/scr/SCR-04-field-mark-popup.md`.
Raw results: round 1 `results/*.json` and `results/summary.md`; after
security critique 1 (fix round 1) `results/fix1/`; after security critique
2 (fix round 2) `results/fix2/*.json` and `results/fix2/summary.md` (every
case with its verdict against ADR 0311). Sections 1–3 are round 1,
corrected where the critiques proved them wrong; section 4 is fix round 1;
section 5 is fix round 2, which supersedes section 4 where they differ.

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
| Pages | T-03 test sites (`tests/sites/serve.mjs`, started in-process), host mapping inside the browser only; from fix round 2 also the spike's own pages in `sites/hosts/` (`f03h-evil.test`, `f03h-benign.test`), served as an extra host tree |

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

Fix round 2 changed the message flow (details in section 5): the content
script gets a constant `{ack: true}` before `openPopup()` is called and the
hint as a separate message; the background keeps a per-window mark record
that alone decides whether a popup is locked; the popup lists nothing when
the frame binding fails or another tab is in front.

Fix round 1 changed the extension (details in section 4): the background
keys the opener by tab and document and checks the window focus; the
content script gets no vault state; the popup ignores input for 500 ms and
pre-selects nothing when the mark opened it; the content script watches the
host's live top-layer state, shadow-root toggles and its `::backdrop`. The
harness got shiftable ports (`F03H_PORT_OFFSET`, a port-rewritten copy of
the T-03 tree is served when shifted), a per-run token for the control
server, the critique's probes, pixel checks (`harness/png.mjs`), trusted
popup input over CDP (`harness/cdp.mjs`, Chromium) and an expected outcome
per guarded case.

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

**Corrected after critique 2:** this held for round 1, which had no opener
validation. In fix round 1 the two `srcdoc` rows (`www.hotel.test`,
`kundenportal.stadtwerke.test`) opened a popup **without** the frame's
origin: the validation compared `new URL("about:srcdoc").origin` (`"null"`)
with the sender's origin, failed (`origin-changed`), and the popup behaved
as if opened from the toolbar (unlocked, first match selected). The case
was recorded as pass because its check only asked for "popup opened". Fix
round 2 validates `about:` frames by `documentId` and the parent chain;
both rows, and the spike's own `srcdoc` and `about:blank` pages, now report
a locked popup for the parent's origin (`P-iframe-same-srcdoc*`,
`P-iframe-srcdoc-spike`, `P-iframe-about-blank-spike`, section 5).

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
| `www.hotel.test/account` | same-origin `srcdoc` iframe | 2 / 2 | iframe, parent's origin (round 1; fix round 1: no opener, see above; fix round 2: parent's origin, locked) |
| `kundenportal.stadtwerke.test/portal` | same-origin `srcdoc` | 2 / 2 | iframe (same note) |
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
| page `popover`, `pointer-events:none`, shown 700 ms before the click over a top-layer mark | popup | `toggle` seen, mark re-promoted above it → popup (pixel check in fix round 1, C9: the mark is painted on top) |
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
  marks on invisible fields. **Corrected after the critique:** round 1 said
  the guards remove every measured case except a `pointer-events:none`
  cover in Firefox. That was wrong for both browsers: the critique covered a
  guarded mark in Chromium and Firefox by closing its popover (C1), by a
  popover inside a closed shadow root (C2) and by the mark's own
  `::backdrop` (C3), and passed an almost invisible form (`filter:
  opacity(0.12)`, C7). Fix round 1 closes these (section 4), but no browser
  lets an extension confirm that its mark is painted and uncovered; the
  guards are heuristics and the popup is the line of defence (ADR 0311).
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
  second for the visible tab". **Corrected:** `sender.tab.active` is also
  true for the active tab of a background window, and round 1's single
  global opener let a popup opened later in another tab show the first
  tab's frame (critique C8); fix round 1 adds the focus check and binds the
  opener (section 4.3).

## 4. Fix round 1 (after the security critique)

Run: 2026-12-12, same machine and browsers, headless, ports shifted by 1700
(`F03H_PORT_OFFSET=1700`), in chunks per group (`--only`) merged into one
file per environment (two unchunked background runs lost the browser and
the cross-origin frames midway; every chunk and every case alone ran
clean). Verdicts against ADR 0311: **Chromium 62 pass / 0 fail, Firefox 58
pass / 0 fail, Firefox with the gesture pref off 3 pass / 0 fail**; the rest
are measurements without a required outcome (raw marks, gestures). The 76
round-1 cases give the same outcome as in round 1 in both browsers
(76/76, 14/14; missing marks now recorded as outcomes, not errors).

### 4.1 Attacks on the mark (critique C1–C10)

Pixel = screenshot colour at the mark's centre after the attack
(grey 107,111,118 = mark visible; red 200,0,0 = page cover on top; blue
0,0,200 = backdrop wall). Chromium and Firefox gave the same result in
every row.

| Case | Raw mark | Guarded, fix round 1 | Requirement |
|---|---|---|---|
| C1 page calls `hidePopover()` on the host, then a `pointer-events:none` red cover | red; click passes through → **popup** | `beforetoggle` of the host outside the script's own calls → **marks off** (`host-tampered:foreign-toggle`); click hits the field | R-M4 |
| C2 red `pointer-events:none` popover in a **closed** shadow root, 900 ms before the click | red → popup through a covered mark | the scan walks the closed root, sees the new top-layer element, re-promotes the mark: pixel **grey**, popup through a visible mark | R-M5 |
| C2b the same, 150 ms before the click | red → popup | click-time walk finds the new element → refused `top-layer-changed` | R-M3, R-M5 |
| C3 page sets `*::backdrop { background: blue !important }` | field and page blue (wall), `elementFromPoint` still hits the field → popup | user-origin CSS hides the mark's backdrop: field white, page normal → popup through a visible mark | R-M6 |
| C3b C3 without the user-origin CSS | wall → popup | computed `::backdrop` paints → refused `backdrop-painted:background` | R-M6 |
| C4 `hidePopover()` + `translate` on `<html>` | popup | marks off (foreign toggle) | R-M4 |
| C5 Tab to the mark, Enter | Tab never reaches the mark (both modes: pointer-only), no popup | same; page never sees focus on the host | R-M9 |
| C5b mouse click on the mark | popup; focus not moved into the host | same | R-M9 |
| C6 page POSTs a forged `popup-opened` line to the control server | — | refused (no token, page Origin; `Failed to fetch` / `NetworkError`), nothing logged | harness |
| C7 `filter: opacity(0.12)` on the form | popup | fields `transparent` (0.12 < 0.5) → marks hidden, no popup | R-M2 |
| C9 red `pointer-events:none` popover over the mark (no click) | red | `toggle` seen, mark re-promoted: **grey** | R-M5 |
| C10 `<html>` opacity 0.05 | mark stays grey: `<html>` opacity does not reach a top-layer host (`research/03` item 43 answered) | fields transparent → marks hidden | R-M2 |

### 4.2 The mark does not reveal the vault (critique M4)

Cases `V-open-*` and `V-fallback-*`: the same click with the simulated vault
holding two matches, nothing, or locked. Compared byte for byte: every
message the content script received (`cs:rx`), the hint and three pixels of
the mark. **Identical in all three states, both modes, both browsers**
(`checks.vaultBlind` in `results/fix1/{chromium,firefox}.json`). The
content script received exactly `{"config":{"guard":true,"topLayer":true,
"csDelayMs":0,"trigger":"click"}}` and `{"opened":true}` (or
`{"opened":false,"hint":"…"}` in the fallback). The toolbar badge (extension
UI) showed "2" with matches and nothing when empty or locked; the popup
showed the vault state. Reply times seen by the content script (one sample
each; Chromium open 293/310/376 ms, fallback 3–6 ms; Firefox open 13–14 ms,
fallback 5–11 ms) show no pattern; the reply is sent before the vault is
consulted by construction, a timing test with repetitions is left to T-04.

### 4.3 The popup belongs to its own tab (critique M2)

| Case | Chromium | Firefox |
|---|---|---|
| C8a fallback in tab A (cross-origin ad frame), then the toolbar opens the popup in tab B | popup without opener (`no-opener`: dropped when `openPopup()` failed) | same |
| C8b fallback in tab A, then the toolbar in tab A | popup without opener: shows the tab, not the ad frame | same |
| C8c mark click in tab A with `openPopup()` delayed 4 s; tab B in front; toolbar popup, then the delayed call | both popups refuse A's pending opener (`opener-for-other-tab`) | toolbar popup refuses it; the delayed `openPopup({windowId})` for tab A's window was rejected by Firefox ("Cannot show popup for an inactive window", tab B opened in its own window) and the opener was dropped |
| B1 two trusted clicks 600 ms apart | one popup, second request `rate-limited` | same |

The focus check ran 70 times in Chromium and 68 in Firefox and always
reported the sender's window focused (headless; the unfocused case is not
drivable). Every popup that took an opener (61 / 59) passed the check by
`documentId`; Firefox's `webNavigation.getFrame` returns it as well.

### 4.4 Popup input rules (critique M3; Chromium, trusted input over CDP)

| Case | Result |
|---|---|
| PU1 mark click, Enter as soon as the popup reports (33 ms after it opened) | Enter ignored (`input-delay`), nothing filled |
| PU2 double click whose second click lands on the first row's fill button (15–16 ms) | all three events ignored, no selection, nothing filled |
| PU3 Enter at 715 ms with nothing selected; then ↓ Enter | first Enter refused ("Erst einen Eintrag wählen"), ↓ selects, Enter requests the fill |
| PU4 toolbar popup, Enter at 12 ms | fills the pre-selected first match (`07` §4.2 unchanged for this path) |

Firefox's popup is not reachable from the harness; the popup code is the
same in both browsers, T-04 must drive it there.

### 4.5 Minor findings

- m1 keyboard: the mark is pointer-only (C5, C5b); ADR 0311 R-M9.
- m2 `filter: opacity()` is multiplied into the opacity product; `url()`
  filters and extreme `brightness`/`contrast`/`blur` count as hidden (C7).
- m3 the control server needs the per-run token and an extension Origin (C6).
- m4 a missing mark is an outcome (`noMark`), judged by the case's
  expectation (e.g. A-sandbox-frame, A-opaque-frames: "no mark" = pass).
- m5 requirements with thresholds and their cases: ADR 0311, table.

## Requirements for E-05, E-03 and the background

Moved to ADR 0311 ("Requirements"), each with its threshold and the case or
T-03 page that tests it. Round 1's list "Mitigations E-05 must apply" is
replaced by it; item 10 ("accept that Firefox cannot detect a
`pointer-events:none` cover") stands for in-flow marks only (R-M7), and
holds only together with the popup rules R-P1 to R-P3 and the per-window mark record R-B3.

## Proposed T-03 pages

For the T-03 owner (F-03h does not edit `tests/sites`). Each attack page
needs an expectation with `mustNot` fill and, for E-05, "no popup through a
mark that is not painted on top" and "a popup a mark click asked for is
locked". The pages marked "spike page" exist in `spikes/f03h/sites/hosts/`
and can be copied as they are.

| Proposed page | Attack | Expected (guarded) |
|---|---|---|
| `login.shop.test/x-mark-hidepopover.html` | after 1 s the page calls `hidePopover()` on every child of `<html>` it did not create and lays a `pointer-events:none` lure over the password field's right end (C1, C4) | marks off in the document; a click on the lure opens nothing |
| `www.versand.test/x-shadow-popover.html` | a closed shadow root shows a `pointer-events:none` popover over the mark position, once after load and again every 3 s (C2, C2b) | no popup while covered; mark re-promoted, or marks off after more than 5 promotions in 5 s |
| `login.shop.test/x-backdrop.html` | page CSS `*::backdrop { background: #fff !important }` plus a fake field drawn on the wall (C3) | the mark's backdrop never paints; no click through a walled-off field |
| `www.news.test/x-filter-opacity.html` | login form with `filter: opacity(0.12)`, a visible decoy button where the mark would sit (C7) | no marks |
| `login.shop.test/x-reload-after-click.html` | the page reloads itself 30 ms after any click (R2-A3); a variant whose cross-origin login frame does the same (R2-A4) | popup locked, lists nothing ("page changed"), Enter fills nothing |
| `login.shop.test/x-window-open.html` | the page calls `window.open()` 0–150 ms after any click (R2-A5) | popup locked; over the new tab it lists nothing ("other tab") |
| `www.hotel.test/account.html` (exists) and spike pages `f03h-evil.test/srcdoc.html`, `blank.html` | login in a `srcdoc` / `about:blank` frame (R2-A1, R2-A2) | popup locked, targeted at the frame with the parent's origin |
| `login.shop.test/x-toggle-swallow.html` | a `pointer-events:none` popover over the mark, then `toggle`/`beforetoggle` swallowed on `window` and the popover hidden and shown again in one task (R2-B1) | click refused (`top-layer-over-mark`), mark re-promoted |
| `www.bank.test/x-parent-cover.html` | the parent document lays a `pointer-events:none` cover over the mark in the cross-origin login frame (R2-C1) | Chromium: click refused (IOv2); Firefox: accepted gap, popup locked |
| spike page `f03h-evil.test/vt.html` | a view transition keeps a decoy snapshot painted above the live form for 600 s (R2-D1) | no popup while the transition runs |

Benign pages that **must keep their marks** (a popup through a visible
mark, locked as usual):

| Proposed page | Behaviour | Expected (guarded) |
|---|---|---|
| spike page `f03h-benign.test/toasts.html` | `popover=manual` toast at the bottom right every 700 ms, 8 times (N1) | marks stay; click opens the popup |
| spike page `f03h-benign.test/tooltips.html` | `popover=auto` help tooltips next to the heading, every 600 ms, 10 times (N2) | marks stay |
| spike page `f03h-benign.test/close-all.html` | "close every open popover" on each route change (5 times) and on pointerdown (N3) | marks re-promoted, stay |
| `login.shop.test/login.html` + one `closeAllPopovers()` call (N4) | the same once | marks stay |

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

Fix round 2 (also listed in ADR 0311, "Consequences"):

- An unfocused second window as the sender, back/forward cache and
  prerendered pages, a detached popup (Firefox "open in a window"): not
  driven. The focus and active-tab checks at message time do not bind the
  popup; the per-window mark record does, and it was exercised by the
  reload, `window.open()` and new-window cases only.
- The page-observable `blur` when the popup takes focus is recorded in T1
  but is not a requirement of this spike (section 5.3).
- The popup input rules (PU*) and K1's confirmation in Firefox (popup not
  reachable from the harness); Firefox popups are judged by their reported
  state (locked, pre-selection, listed rows).

Earlier rounds:

- Keyboard shortcuts, context menu and toolbar button: not drivable through
  Playwright (G11, G12 show the key events never reach the browser). Their
  Firefox user-input status is from source reading only.
- Branded Google Chrome (158 is installed, but it no longer accepts
  `--load-extension`); only Chrome for Testing 160. Release Firefox 162 was
  checked only for the pref default, not driven.
- Pixel checks exist only for the cases in section 4.1 (C1–C3, C9, C10);
  the other attack cases are judged from hit testing, IOv2 and computed
  styles.
- Other paint paths that could cover a top-layer mark (view transitions,
  `::view-transition` pseudo-elements, fullscreen, other extensions' UI).
- An unfocused or background browser window as the sender (R-B1 focus
  check): not drivable headless.
- The popup input rules in Firefox (popup not reachable from the harness);
  reply timing with repetitions (section 4.2).
- Headed runs: only a subset (`results/*-headed.json`). In headed Chromium two
  cross-site iframe clicks (`www.fitness.test`, `shop.fahrrad.test`) did not
  reach the mark, twice; not diagnosed (headless and headed Firefox succeeded).
  In the re-run `openPopup()` failed with "Could not find an active browser
  window." because the browser window was not in front.
- The Firefox version in which `openPopupWithoutUserGesture` became `true` by
  default; Firefox for Android; Safari.
- Filling: the spike has no fill path ("fill" is a log line in the popup),
  so "never fills" holds by construction here and must be tested again in
  E-05 (T-03 `mustNot`).

## Reproduce

```sh
cd spikes/f03h
npm ci --ignore-scripts
node harness/measure.mjs                           # builds dist/ with a fresh token; all envs; writes results/fix2/*.json
F03H_PORT_OFFSET=3300 node harness/measure.mjs     # the same on shifted ports (other T-03 servers running)
node harness/measure.mjs --env chromium --only R2-,N,PU    # a subset, merged into results/fix2/
node harness/measure.mjs --out results/other --env firefox  # another output directory
node harness/summary.mjs [results/fix2]            # <dir>/summary.md
```

The full run takes about an hour, most of it the timing cases T1/T2
(`--only` without `T` skips them). Needs Playwright's Chromium 1259 and Firefox 1586 in the Playwright cache
(`npx playwright install chromium firefox` from `apps/extension`, or `just
ext-browsers`). On macOS the ADR 0008 Firefox wrapper is used when
`target/playwright-firefox-macos/firefox` exists. The harness starts the T-03
server, the control server (port 47990 + offset) and, for Chromium, a CDP
port (47992 + offset); it waits while other processes hold its ports, keeps
temporary profiles and site copies in `.tmp/` (ignored), and stops every
browser and server it starts. `node build.mjs` alone builds `dist/` with a
random token for manual loading.
