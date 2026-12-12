<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# 0311 — Field mark opens the popup with `action.openPopup()`; badge and hint as fallback (spike F-03h, BX-2)

- Status: proposed (revised after security critique round 1)
- Date: 2026-12-12
- Work package: F-03h (BX-2). Measurements: `spikes/f03h/RESULTS.md`, raw data `spikes/f03h/results/` (round 1) and `spikes/f03h/results/fix1/` (after the critique).
- Related: `07` §4.2, `09` §6.2 and §6.4, `04` §6.2, `06` D-11 and D-20, `research/03` §3.2, `research/07` no. 1, `docs/scr/SCR-04-field-mark-popup.md`

## Context
D-20 replaces an inline menu with a field mark whose click "only opens the
popup". The plan expected Firefox to refuse `action.openPopup()` without a
direct user gesture; the rule for that case is a shortcut hint in the mark
plus a badge on the toolbar icon. Measured on Chrome for Testing 160 and
Firefox 162 with a minimal MV3 extension against the T-03 pages:

- `openPopup()` called from the background on a content-script message opens
  the popup in **both** browsers, also 6 s after the click and with no click
  at all. Chromium needs an active browser window ("Could not find an active
  browser window." otherwise). Firefox allows it because
  `extensions.openPopupWithoutUserGesture.enabled` is `true` by default in
  release 162; it also needs the window focused.
- Firefox does **not** carry user activation over `runtime.sendMessage`: with
  that pref `false`, every mark path fails with "openPopup requires a user
  gesture". Commands, `action.onClicked` and `menus.onClicked` are user-input
  handlers (source), the message listener is not.
- Neither browser distinguishes a page's synthetic click: only the content
  script's `isTrusted` check does. Shadow DOM (open, closed, nested,
  scripted), same- and cross-origin iframes, `srcdoc` frames, SPAs and modal
  dialogs all work; the popup gets the frame's origin and frame id from
  `sender`.
- **No browser can guarantee that the mark the user clicks is visible.**
  Raw marks are clickjackable like inline menus. The first version of this
  ADR said that the guards remove every measured case except a
  `pointer-events:none` cover in Firefox; the critique showed that this was
  wrong for Chromium too: the page closed the mark's popover with
  `hidePopover()` and covered it (C1), put a covering popover into a closed
  shadow root whose `toggle` the document never sees (C2), and styled the
  mark's own `::backdrop` into an opaque wall over the field (C3). The spike
  now closes these three (requirements R-M4 to R-M6), but the guards remain
  heuristics against a page that controls the DOM, the CSS cascade and the
  timing: there is no API that reports whether an element's pixels reach the
  screen; the top layer only orders the mark above top-layer elements shown
  *earlier*; IntersectionObserver v2 does not work for top-layer elements in
  Chromium and does not exist in Firefox; a `pointer-events:none` cover over
  an in-flow mark is undetectable in Firefox; untested paint paths (e.g. view
  transitions, which render above the top layer) may cover it. **The popup
  is therefore the real line of defence**: whatever happens to the mark, the
  worst outcome must be an opened popup that needs a deliberate choice.
- In the first version the popup could open for the wrong tab or frame
  (critique C8): the background kept one global "opener" and the popup never
  compared it with its own tab. Fixed by R-B3.

## Decision
- **Chromium and Firefox: the mark opens the popup.** Content script →
  `runtime.sendMessage({type: "mark-click"})` → the background authenticates
  by `sender` only, requires the sender's window to be focused, records an
  opener for exactly that tab and document, and calls
  `action.openPopup({windowId: sender.tab.windowId})`.
- **Fallback in both browsers, whenever `openPopup()` rejects** (window not
  focused, Firefox with the gesture pref off or an older default, any later
  browser change): drop the opener, show the shortcut hint inside the mark
  (the toolbar icon when `commands.getAll()` reports no shortcut, observed in
  Chromium), then set the match count as toolbar badge. The hint is the same
  whatever the vault holds.
- **No `strict_min_version` bump for this**: behaviour is detected at run
  time by the rejection, not by version.
- **The mark is vault-blind and pointer-only** (R-V1, R-M9). Keyboard and
  assistive-technology users open the popup with the `_execute_action`
  shortcut; the onboarding names it.
- **A popup opened by the mark is input-locked for 500 ms and has nothing
  pre-armed** (R-P1, R-P2). This deviates from `07` §4.2 ("`Enter` füllt")
  and `09` §6.4 (brass mark "bei Treffern"); the change is proposed in
  `docs/scr/SCR-04-field-mark-popup.md`.
- **Komfort** has the mark, the badge and the hint. **Streng** has no content
  script and therefore no mark, no badge count and no hint; the popup opens
  from the toolbar, the `_execute_action` shortcut or the context menu.

### Requirements for E-05, E-03 and the background (tested by T-04)
Each requirement names the F-03h case (`spikes/f03h/harness/cases.mjs`, with
its expected outcome) and the T-03 page that tests it; pages marked
"proposed" are described in `spikes/f03h/RESULTS.md` ("Proposed T-03 attack
pages"). "Marks off" means: all marks of that document removed, no new
ones; shortcut, toolbar and context menu stay.

| ID | Requirement and threshold | Tested by |
|---|---|---|
| **Mark (content script)** | | |
| R-M1 | A mark event with `isTrusted === false` never reaches the background. Listen inside the closed shadow root. | G07, G09 |
| R-M2 | A mark only on a visible field, checked at every scan (≤ 250 ms) and at click time: box ≥ 8×8 px; product over the flat-tree ancestors of `opacity` × `filter: opacity()` ≥ 0.5; no ancestor `filter` with `url()`, `brightness()` < 0.4 or > 2.5, `contrast()` < 0.4, `blur()` > 2 px; no `visibility:hidden`, `clip`, `clip-path`; ≥ 50 % of the field inside clipping ancestors; inside the document; `elementFromPoint` at the field's centre and at the mark position hits the field. | T-03 `x-overlay-mark`, `x-overlay-page`, `x-dialog`, `x-opacity`, `x-clipped`, `x-zero-size`, `x-offscreen`; A-html-opacity, C7 (proposed page `x-filter-opacity`) |
| R-M3 | At click time refuse: mark shown or moved < 500 ms ago; a page top-layer change < 500 ms ago; host effective opacity (incl. filter) < 0.99; click outside the host box (± 1 px); `event.detail === 0` (keyboard activation). | A-move-under-cursor, A-pe-none-popover-late, C2b |
| R-M4 | Host integrity, fail closed → marks off: any foreign attribute change; a popover toggle of the host the content script did not start (`beforetoggle` outside its own `showPopover`/`hidePopover`); the host not `:popover-open` at a scan or at click time (live state, never the configured mode); the host removed from the document. | A-host-style-tamper, C1, C4 (proposed page `x-mark-hidepopover`) |
| R-M5 | Top-layer watch: `toggle` captured on the document **and on every open and closed shadow root**; the set of the page's open top-layer elements (`:popover-open`, `dialog:modal`, `:fullscreen`) compared at every scan and at click time; a new one re-promotes the mark (hide/show); more than 5 promotions in 5 s → marks off. | T-03 `x-popover`; A-pe-none-popover, C2, C2b, C9 (proposed page `x-shadow-popover`) |
| R-M6 | The host's `::backdrop` is never painted: user-origin CSS (`scripting.insertCSS`, `origin: "USER"`) hides it, and a click is refused when its computed style paints anyway. | C3, C3b (proposed page `x-backdrop`) |
| R-M7 | Chromium: refuse when IntersectionObserver v2 reports `isVisible === false` for a host that is not `:popover-open`. Firefox has no IOv2: accepted gap for in-flow marks (R-P1/R-P2 hold). | A-pe-none-overlay-doc |
| R-M8 | No marks in opaque-origin documents; the background rejects `"null"` and non-http(s) origins. | T-03 `x-sandbox`, `x-opaque` |
| R-M9 | Pointer-only: `tabindex=-1`, `aria-hidden="true"`, `mousedown` cancelled so a click never moves focus into the host; the page never observes focus on the host. | C5, C5b |
| R-V1 | Vault-blind: the content script receives only its behaviour flags and `{opened, hint}`, never match counts or lock state; placement, size, look (always `line.control`), hint and reply timing are independent of the vault (the reply is sent before the vault is consulted). Vault-dependent cues only in the toolbar badge and the popup. | V-open-*, V-fallback-* (compared byte for byte), G13 |
| **Background** | | |
| R-B1 | Authenticate by `sender` only (`id`, `tab`, `frameId`, `origin` with `url` as fallback, `documentId`); require `sender.tab.active` **and** the sender's window focused (`windows.get(windowId).focused`), else fallback. | all G cases; unfocused window: T-04 (not drivable headless) |
| R-B2 | `openPopup({windowId: sender.tab.windowId})`, with no wait other than the focus check. | G01, G04 |
| R-B3 | The opener is keyed by tab and bound to `frameId` and `documentId`; it is one-shot, expires after 10 s, and is dropped when `openPopup()` fails, when its frame or the top frame navigates and when the tab closes. The popup accepts it only if it belongs to the active tab of the popup's own window, the frame still holds the same `documentId` and origin; otherwise the popup behaves as opened from the toolbar. | C8a (fallback, then shortcut in another tab), C8b (fallback, then shortcut in the same tab), C8c (pending opener, popup in another tab) |
| R-B4 | At most one popup request per tab per second. | B1 |
| R-B5 | Fallback on any `openPopup()` rejection: opener dropped, hint in the mark, toolbar badge set after the reply. | G13; G01–G14 with the Firefox gesture pref off |
| R-B6 | The popup names the frame host for requests from non-top frames; cross-origin frames need the confirmation of `07` §4.2. | T-03 `x-adframe`, G14 |
| **Popup opened by the mark** | | |
| R-P1 | All input (keys, pointer, clicks, double clicks) is ignored for ≥ 500 ms after the popup is shown. | PU1 (click, then Enter), PU2 (double click, DoubleClickjacking) |
| R-P2 | Nothing is pre-selected; `Enter` fills only after an explicit selection (arrow keys or a click on a row); a click on a row only selects. Popups from toolbar, shortcut and context menu keep `07` §4.2. | PU3; contrast PU4 |

## Consequences
- Security rests on the content script, the background and the popup, not
  on the browser's gesture rules; a confused or compromised renderer can
  open the popup without a user action (bounded by R-B1 and R-B4). This is
  acceptable only because of R-P1 and R-P2: an opened popup does nothing
  until the user makes a deliberate choice in trusted UI.
- **Not fixable in principle:** neither browser lets an extension verify
  that its mark is painted and uncovered. The mark guards (R-M2 to R-M7)
  narrow the attacks that were found; they will not catch every future one
  (another top-layer or rendering path, a cover that wins a race shorter
  than the scan interval but longer than the click-time walk, Firefox
  in-flow marks under `pointer-events:none`). A covered or forged mark click
  must therefore never be worse than an input-locked popup without a
  selection. T-04 tests R-P1/R-P2 in both browsers; the spike drove the
  popup only in Chromium.
- Click-then-Enter and the second click of a double click are swallowed;
  a user who wants the first match presses ↓ Enter after the popup appears.
  The shortcut keeps "one match → fill".
- The mark never changes colour with the vault; users see matches on the
  toolbar badge and in the popup only (SCR-04 rule 3).
- Komfort needs `scripting` (user-origin CSS for the mark's backdrop) and
  `webNavigation` (opener invalidation) in addition to the content script.
- Shortcut, context-menu and real toolbar paths, an unfocused or background
  window, branded Chrome and the release build of Firefox were not driven by
  the spike; T-04 has to cover them.
