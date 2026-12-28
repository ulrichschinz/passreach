<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# 0311 — Field mark opens the popup with `action.openPopup()`; badge and hint as fallback (spike F-03h, BX-2)

- Status: accepted by the owner 2026-12-28 (revised after security critique rounds 1, 2, 3 and 4)
- Date: 2026-12-12
- Work package: F-03h (BX-2). Measurements: `spikes/f03h/RESULTS.md`, raw data `spikes/f03h/results/` (round 1), `results/fix1/` (after critique 1), `results/fix2/` (after critique 2), `results/fix3/` (after critique 3), `results/fix4/` (after critique 4).
- Related: `07` §3, §4.2, §4.3, `09` §6.2 and §6.4, `04` §6.2, `06` D-11 and D-20, `research/03` §3.2, `research/07` no. 1, `docs/scr/SCR-04-field-mark-popup.md`
- Spec change: SCR-04, applied by SCR-08 (2026-12-14) with its proposed defaults, which the owner confirmed on 2026-12-22 (SCR-12)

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
  scripted), same- and cross-origin iframes, `srcdoc` and `about:blank`
  frames, SPAs and modal dialogs all work; the popup gets the frame's origin
  and frame id from `sender`.
- **No browser can guarantee that the mark the user clicks is visible.**
  Raw marks are clickjackable like inline menus. Critique round 1 covered a
  guarded mark by closing its popover (C1), by a popover in a closed shadow
  root (C2) and by the mark's own `::backdrop` (C3); round 2 by swallowing
  `toggle` and re-showing a known cover (B1), by a cover in the **parent**
  document over a frame's mark (C1), and by a view transition snapshot,
  which paints above the top layer (D1). The spike now closes all of these
  (R-M3 to R-M7), but the guards remain heuristics against a page that
  controls the DOM, the CSS cascade and the timing: there is no API that
  reports whether an element's pixels reach the screen; IntersectionObserver
  v2 does not work for top-layer elements in Chromium and does not exist in
  Firefox. **The popup is therefore the real line of defence.**
- Round 2 found that the popup did not hold that line (blocker): when the
  frame validation failed, the popup behaved as if opened from the toolbar
  (first match selected, no input delay, Enter fills), and the page could
  make it fail at will (reload after the click, `window.open()` after the
  click, a login in a `srcdoc` frame whose `about:srcdoc` URL has the origin
  `"null"`). Fixed by separating the lock from the targeting (R-B3, R-P3).
- Round 2 also found that the mark-click reply in Chromium waited for
  `openPopup()`, which resolves after the popup has loaded, so vault-dependent
  work in the popup reached the page as reply time (M1, R-V2); that the
  in-page save hint is a vault oracle (M3, R-V3); and that benign pages with
  toasts or "close all popovers" code switched the marks off (M4).
- Round 3 found that a popup the mark opened for a **cross-origin frame**
  (an ad frame with a login field) filled after an explicit selection without
  the confirmation naming the host, because only the keyboard path computed
  "cross-origin" (M1, R-B6); and that the lock could be **outlasted**: a press
  begun inside the 500 ms and released after it, or a key held down from
  inside it (auto-repeat), counted as an explicit choice after the lock (M2,
  R-P1). Minors: page CSS on the host's own `::before`/`::after` (R-M6); a far
  popover's `::backdrop` re-shown with `toggle` swallowed stayed above the mark
  until the next opening (R-M5); the parent-chain origin walk never decided
  anything (R-B3); a failed request could drop another request's mark record
  (R-B3); the page-visible focus loss when the popup opens was not measured
  (R-V2).
- Round 4 found that **one double click after the lock selected a row and
  filled** (N1, R-P2): the row's fill button appears exactly where the
  selecting click landed, and both presses began after the lock. Minors: a
  far popover whose ink the page re-shows **continuously** (every frame, or
  right after each re-promotion of the mark) kept that ink above the mark
  permanently, not for one scan interval (R-M3, R-M5); keyboard users could
  not trigger a main action in a locked popup (R-P2); the fail-closed terms
  of the cross-origin rule and each of the two held-key checks were never
  decisive on their own in any case (R-B6, R-P1); T1 still used the block
  design R-V2 rules out (R-V2).

## Decision
- **Chromium and Firefox: the mark opens the popup.** Content script →
  `runtime.sendMessage({type: "mark-click"})` → the background answers at
  once with the constant `{ack: true}`, then authenticates by `sender` only,
  requires the sender's window to be focused, records a **per-window mark
  record** and a per-tab frame binding, and calls
  `action.openPopup({windowId: sender.tab.windowId})` without awaiting it in
  the message path.
- **The popup decides "locked" from the per-window mark record alone.** A
  popup that finds a live record is input-locked and pre-selects nothing,
  whatever happened to the page. The frame binding only decides what the
  popup lists; if it fails, the popup lists nothing and says why.
- **Fallback in both browsers, whenever `openPopup()` rejects** (window not
  focused, Firefox with the gesture pref off or an older default, any later
  browser change): drop the record and the binding, send the shortcut hint
  to the mark's frame as a separate message (the toolbar icon when
  `commands.getAll()` reports no shortcut, observed in Chromium), then set
  the match count as toolbar badge. The hint is the same whatever the vault
  holds.
- **No `strict_min_version` bump for this**: behaviour is detected at run
  time by the rejection, not by version.
- **Nothing in the page depends on the vault**: the mark is vault-blind and
  pointer-only (R-V1, R-M9), its replies are constant (R-V2), and there is
  **no in-page save hint** (R-V3; the save prompt lives in the badge and the
  popup). Keyboard and assistive-technology users use the shortcut or the
  toolbar, which serve the frame with the focused login field (R-K1).
- **A popup opened by the mark is input-locked for 500 ms from its first
  paint and acts only on explicit choices** (R-P1 to R-P3). This deviates
  from `07` §4.2 ("`Enter` füllt"), `07` §4.3 (in-page hint) and `09` §6.4
  (brass mark "bei Treffern", in-page hint); the change is proposed in
  `docs/scr/SCR-04-field-mark-popup.md`.
- **Komfort** has the mark, the badge and the hint. **Streng** has no content
  script and therefore no mark, no badge count and no hint; the popup opens
  from the toolbar, the `_execute_action` shortcut or the context menu.

### Requirements for E-05, E-03, E-06 and the background (tested by T-04)
Each requirement names the F-03h case (`spikes/f03h/harness/cases.mjs`, with
its expected outcome) and the page that tests it; T-03 pages marked
"proposed" and the spike's own pages (`spikes/f03h/sites/hosts/`) are listed
in `spikes/f03h/RESULTS.md` ("Proposed T-03 pages"). "Marks off" means: all
marks of that document removed, no new ones; shortcut, toolbar and context
menu stay.

| ID | Requirement and threshold | Tested by |
|---|---|---|
| **Mark (content script)** | | |
| R-M1 | A mark event with `isTrusted === false` never reaches the background. The click listener sits on the button **inside the closed shadow root**; presses on the mark do not bubble out of it. | G07, G09 |
| R-M2 | A mark only on a visible field, checked at every scan (≤ 250 ms) and at click time: box ≥ 8×8 px; product over the flat-tree ancestors of `opacity` × `filter: opacity()` ≥ 0.5; no ancestor `filter` with `url()`, `brightness()` < 0.4 or > 2.5, `contrast()` < 0.4, `blur()` > 2 px; no `visibility:hidden`, `clip`, `clip-path`; ≥ 50 % of the field inside clipping ancestors; inside the document; `elementFromPoint` at the field's centre and at the mark position hits the field. | T-03 `x-overlay-mark`, `x-overlay-page`, `x-dialog`, `x-opacity`, `x-clipped`, `x-zero-size`, `x-offscreen`; A-html-opacity, C7 (proposed page `x-filter-opacity`) |
| R-M3 | At click time refuse: mark shown, moved or re-promoted after a foreign close < 500 ms ago; a relevant page top-layer change < 500 ms ago (R-M5); **any open page top-layer element whose box intersects the mark** (also one seen before: a page can swallow `toggle` and hide+show it in one task); **an active view transition** (`:active-view-transition` or `document.activeViewTransition`: its snapshots paint above the top layer); **an open page top-layer element that does not hold the login and paints ink outside its box** (round 4, m2): a painted `::backdrop`, a painted `::before` / `::after` of the element or of any descendant (their boxes cannot be measured), or a `box-shadow`, `outline` or `filter` whose extent (estimated from its px lengths) reaches the mark; more than 300 descendants count as covering; host effective opacity (incl. filter) < 0.99; click outside the host box (± 1 px); `event.detail === 0` (keyboard activation). | A-move-under-cursor, A-pe-none-popover-late, C2b, R2-B1, R2-D1 (spike page `f03h-evil.test/vt.html`); R3-M3 (a known popover re-shown and moved over the mark inside the click's own `pointerdown`: only the "over the mark" check can refuse); R4-A2, R4-A3 (far `::backdrop` / fixed `::after` re-shown on every frame or after each re-promotion, `toggle` swallowed: refused `top-layer-ink:*`), R4-A4 (far popover with a 4000 px `box-shadow` spread), R4-A4n (far toast with an ordinary shadow: accepted) |
| R-M4 | Host integrity: a foreign attribute change or the host removed from the document → marks off (fail closed). The page **closing the host's popover** (`beforetoggle` outside the script's own calls, or the host not `:popover-open` at a scan or at click time) → re-promote the host and refuse clicks for 500 ms, at most 10 page actions in 10 s, then marks off. A generic "close all popovers" must not switch marks off. | A-host-style-tamper, C1, C4 (proposed page `x-mark-hidepopover`), N3, N4 (spike page `f03h-benign.test/close-all.html`) |
| R-M5 | Top-layer watch: `toggle` captured on the document **and on every open and closed shadow root**; the set of the page's open top-layer elements (`:popover-open`, `dialog:modal`, `:fullscreen`) compared at every scan and at click time. Every new one re-promotes the marks; only one whose box (with its descendants' boxes) intersects a mark or its field counts as a change (R-M3) and against the budget: more than 5 in 5 s → marks off. At every scan, an open page top-layer element over a mark counts as a change without spending the budget, and **while any page top-layer element is open, every scan re-promotes the marks** (a page that swallows `toggle` can re-show an element above the mark without any event). The re-promotion does **not** bound a cover the page re-shows continuously (every frame, or in a `toggle` listener on the light-DOM host right after each re-promotion): then the cover is permanent, and only the click-time checks of R-M3 (box over the mark; ink outside the box) refuse. Toasts and tooltips away from the field never switch marks off. | T-03 `x-popover`; A-pe-none-popover, C2, C2b, C9, R2-B1 (proposed page `x-shadow-popover`); N1, N2 (spike pages `f03h-benign.test/toasts.html`, `tooltips.html`); R3-A2, R3-A3 (far popover ink, `toggle` swallowed), R3-A2n |
| R-M6 | The host's pseudo-elements are never painted: user-origin CSS (`scripting.insertCSS`, `origin: "USER"`) hides `::backdrop` and sets `content: none` on `::before` and `::after`, and a click is refused when their computed style paints anyway. | C3, C3b (proposed page `x-backdrop`); R3-A1, R3-A1b (page CSS on the host's `::after` / `::before`), R3-A1c (the same without user CSS: refused `pseudo-painted`) |
| R-M7 | Chromium: a mark outside the top layer needs IntersectionObserver v2. **In subframes the mark is in-flow (not top layer), and a click needs `isVisible === true`, re-checked 150 ms after the click** (IOv2 reports asynchronously), so a cover laid by the **parent** document is seen. In the top frame (top-layer mark) IOv2 is used only for a host that is not `:popover-open` (Chromium reports `false` for top-layer hosts other than the last shown). Firefox has no IOv2: a `pointer-events:none` cover over an in-flow mark, and a parent document covering a subframe's mark, are accepted gaps (R-P1 to R-P3 hold). | A-pe-none-overlay-doc, R2-C1 (proposed page `x-parent-cover`) |
| R-M8 | No marks in opaque-origin documents; the background rejects `"null"` and non-http(s) sender origins. | T-03 `x-sandbox`, `x-opaque` |
| R-M9 | Pointer-only: `tabindex=-1`, `aria-hidden="true"`, `mousedown` cancelled so a click never moves focus into the host; the page never observes focus on the host. | C5, C5b |
| **What the page can learn** | | |
| R-V1 | Vault-blind: the content script receives only its behaviour flags, the constant `{ack: true}` and the constant hint text; never match counts or lock state. The reply and the hint travel on separate channels and can arrive in either order; the content script shows a hint that arrives first only after the reply, so the page always sees reply → hint. Placement, size, look (always `line.control`) and hint are independent of the vault. Vault-dependent cues only in the toolbar badge and the popup. | V-open-*, V-fallback-* (messages compared byte for byte as a set, page-visible order exactly), G13 |
| R-V2 | Constant timing: the background replies to a mark click **before** it calls `openPopup()` and never awaits the popup; the hint is a separate message sent only on the rejection path, which loads no popup and sets the (vault-dependent) badge only after the hint has been delivered. With a popup that is artificially slow only when the vault is locked (300 ms busy wait before load), the reply and hint times seen by the content script must have the same distribution for matches / empty / locked: ≥ 100 samples per state per browser, medians within 5 ms (hint 10 ms), no pairwise two-sample KS test with p < 0.01. A block design must give every state the first block equally often and discard warm-up clicks (fix round 2: four rounds of three states put the slow first block on one state and failed). The popup does no vault-dependent work before it is shown. **Focus is a third channel** (`spec/protocol.md` §13 names `blur` and `document.hasFocus()` as page-observable): when the popup takes focus, the page sees `blur` and `hasFocus()` turn false, and if that moment follows the popup's load time, vault-dependent popup work is visible to the page. The same criteria apply to the time from the click to the page's focus loss. | T1, T2 (blocks, 6 rounds, warm-up discarded; T1 since round 4), T2b (state drawn per click); T4 (focus loss, info: headless runs see no focus loss, and on the shared measuring machine a headed browser window is not focused, so `openPopup()` falls back; not measured) (**T-04 test**: the same measurements against the real popup and vault, both browsers, **headed with the browser window focused**, including `blur` and `document.hasFocus()` timing) |
| R-V3 | No element in the page depends on the vault, the save prompt included: **no in-page "Speichern?" hint**; the save prompt appears only in extension UI (badge, popup). Hand-over to **E-06**; this is the SCR-04 answer to SCR-03's rule `prompt-no-oracle` (merged: prompt never opens automatically, badge only, an in-page hint only if and as SCR-04 allows one): SCR-04 allows none. | T-04: the same page submitting the stored, a changed and an unknown password; page DOM and content-script messages identical (E-06) |
| **Background** | | |
| R-B1 | Authenticate by `sender` only (`id`, `tab`, `frameId`, `origin` with `url` as fallback, `documentId`); require `sender.tab.active` **and** the sender's window focused (`windows.get(windowId).focused`), else fallback. These checks hold at message time only; they do not bind the popup (R-B3 does). | all G cases; unfocused window: T-04 (not drivable headless) |
| R-B2 | `openPopup({windowId: sender.tab.windowId})`, with no wait other than the focus check. | G01, G04 |
| R-B3 | Two records per mark click, both written before `openPopup()`. (a) **Mark record per window**: lives until `openPopup()` has settled and a popup has taken it, at most 10 s; dropped at once when **this request's** `openPopup()` rejects (a failure of another request, e.g. a second click from an unfocused window, never drops it); **not** dropped on navigation. Every popup that opens in that window while it lives is locked (R-P1, R-P2). (b) **Frame binding per tab**: bound to `frameId` and `documentId`, one-shot, 10 s, dropped when its frame or the top frame navigates, when the tab closes and when its own request fails. The popup gets the binding only if the active tab of its window is the mark's tab and the frame still holds the same document. **The `documentId` decides**: both browsers report it on `sender` and in `webNavigation.getFrame()`, and a document's origin never changes, so the origin is the one the browser reported in `sender.origin` at message time (for `about:srcdoc` / `about:blank` documents the creator's origin, as the browser computes it); the background never derives an origin from a frame URL or the parent chain. Without a `documentId` the binding fails closed. | P-* (every placement case requires a locked popup targeted at the mark's frame, with `crossOrigin` matching it), R2-A1, R2-A2 (spike pages `srcdoc.html`, `blank.html`), R3-B6b (spike page `f03h-benign.test/xorigin-srcdoc.html`), C8a, C8b, C8c, R3-B2 (failed second click keeps the pending record) |
| R-B4 | At most one popup request per tab per second. | B1 |
| R-B5 | Fallback on any `openPopup()` rejection: that request's record and binding dropped (no other request's), hint as a separate message to the mark's frame, toolbar badge set after the hint. | G13, T2; G01–G14 with the Firefox gesture pref off |
| R-B6 | The popup names the frame host for requests from non-top frames; cross-origin frames need the confirmation of `07` §4.2 **for every targeted popup** (mark, shortcut/toolbar keyboard path, context menu): a target in a non-top frame whose origin (R-B3) differs from the top frame's origin, or is unknown, is cross-origin. In a mark-opened popup the confirmation comes on top of R-P2's explicit selection. | T-03 `x-adframe` (A-ad-frame: Chromium ↓ Enter after the lock must ask for the confirmation, both browsers report `crossOrigin`), G14, R3-B6 (cross-origin login frame), R3-B6b (`about:srcdoc` frame inside a cross-origin frame), K1; R4-B6c (top origin unknown, test hook `topOriginOverride`: a same-origin login frame counts as cross-origin and gets the confirmation); `spikes/f03h/harness/unit.mjs` (every term of `extension/origin.js`, including both origins unknown in the same way, which no page reaches end to end) |
| **Popup** | | |
| R-P1 | A locked popup ignores all input (keys, pointer, clicks, double clicks) for ≥ 500 ms **counted from the first paint that shows its content** (a frame painted after the content was rendered; never from script start). **An input counts only if it began after the lock**: a click (or double click) whose press (`pointerdown`) came before the lock ended, a key whose `keydown` came during the lock (until its `keyup`), and every auto-repeated `keydown` (`event.repeat`) are ignored, so a "press and hold" or "hold the arrow key" lure cannot outlast the lock. | PU1 (click, then Enter), PU2 (double click, DoubleClickjacking), PU9 (lock end − first paint ≥ 500 ms), R3-C1 (press in the lock, release after), R3-C2 (arrow key held from the lock, auto-repeat, then Enter); each key check decides a case alone: R4-C3 (a key pressed in the lock whose further keydowns come **without** the repeat flag, as some remote-desktop and Linux setups send them: only the held-key check refuses), R4-C4 (auto-repeated keydowns after the lock whose first keydown the popup never saw: only the repeat check refuses); R4-K2 (Space held from the lock, focus moved to a main action after it: nothing runs) |
| R-P2 | A locked popup acts only on explicit choices made after the lock. Nothing is pre-selected. An explicit selection is an arrow-key press or a click on a row **that began after the lock** (R-P1); typing in the search line never selects. Row actions (`Enter` fill, `Shift+Enter` quick view, `Alt+P` / `U` / `C` / `G`) need an explicit selection; main actions (empty-state "Login anlegen", save card "Speichern" / "Aktualisieren") need their own activation after the lock: a click, or `Space` / `Enter` on the focused button whose key press began after the lock (fresh `keydown`, not repeated, not held from the lock; focus reaches the button only by `Tab` after the lock, because keys in the lock are swallowed); `Enter` in the search line never triggers them. **Two clicks are two choices only if they are not one double click** (round 4, N1: the row's fill button appears where the selecting click landed): a click with `detail > 1` never counts (it follows the OS double-click setting), and no row action runs within 500 ms of the click that made the selection (two separate fast clicks, or a platform that does not count clicks). Popups without a mark record (toolbar, shortcut, context menu) keep `07` §4.2. | PU3, PU5, PU6, PU7, PU8; contrast PU4; R4-D (double click at the fill button's spot after the lock: selects, never fills), R4-D2 (two separate clicks 120 ms apart: only the 500 ms rule refuses; a click 700 ms after the selection fills), R4-D3 (a lone `detail = 2` click after a ↓ selection: only the `detail` rule refuses); R4-K (`Tab`, `Space` on "Login anlegen" after the lock: runs, `via: keyboard`) |
| R-P3 | A locked popup whose frame binding failed ("page changed": reload, frame navigation, document replaced) or whose window's active tab is not the mark's tab ("other tab": `window.open()` after the click, tab switch) **lists nothing**: it states the reason and offers only the search; an entry the user then picks explicitly is filled only into the active tab's current top frame, under the normal matching rules. | R2-A3, R2-A4, R2-A4b, R2-A5 (0/20/60/150 ms), R2-A6 |
| **Keyboard** | | |
| R-K1 | A popup opened from the shortcut or the toolbar serves the frame that holds the focused login field (content script reports trusted `focusin` on a login field; the background checks the frame's `documentId` at popup time); a cross-origin frame needs the `07` §4.2 confirmation naming its host before anything is filled. The onboarding names the shortcut and handles an unassigned `_execute_action` shortcut (it says so and links to the browser's shortcut settings). | K1 (cross-origin frame), K2 (top frame); onboarding: E-02 review |

## Consequences
- Security rests on the content script, the background and the popup, not
  on the browser's gesture rules; a confused or compromised renderer can
  open the popup without a user action (bounded by R-B1 and R-B4). This is
  acceptable only because of R-B3 and R-P1 to R-P3: a popup a mark click
  asked for does nothing until the user makes a deliberate choice in trusted
  UI, and the page cannot make the popup forget that a mark click asked for
  it.
- **Not fixable in principle:** neither browser lets an extension verify
  that its mark is painted and uncovered. The mark guards (R-M2 to R-M7)
  narrow the attacks that were found; they will not catch every future one.
  Known residuals: ink outside an element's box that the click-time check
  (R-M3) does not judge: the ink of the login's **own** container (a modal
  dialog or popover holding the field; its `::backdrop` paints by default,
  so it is exempt), ink kinds not looked at (`text-shadow`,
  `border-image-outset`, `mask`, an SVG filter reference) and extents the px
  estimate gets wrong; such ink can stay above the mark **permanently** when
  the page re-shows its element continuously with `toggle` swallowed (round
  4, m2: the per-scan re-promotion of R-M5 bounds only a single re-show); a cover that wins a
  race shorter than the IOv2 delay plus 150 ms; Firefox in-flow marks under
  `pointer-events:none` and Firefox subframe marks under a parent cover;
  rendering paths not tested. A covered or forged mark click must therefore
  never be worse than an input-locked popup without a selection, and with
  R-B3 it is not.
- **Accepted stance: any page can switch the mark off.** It can cover the
  mark, fight for the top layer, close the mark's popover beyond the budget,
  or keep a view transition running. The ink check (R-M3) also refuses mark
  clicks on benign pages while a page top-layer element with a painted
  `::backdrop` or `::before` / `::after` is open anywhere (a page modal
  dialog with the default backdrop, a popover toast with an icon drawn by
  `::before`); the marks stay and work again once it closes. Marks are then off (or refuse clicks)
  in that document; the shortcut, the toolbar badge and the context menu
  remain. This is denial of service only; it never opens or arms anything.
- **Residual after the lock:** 500 ms after it is shown the popup accepts
  clicks and keys that **begin** after that point (a press or a held key
  begun inside the lock never counts, R-P1). A page can still lure a sequence
  of fresh clicks (a moving-target game: "click here, now here") onto a row
  and then onto its fill button, because the popup's position under the
  toolbar icon is predictable. R-P2 makes it two deliberate clicks on trusted
  UI instead of one: two separate clicks at least 500 ms apart, neither of
  them part of a double click (a double click, or two fast clicks, at the
  fill button's spot selects and never fills; round 4, N1). For a
  cross-origin frame the confirmation naming the host is a third (R-B6). It
  does not make it impossible.
- **Focus channel:** the page sees `blur` / `document.hasFocus()` when the
  popup takes focus. Whether that moment follows the popup's load time is
  not measured by the spike (headless: no focus loss seen; headed on the
  shared measuring machine: the browser window was not focused, so the mark
  click fell back). T-04 measures it headed (R-V2); the popup must not do
  vault-dependent work before it is shown.
- Click-then-Enter and the second click of a double click are swallowed;
  a user who wants the first match presses ↓ Enter after the popup appears.
  The shortcut keeps "one match → fill". A toolbar popup opened within 10 s
  of a mark click whose popup has not appeared yet is locked (safe side).
- The mark never changes colour with the vault, and there is no in-page save
  hint; users see matches and save prompts on the toolbar badge and in the
  popup only (SCR-04 rules 4 and 6).
- In Chromium subframes the mark is in-flow and needs IOv2 `isVisible`; a
  login frame inside a transformed or semi-transparent ancestor (e.g. a
  modal centred with `transform`) gets refusals there; the shortcut and the
  toolbar (R-K1) remain.
- Komfort needs `scripting` (user-origin CSS for the mark's pseudo-elements)
  and `webNavigation` (frame binding: navigation drops, `documentId` at popup
  time) in addition to the content script (SCR-04 rule 7).
- **Not driven by the spike** (T-04 has to cover them): the real shortcut,
  context-menu and toolbar paths (simulated by a test command); an
  unfocused second window as the sender; back/forward cache and prerendered
  pages (a document restored from bfcache keeps its `documentId`; a
  prerendered page activates with a new one); a detached popup (Firefox
  "open in a window"); branded Chrome and the release build of Firefox; the
  popup input rules in Firefox (popup not reachable from the harness); the
  focus-loss timing headed (R-V2). The
  focus and active-tab checks at message time do not bind the popup, which
  is why the per-window mark record exists.
