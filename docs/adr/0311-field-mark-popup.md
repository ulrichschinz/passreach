<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: CC-BY-4.0
-->

# 0311 — Field mark opens the popup with `action.openPopup()`; badge and hint as fallback (spike F-03h, BX-2)

- Status: proposed
- Date: 2026-12-12
- Work package: F-03h (BX-2). Measurements: `spikes/f03h/RESULTS.md`, raw data `spikes/f03h/results/`.
- Related: `07` §4.2, `09` §6.4, `04` §6.2, `06` D-11 and D-20, `research/03` §3.2, `research/07` no. 1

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
- Raw marks are clickjackable like inline menus (invisible marks, marks over
  hidden fields or above opaque walls). Visibility and stability guards remove
  every measured case except a `pointer-events:none` cover, which Chromium's
  IntersectionObserver v2 detects only for marks outside the top layer and
  Firefox cannot detect at all. In every case the worst outcome is an opened
  popup for the frame's real origin.

## Decision
- **Chromium and Firefox: the mark opens the popup.** Content script →
  `runtime.sendMessage({type: "mark-click"})` → the background authenticates
  by `sender` only (own extension id, `sender.tab`, `sender.frameId`,
  `sender.origin` with `sender.url` as fallback; rejects `"null"`/non-http(s)
  origins and inactive tabs), rate-limits to one request per tab per second,
  records tab/frame/origin for the popup, and calls `action.openPopup()`
  synchronously in the listener.
- **Fallback in both browsers, whenever `openPopup()` rejects** (window not
  focused, Firefox with the gesture pref off or an older default, any later
  browser change): set the match count as badge for the tab and show the
  shortcut hint inside the mark; if `commands.getAll()` reports no shortcut
  for `_execute_action` (observed in Chromium), the hint names the toolbar
  icon. The mark never shows vault data in either path.
- **No `strict_min_version` bump for this**: behaviour is detected at run
  time by the rejection, not by version.
- **E-05 implements the guards** listed in `spikes/f03h/RESULTS.md`
  ("Mitigations"): `isTrusted`, visible-field placement and click-time
  re-check, 500 ms stability, top-layer change watch with back-off, host
  tamper → disable, no marks in opaque origins, host inside an open modal
  dialog, IOv2 in Chromium, frame host shown in the popup for non-top frames.
- **Komfort** has the mark, the badge and the hint. **Streng** has no content
  script and therefore no mark, no badge count and no hint; the popup opens
  from the toolbar, the `_execute_action` shortcut or the context menu.

## Consequences
- Security rests on the content script and the background, not on the
  browser's gesture rules; a confused or compromised renderer can open the
  popup without a user action (bounded by the rate limit and the active-tab
  check). This is acceptable only because the popup requires a choice in
  trusted UI before anything is filled.
- In Firefox a page can still trick a user into clicking a mark covered by a
  `pointer-events:none` element. Accepted: the result is an opened popup.
- Top-layer and in-flow placement each leave a gap (top layer hides IOv2 in
  Chromium; in-flow lets page content cover the mark); E-05 must test a
  single top-layer host per document with IOv2 before choosing.
- Shortcut, context-menu and toolbar paths, branded Chrome and the release
  build of Firefox were not driven by the spike; T-04 has to cover them.
