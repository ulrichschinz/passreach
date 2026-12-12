# SCR-04 — Field mark and the popup it opens: input rules and a vault-blind mark

- Status: proposed (to be applied by the coordinator; docs/04, 07 and 09 are not edited by F-03h)
- Date: 2026-12-12
- Origin: spike F-03h (BX-2), security critique round 1 (findings M2, M3, M4, m1); coordinator decisions on M3 and M4
- Affected packages: **E-03** (popup), **E-05** (content script, field mark), **E-01/E-05** (background message router); **T-04** tests the rules, **T-03** gets new attack pages (`spikes/f03h/RESULTS.md`, "Proposed T-03 attack pages")
- Decision record: ADR 0311 (requirements R-P1, R-P2, R-V1, R-M9, R-B3)

## Why
F-03h measured that both browsers let a content-script message open the
popup without any user gesture, and the critique showed that the mark's
guards can be bypassed in Chromium and Firefox (ADR 0311, "Context"). No
browser API can confirm that the mark the user clicked was really visible.
The popup is therefore the real line of defence, and two rules in the
specification work against it:

1. `07` §4.2 and `09` §6.2: in the popup "`Enter` füllt" with the first
   match selected and the search line focused. A page that gets the user to
   click a covered mark and then press Enter (or to double-click, the second
   click landing in the popup) turns one tricked click into a fill.
2. `09` §6.4: the mark is drawn "bei Treffern in Messing". The mark is part
   of the page's DOM, and a closed shadow root is not a security boundary
   against the page (a compromised renderer reads it directly; paint and
   response timing are side channels). A brass mark tells the page whether
   the vault holds an item for this site and whether it is unlocked.

## Rules

| # | Rule | Where it belongs | Packages | Test |
|---|---|---|---|---|
| 1 | **A popup opened by the field mark ignores all input for at least 500 ms** after it is shown (keys, pointer, clicks, double clicks). Popups opened from the toolbar, the shortcut or the context menu are not affected. | `07` §4.2, bullet "Popup"; `09` §6.2 | E-03 | T-04: click on the mark, then Enter at once; double click whose second click lands on the popup's first row (DoubleClickjacking). F-03h: `PU1`, `PU2` |
| 2 | **No pre-armed fill in a popup opened by the field mark**: no row is pre-selected; `Enter` fills only after an explicit selection (arrow keys or a click on a row); a click on a row only selects it. | `07` §4.2 (replaces "`Enter` füllt" for this case); `09` §6.2, the line "ausgewählte Zeile … ↵ Füllen" | E-03 | T-04: Enter after 500 ms without selection does nothing; ↓ then Enter fills. F-03h: `PU3`; contrast `PU4` |
| 3 | **The mark is vault-blind.** The content script never receives match counts or lock state; the mark's placement, size, look (always `line.control`), hint text and the timing of the background's reply are the same whatever the vault holds. Vault-dependent cues appear only in extension UI: the toolbar badge (match count) and the popup. | `09` §6.4 first bullet: delete "bei Treffern in Messing"; `07` §4.2 bullet "Feldmarke": the fallback hint is the same with and without matches; `04` §6.2 rule 4: "Content-Scripts erhalten nur das konkrete Füll-Payload — keine Trefferzahl, keinen Sperrzustand" | E-05, background | T-04: the messages to the content script are byte-identical with matches, without matches and locked. F-03h: `V-open-*`, `V-fallback-*` |
| 4 | **The mark is pointer-only.** It is not in the tab order (`tabindex=-1`), hidden from assistive technology, never takes focus (the page could observe focus on the host), and refuses keyboard activation. Keyboard and screen-reader users open the popup with the shortcut, which the onboarding names. | `09` §6.4; `07` §4.2 bullet "Feldmarke" | E-05 | F-03h: `C5`, `C5b` |
| 5 | **A mark request belongs to one tab and one document.** The background keys it by tab, binds it to the frame's `documentId`, drops it after use, after 10 s, on navigation and when `openPopup()` fails; it requires the sender's window to be focused and calls `openPopup({windowId})`. The popup uses it only if it is the active tab of the popup's own window and the document is unchanged; otherwise the popup shows its tab as if opened from the toolbar. | `04` §6.2 rule 2 (add) | background, E-03 | T-04: fallback, then the shortcut (same tab and other tab). F-03h: `C8a`, `C8b`, `C8c` |

## Deviation from the specification
Rules 1 and 2 deviate from `07` §4.2 and `09` §6.2 ("`Enter` füllt",
first match selected) **for popups opened by the field mark only**. Cost: a
user who clicks the mark and wants the first match presses ↓ Enter instead
of Enter, and waits half a second. The shortcut path (`⌘⇧L`: one match →
fill) is unchanged; it starts from browser UI the page cannot trigger.

Rule 3 deviates from `09` §6.4 (brass mark "bei Treffern"). The toolbar
badge keeps the match count (`07` §4.2 "setzt die Trefferzahl am Symbol").

## Not changed
Everything else in `07` §4.2 and `09` §6.2/§6.4 applies as written: the mark
carries no data, it opens the popup at most, the popup shows the frame host
for non-top frames, the shortcut and the context menu are unchanged.
