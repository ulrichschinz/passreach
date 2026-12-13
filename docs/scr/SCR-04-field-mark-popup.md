# SCR-04 — Field mark and the popup it opens: input rules, a vault-blind page, keyboard targeting

- Status: proposed (to be applied by the coordinator; docs/04, 07 and 09 are not edited by F-03h)
- Date: 2026-12-12
- Origin: spike F-03h (BX-2), security critique round 1 (findings M2, M3, M4, m1) and round 2 (blocker, M1–M4, m1–m8) and round 3 (M1, M2, m1–m6) and round 4 (N1, m2, n2–n4); coordinator decisions on round 1 M3 and M4
- Affected packages: **E-03** (popup), **E-05** (content script, field mark), **E-01/E-05** (background message router), **E-06** (save and update: rule 6), **E-02** (onboarding: rule 4); **T-04** tests the rules, **T-03** gets new pages (`spikes/f03h/RESULTS.md`, "Proposed T-03 pages")
- Decision record: ADR 0311 (requirements R-P1 to R-P3, R-V1 to R-V3, R-M9, R-B3, R-B5, R-K1)
- Consistent with: SCR-03 (merged on main), rule `prompt-no-oracle` (`spec/protocol.md` §13, `08` §6, `07` §4.3, `09` §6.2/§6.4; SCR-02 rule 8): a save or update prompt never opens automatically, only the toolbar badge is set, and an in-page hint exists only if and as SCR-04 allows one, constant in text and size and independent of vault content. Rule 6 below uses that permission by allowing **no** in-page hint at all, which satisfies `prompt-no-oracle` trivially.

## Why
F-03h measured that both browsers let a content-script message open the
popup without any user gesture, and two critique rounds showed that the
mark's guards can be bypassed in Chromium and Firefox (ADR 0311, "Context").
No browser API can confirm that the mark the user clicked was really
visible. The popup is therefore the real line of defence, and these parts of
the specification work against it:

1. `07` §4.2 and `09` §6.2: in the popup "`Enter` füllt" with the first
   match selected and the search line focused. A page that gets the user to
   click a covered mark and then press Enter (or to double-click, the second
   click landing in the popup) turns one tricked click into a fill. The same
   holds for every other key or button that acts at once (`Umschalt+Enter`,
   `Alt+P/U/C/G`, "Login anlegen", "Speichern").
2. Whether a popup counts as "opened by the mark" must not depend on
   anything the page controls. Round 2 showed that the page could make the
   popup forget the mark click (reload itself, `window.open()` right after
   the click, a login in a `srcdoc` frame) and get the unlocked toolbar
   behaviour.
3. `09` §6.4 and the pre-SCR-03 `07` §4.3: the mark "bei Treffern in
   Messing" and the in-page "Speichern?" hint are page DOM whose look or
   presence depends on the vault. A closed shadow root is not a boundary against the page (a
   compromised renderer reads it; paint and timing are side channels). The
   save hint is worse: a page can submit guessed credentials and watch
   whether "speichern" or "aktualisieren" appears, a password oracle.
4. `07` §3 asks for complete keyboard operation, but the shortcut and the
   toolbar did not reach logins in cross-origin frames.

## Rules

| # | Rule | Where it belongs | Packages | Test |
|---|---|---|---|---|
| 1 | **A popup opened by the field mark ignores all input for at least 500 ms, counted from the first paint that shows its content** (keys, pointer, clicks, double clicks). **An input counts only if it began after the lock:** a click whose press began during the lock, a key pressed during the lock (until it is released) and every auto-repeated key press are ignored, so a press or a held key begun inside the lock can never outlast it. Popups opened from the toolbar, the shortcut or the context menu are not affected. | `07` §4.2, bullet "Popup"; `09` §6.2 | E-03 | T-04: click on the mark, then Enter at once; double click whose second click lands on the popup's first row (DoubleClickjacking); lock end ≥ 500 ms after first paint; a press begun in the lock and released after it; an arrow key held from inside the lock, then Enter; further keydowns of a key pressed in the lock that arrive without the repeat flag; auto-repeated keydowns whose first keydown the popup never saw. F-03h: `PU1`, `PU2`, `PU9`, `R3-C1`, `R3-C2`, `R4-C3`, `R4-C4`, `R4-K2` |
| 2 | **Nothing acts without an explicit choice in a popup opened by the field mark.** Nothing is pre-selected. An explicit selection is an arrow-key press or a click on a row that **began** after the lock (rule 1); typing in the search line filters but never selects. Every row action (`Enter` fill, `Umschalt+Enter` quick view, `Alt+P` / `Alt+U` / `Alt+C` / `Alt+G`) needs an explicit selection. Every main action ("Login anlegen" in the empty state, "Speichern" / "Aktualisieren" on the save card) needs its own activation after the lock: a click, or `Space` / `Enter` on the focused button whose key press began after the lock (keyboard users reach it with `Tab`; keys in the lock are swallowed, so focus cannot move there during it); `Enter` in the search line never triggers it. **Two clicks are two choices only if they are not one double click:** a click whose `detail` is greater than 1 never counts, and no row action runs within 500 ms of the click that made the selection (the row's fill button appears where that click landed). **Residual:** after the 500 ms a page can still lure a sequence of fresh, separate clicks at least 500 ms apart (a moving-target game: "click here, now here") onto a row and then onto its fill button, because the popup's position under the toolbar icon is predictable. | `07` §4.2 (replaces "`Enter` füllt" for this case); `09` §6.2, the line "ausgewählte Zeile … ↵ Füllen", the empty state and the save card | E-03 | T-04: a double click after the lock at the spot of the first row's fill button selects and never fills; two separate clicks 120 ms apart there do not fill, a click 700 ms after the selection does; `Tab`, `Space` on "Login anlegen" after the lock runs it. F-03h: `PU3` (Enter needs a selection), `PU5` (typing never selects), `PU6` (row actions), `PU7` ("Login anlegen"), `PU8` (save card), `R4-D`, `R4-D2`, `R4-D3` (double click), `R4-K` (keyboard activation); contrast `PU4` |
| 3 | **Whether a popup is locked depends only on the background, never on the page.** When a mark click makes the background call `openPopup()`, it first records **per window** that it did so. Every popup that opens in that window while the record is live (until `openPopup()` has settled and a popup has taken it, at most 10 s; dropped at once when **that request's** `openPopup()` fails, never by another request's failure) is locked by rules 1 and 2 — also when the page has reloaded, navigated a frame or opened a new tab in between. Separately, the request is bound to its tab, frame and document (`documentId`, which decides; the origin is the one the browser reports for the sender at message time, for `about:srcdoc` and `about:blank` frames the creator's; without a `documentId` the binding fails closed). If that binding no longer holds, or the active tab of the window is not the tab of the mark click (the page called `window.open()`), the popup stays locked **and lists nothing**: it says that the page (or the tab) changed and offers only the search; an entry the user picks there explicitly is filled only into the active tab's current top frame, under the normal rules. The focus and active-tab checks at message time do not bind the popup; the per-window record does. | `04` §6.2 rule 2 (add) | background, E-03 | T-04 and F-03h: `R2-A1` (srcdoc), `R2-A2` (about:blank), `R2-A3` (top reload), `R2-A4`/`A4b` (frame reload), `R2-A5` (`window.open` 0–150 ms), `R2-A6` (new window), `C8a`–`C8c`, `R3-B2` (a failed second click keeps the pending record); every `P-*` case requires a locked, targeted popup |
| 4 | **The mark is vault-blind and its replies are constant.** The content script never receives match counts or lock state. The background answers a mark click with the same message (`{ack: true}`) before it calls `openPopup()` and never waits for the popup; the fallback hint comes as a separate message only when `openPopup()` failed, a path that loads no popup and reads the vault only after the hint is sent. The mark's placement, size, look (always `line.control`), hint text and the timing of both messages are the same whatever the vault holds; the page sees the hint only after the reply, whatever order they arrive in. Vault-dependent cues appear only in extension UI: the toolbar badge (match count) and the popup. The popup does no vault-dependent work before it is shown. | `09` §6.4 first bullet: delete "bei Treffern in Messing"; `07` §4.2 bullet "Feldmarke": the fallback hint is the same with and without matches; `04` §6.2 rule 4: "Content-Scripts erhalten nur das konkrete Füll-Payload — keine Trefferzahl, keinen Sperrzustand; die Antwort auf einen Markenklick ist konstant und wartet nicht auf das Popup" | E-05, background, E-03 | T-04: messages byte-identical with matches, without matches and locked; reply and hint times with ≥ 100 samples per vault state and a popup that is slow only when locked: same distribution; **the same for the time until the page loses focus** (`blur`, `document.hasFocus()`, page-observable by `spec/protocol.md` §13), measured headed with the browser window focused. F-03h: `V-open-*`, `V-fallback-*`, `T1`, `T2`, `T2b`; `T4` (focus loss: not measurable headless or on the shared measuring machine) |
| 5 | **The mark is pointer-only; the keyboard reaches every frame.** The mark is not in the tab order (`tabindex=-1`), hidden from assistive technology, never takes focus (the page could observe focus on the host) and refuses keyboard activation. Keyboard and screen-reader users use the shortcut or the toolbar: a popup opened that way **serves the frame that holds the focused login field**, a cross-origin frame only after the `07` §4.2 confirmation naming its host (focus can be set by a page script, so the confirmation is what makes this safe). The onboarding names the shortcut and handles an unassigned one (Chromium can report no shortcut for `_execute_action`): it says so and links to the browser's shortcut settings. | `09` §6.4; `07` §4.2 bullets "Feldmarke" and "Tastenkürzel"; `07` §4.1 step 4 (onboarding) | E-05, E-03, E-02 | T-04 and F-03h: `C5`, `C5b`, `K1` (cross-origin frame, confirmation), `K2` (top frame) |
| 6 | **No element in the page depends on the vault; there is no in-page save hint.** This covers the mark (rule 4) and the save prompt. Before SCR-03, `07` §4.3 and `09` §6.4 had an in-page "Speichern?" hint: a second page-controlled element whose click opens the popup, and whose presence and text ("speichern" vs "aktualisieren") would tell a page that submits guessed credentials what the vault holds. SCR-03 (`prompt-no-oracle`, merged) already made the save prompt badge-only and allows an in-page hint only "if and as SCR-04 allows one", constant in text and size and independent of vault content. **Decision: SCR-04 allows none.** The save prompt shows only in extension UI: the toolbar badge, and the popup when the user opens it. Reason: even a constant hint would appear exactly with the badge (so its presence mirrors the badge's no-badge exceptions, SCR-03 item 2), would be one more page-controlled click target that opens the popup, and adds nothing the badge does not show. E-06 implements the rule together with `prompt-no-oracle`. | `07` §4.3 bullet "Anzeige" and `09` §6.4 second bullet: "ein Hinweis in der Seite nur, wenn und wie SCR-04 ihn erlaubt" becomes "kein Hinweis in der Seite (SCR-04 Regel 6)" | **E-06**, E-05 | T-04: submit the stored password, a changed one and an unknown one on the same page; the page's DOM and the content script's messages are identical in all three (with `prompt-no-oracle`'s T-04 test). F-03h: not built (no save path) |
| 7 | **Komfort needs `scripting` and `webNavigation`** in addition to the content script. `scripting`: user-origin CSS (`insertCSS`, `origin: "USER"`) so page CSS can never paint the mark's `::backdrop`, `::before` or `::after`. `webNavigation`: drop the frame binding when its frame or the top frame navigates, and check at popup time that the frame still holds the same document (`getFrame`: `documentId`). Neither carries host access beyond Komfort's. | `04` §6.2 rule 5; `06` D-11 (Komfort's permission list) | background, E-05 | review of the manifest |
| 8 | **Any page can switch the marks off; that is accepted.** A page can always make the mark refuse clicks or disappear (cover it, fight for the top layer, close its popover more often than the re-promotion budget allows). Marks are then off in that document; the shortcut, the toolbar and the context menu remain. This is denial of service only: it never opens or arms anything. Benign pages pay a small part of it: mark clicks are refused while a page top-layer element that paints ink outside its box (a painted `::backdrop`, `::before` / `::after`, a far-reaching shadow) is open, because a page can keep such ink above the mark permanently (ADR 0311 R-M3, round 4 m2). | `07` §4.2 bullet "Feldmarke": add "Eine Seite kann die Feldmarke abschalten; dann bleiben Tastenkürzel, Symbol und Kontextmenü." | E-05 | F-03h: benign pages keep their marks (`N1`–`N4`, `R4-A4n`); attack pages switch them off or get refusals (`R4-A2`, `R4-A3`, `R4-A4`) |

## Deviation from the specification
Rules 1 and 2 deviate from `07` §4.2 and `09` §6.2 ("`Enter` füllt",
first match selected) **for popups opened by the field mark only**. Cost: a
user who clicks the mark and wants the first match presses ↓ Enter instead
of Enter, and waits half a second; the empty-state and save-card buttons
need a click or `Tab` and `Space`. The shortcut path (`⌘⇧L`: one match → fill) is unchanged; it
starts from browser UI the page cannot trigger. Rule 3 can lock a toolbar
popup that the user opens within 10 s of a mark click whose popup has not
appeared yet; that errs on the safe side.

Rule 4 deviates from `09` §6.4 (brass mark "bei Treffern"). The toolbar
badge keeps the match count (`07` §4.2 "setzt die Trefferzahl am Symbol").

Rule 6 removes the in-page save hint that `07` §4.3 and `09` §6.4 (as amended by SCR-03) still permit under SCR-04's conditions.

## Not changed
Everything else in `07` §4.2/§4.3 and `09` §6.2/§6.4 applies as written:
the mark carries no data, it opens the popup at most, the popup shows the
frame host for non-top frames, cross-origin frames need the confirmation
(also in a popup the mark opened, on top of rule 2's explicit selection: a
frame whose origin differs from the top frame's, or is unknown, counts as
cross-origin; F-03h `A-ad-frame`, `G14`, `R3-B6`, `R3-B6b`, `R4-B6c`, `K1`,
`harness/unit.mjs`), the
shortcut and the context menu are unchanged.
