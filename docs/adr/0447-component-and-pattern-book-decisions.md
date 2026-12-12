# 0447 — Component details the design spec leaves open

- Status: accepted (extended in the D-01 fix rounds 1 and 2)
- Date: 2026-12-12
- Work package: D-01

## Context
Building the blocks of `09` §6 raised questions the spec does not answer;
the first design critique raised more. Priorities: security, data
preservation, ease of use, simple code.

## Decision
- **Hostnames in the mono face.** Hostnames carry the security statement
  (`09` §5), so they use Atkinson Hyperlegible Mono, which keeps l/1/I,
  rn/m and 0/O apart (`paypa1.com`). The subdomain is muted, the
  registrable domain strong; a hostname breaks only before a dot, never
  inside a label. Compared hostnames ("Verwandte Seiten", "Kein Bezug")
  mark the differing characters in vermilion, bold and underlined.
- **Popup at any text size (critique B1).** Only the Reichweite line is
  sticky; the head scrolls away with the list. The discovery chips show
  only on an empty line and fold away when the line is narrower than 22 em
  (large text). The key hints sit behind one "?" key in the status thread.
  The untrusted banner sits at the top of the scrolling content, not in the
  footer. Rows let their key hint move under the text when narrow.
- **Popup keys (`09` §6.2).** Enter fills, Shift+Enter opens the quick
  view, Alt+G the large display, Alt+P/U/C copy; all of them act only on a
  selected entry and otherwise say quietly "Wähle zuerst einen Eintrag
  aus." with no "Kopiert". Alt+C on an entry without a code says so.
  "Keine Treffer für …" is distinct from "Für diese Seite ist nichts
  gespeichert."
- **Masked secrets** show a fixed 12 dots, so the mask leaks no length.
  Opening the large display reveals the field and hiding the field closes
  it, so the eye button always tells the truth; each cell is announced as
  "Zeichen 3: 7". Components never touch the clipboard; the owner copies.
- **The slip ("Zettel").** Copy feedback rises out of the status thread as
  a paper slip with its own 2 px Docht counting the 30 s until the
  clipboard is cleared (`motion.toast`); quiet hints have no Docht. Under
  reduced motion the Docht is hidden (the text says 30 seconds).
- **Docht:** in the last 5 seconds the band turns vermilion and the
  remaining seconds appear right before what is left of it; under reduced motion only the number.
- **Letterpress controls.** One filled brass button per view; secondary
  buttons are text on a `line.control` rule, not boxes. Chips have a solid
  hairline and small-caps labels; pressed is a brass band at the bottom
  plus a check. Discovery chips are glyph and small caps only. Section
  headings are letter-spaced small caps with a brass tick at the thread.
  Key hints are brass key tags: mono small caps on a brass hairline, "Alt
  P", Enter as the key-return glyph, Cmd as the command glyph on macOS.
- **Status thread:** five states (connected, pending, offline, untrusted,
  locked). The untrusted bar says "Server nicht vertrauenswürdig"; the
  banner carries "Server-Antworten werden abgelehnt" and the reason.
- **Menu:** menu-button pattern; items are reached with arrows, Home and
  End and are not in the Tab order; Esc returns focus; focus leaving the
  menu (Tab, a click elsewhere) closes it.
- **Focus** is drawn for `:focus`, 2 px with 2 px offset everywhere, also
  for mouse use (`09` §4).
- **Dialog** uses the native `<dialog>` with `showModal()`: the page behind
  is inert, Esc closes, focus returns. No shadow; a `scrim` token darkens
  the backdrop. Every confirming dialog shows the Heimsiegel.
- **Pattern book** (`patterns.html`) is part of the extension build: it is
  static, has no permissions and no data. E-00 may drop it from release
  packages. With two entry points Preact moves into a shared chunk;
  `vite.config.ts` names it `preact`, and the accepted `innerHTML` warning
  of ADR 0006 now matches `popup-*.js` or `preact-*.js`, still at most once.
- **Fill confirmation (`08` §6, critique round 2).** Verwandt and Kein
  Bezug never fill on one key. Their rows show both hostnames and the hint
  "↵ Prüfen"; every "Zuletzt benutzt" entry that does not match the page
  is shown as Kein Bezug, as in search. Enter opens a card in the popup
  (the popup is already the trusted surface, so no modal on top) with the
  Heimsiegel, both hostnames in full and the differing part marked.
  Verwandt: "Füllen" (focused, the one brass surface) and "Füllen und für
  diese Seite merken". Kein Bezug: a warning with "Trotzdem füllen" as a
  ruled danger action and "Abbrechen" focused, so Enter is the safe answer;
  no "Merken". Copying from such an entry says whose entry it is.
- **Focus moves (`09` §6.2, `07` §4.2).** Locking focuses the password
  field, unlocking the Reichweite line, a confirmation its default answer;
  closing it returns to the line.
- **Save prompt** replaces "Hier" and the discovery chips. While the line
  is empty Enter saves and Esc answers "Nicht jetzt"; the arrows hand the
  keys to the list. The brass action spans the card, "Nicht jetzt" ·
  "Nie für diese Seite" share the line below, like "PIN" · "Passkey".
- **Lock screen:** the greeting stands above the seal (`09` §6.1). An empty
  field is not an attempt. While the password is checked the field is
  read-only and the button busy ("Wird entsperrt …"). Unlocking redraws
  the strokes of the same 96 px seal in place, then the lock layer clears
  over the list, which is already laid out: one seal, no jump.
- **Slip lifetime.** A notice carries the time it leaves (copy: when the
  clipboard clears, `motion.toast`; hint: `motion.hint`); then the slip
  sinks back. The Docht is derived from that time, so it never restarts.
  The slip sits in the flow above the thread: the view shrinks and scrolls
  instead of being covered.
- **Entry rows** are a grid; a selected row's hint never reflows the
  hostnames of Verwandt and Kein Bezug. Titles break anywhere, with
  hyphens where the browser knows the language.
- **IDN hosts** show the readable form and, on a muted line below, the
  A-label form the comparison runs on (`08` §6).
- **Theme attribute** is applied before the first paint, otherwise the
  colour transitions visibly run from the system theme into the chosen one.

## Consequences
These are refinements inside `09`; none changes a token value.
