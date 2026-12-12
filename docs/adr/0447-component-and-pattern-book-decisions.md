# 0447 — Component details the design spec leaves open

- Status: accepted (extended in the D-01 fix rounds 1, 2, 3 and 4)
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
  registrable domain strong. A hostname is isolated and set left to right
  (`unicode-bidi: isolate; direction: ltr`). It breaks before a dot first;
  a label that does not fit a line of its own breaks anywhere inside, its
  continuation lines hang one step in and carry a brass bar; it is never
  clipped and never scrolls sideways (round 3, N2). Assistive technology
  gets the host as one plain string. Compared hostnames ("Verwandte
  Seiten", "Kein Bezug") mark the differing characters in vermilion, bold
  and underlined; the comparison and the marks always run on the A-label
  (ASCII) form, never on a decoded form. The comparison goes label by
  label (round 4, M3): the labels both hosts share at the right and at the
  left end are equal; a differing label is diffed by character only
  against its partner (counted from the right), a label without a partner
  is marked whole, so neither a dot nor a shared "xn--" marks an unchanged
  label. Inside a label every character is a break opportunity alike
  (`line-break: anywhere`), and a hyphen is glued to the character after
  it, so no line ends at a hyphen that reads like hyphenation (round 4, m4).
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
  no "Merken". Copying from such an entry says whose entry it is (readable
  form and A-label by the decoder's rules) and keeps the clear time.
- **No answer blind (round 3, N3).** Every confirmation and the save
  prompt take an answer that fills or saves only through an answer guard
  (`ui/guard.ts`): a key repeat never counts; Enter and Space count only
  after a keyup has been seen since the card opened by a key and
  `motion.guard` (500 ms, kept under reduced motion) has passed; a click
  only if its pointerdown came at least `motion.guard` after the card
  opened, so a press begun at once and released late does not answer
  (round 4, m1). "Füllen" stays the focused default of
  Verwandt; "Abbrechen" of Kein Bezug is not held back. When the focus
  lands the card is scrolled so both hostnames are in view, also at 200 %.
- **Pointer (round 3, N4, `07` §3 "2 Klicks").** A click on a Treffer row
  fills, on a Verwandt or Kein Bezug row opens the confirmation (behind
  the same guard, so a double click never fills), on a command row runs
  it. The row's hint is a click target without focus; rows keep the focus
  in the Reichweite line.
- **Confirmations are announced (round 3, N5).** Kein Bezug is an
  `alertdialog`, Verwandt a `dialog`, labelled by the title and described
  by the body and both hostnames.
- **Focus moves (`09` §6.2, `07` §4.2).** Locking focuses the password
  field, unlocking the Reichweite line, a confirmation its default answer;
  closing it returns to the line.
- **Save prompt** replaces "Hier" and the discovery chips. While the line
  is empty Enter saves and Esc answers "Nicht jetzt"; the arrows hand the
  keys to the list. The brass action spans the card, "Nicht jetzt" ·
  "Nie für diese Seite" share the line below, like "PIN" · "Passkey".
  "Nie für diese Seite" confirms with its own slip; "Nicht jetzt" is quiet.
- **Lock screen:** the greeting stands above the seal (`09` §6.1). An empty
  field is not an attempt. While the password is checked the field is
  read-only and the button busy ("Wird entsperrt …"). Unlocking redraws
  the strokes of the same 96 px seal in place, then the lock layer clears
  over the list, which is already laid out: one seal, no jump.
- **Slip lifetime.** A notice carries the time it leaves (copy: when the
  clipboard clears, `motion.toast`; hint: `motion.hint`); then the slip
  sinks back. The Docht is derived from that time, so it never restarts.
  The slip sits in the flow above the thread: the view shrinks and scrolls
  instead of being covered. While locked a copy slip shows only the
  generic text (no entry, no host) and other slips are hidden.
- **Entry rows** are a grid; a selected row's hint never reflows the
  hostnames of Verwandt and Kein Bezug. Titles break anywhere, with
  hyphens where the browser knows the language.
- **IDN hosts** show the readable form and, on a muted line below, the
  A-label form the comparison runs on (`08` §6); a compared readable label
  is marked whole when its own label differs. **This display logic is
  security-relevant** (round 3, N1): a readable form that lies puts a
  false hostname in front of the user. `ui/punycode.ts` is a strict
  ToUnicode for display only: RFC 3492 decoding with overflow checks, the
  exact round trip on re-encoding, no A-label in mixed case (RFC 3492 case
  annotations), no empty or all-ASCII result, NFC and lower case, and
  (round 4, M1) unchanged by NFKC and lower-casing and by the NFKC case
  fold apart from the deviations ß and ς (so no fullwidth letters,
  ligatures, long s, ordinal indicators, compatibility jamo), no
  `Default_Ignorable_Code_Point` (combining grapheme joiner, variation
  selectors, Hangul fillers: `xn--paypal-8de`, `xn--paypal-n648a`,
  `xn--paypal-ns5e` all looked like "paypal"), no conjoining Hangul jamo,
  at most two combining marks on one base character and none twice, the
  Bidi rule of RFC 5893 for every label of a host with a right-to-left
  label, only letters, digits, hyphens and non-initial combining
  marks (so no Cc, Cf with bidi and zero-width characters, Zs, surrogates,
  private use, unassigned code points, dot or slash look-alikes, slash
  overlays including U+20EA and U+20EB), one script per label or a UTS 39 "highly restrictive" mix,
  and no all-Cyrillic or all-Greek look-alike of Latin. On any failure only
  the A-label is shown. The production extension must take hostname
  normalisation and comparison from the Rust core (one implementation for
  all clients); the TypeScript decoder is limited to deciding what to
  display. Unit tests: the RFC 3492 §7.1 samples, every attack of the
  round-3 critique and every case of the round-4 corpus that was shown
  readable although UTS 46 forbids it (`tests/punycode.spec.ts`).
  **Known limit:** valid look-alikes within one script or an allowed mix
  are still shown readable, for example `gọọgle` (o with dot below),
  `ɡoogle` (script g), `ѕкуре` (Cyrillic), `paypa丨` (Han), small capitals
  such as `ꜱᴋʏᴘᴇ`. The always-visible A-label line and the marking of what
  differs mitigate this; the checks below close it.
- **Theme attribute** is applied before the first paint, otherwise the
  colour transitions visibly run from the system theme into the chosen one.

## Requirements for later packages
Recorded in round 4 so they are not lost; the pattern book does not meet
them and does not claim to.
- **C-08 (Rust core, hostname handling) and E-03 (real popup):**
  - A readable form is shown only when the core's UTS 46 ToASCII of that
    form gives back exactly the A-label (the round-4 corpus had
    `microſoft`, `proﬁle`, `ｇｏｏｇｌｅ`, `paypal` plus U+034F, U+FE0F or
    U+3164, `ǉubljana`, `ªpple` shown readable before this round).
  - A UTS 39 skeleton check against the vault's own saved hosts and a list
    of top domains; on a match only the A-label is shown (`gọọgle`,
    `ɡoogle`, `ѕкуре`, `paypa丨` would match `google`, `skype`, `paypal`).
  - Dangerous-pattern rules: kana ノ ソ ン and Han 一 丨 丿 next to Latin
    (`googleノaccount`, `pay一pal`, `google丿login`, `paypa丨`); Latin small
    capitals and IPA letters (`ᴀᴍᴀᴢᴏɴ`, `ꜱᴋʏᴘᴇ`, `ɡoogle`, `ɑpple`, `gɩthub`,
    `paypaǀ`); digits of other scripts (`০৪`, `၀၀`, `௦௦`, `໐໐`, `០០` read as
    08 or oo).
  - A longer list of Cyrillic, Greek and Armenian letters that look like
    Latin ones: the pattern book's list lacks м т к н ү ϲ ϳ and Armenian
    (`сом`, `тор`, `һотмаіӏ`, `үаһоо`, `ϳαυα`, `հօօ`, `ոօո` pass it).
- **E-03 (real popup):**
  - A guarded button shows a waiting state during the guard time; today a
    press it ignores gives no feedback (round 4, m2).
  - While a confirmation is open at 200 % text, its title, both hostnames
    and the focused answer all fit in view: hide the search field or
    collapse the body text while it is open.

## Consequences
These are refinements inside `09`; none changes a token value.

## Amendment 2026-12-12 (SCR-03 fix round 3, rule `prompt-no-oracle`)
The save prompt never opens by itself; the user opens the popup after the toolbar badge
(`docs/08` §6, `09` §6.2). "Enter saves" holds only for the plain save and update cards.
On a card with the reuse warning (the password equals that of an entry that is no Match
for this page) nothing is the default: there is no brass action, Enter does not save,
and saving or updating needs an explicit choice. The "already saved" card has no save
action at all.
