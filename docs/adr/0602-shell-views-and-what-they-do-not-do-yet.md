# 0602 — Shell views: navigation, data flow, and honest gaps

- Status: accepted
- Date: 2026-12-14
- Work package: E-00

## Context
E-00 shows every view of `09` §6.1–§6.6 on the fake client; the full
behaviour comes with E-01 to E-10. `09` §1 forbids a tab bar. Several
actions a view offers (fill, clearing the clipboard, PIN, passkey,
printing the kit, import) belong to later packages.

## Decision
- **Pages**: `popup.html`; `vault.html` for both the side panel
  (`?in=panel`) and the tab, with its section in the hash (`#health`,
  `#devices`, `#settings`, `#diagnosis`; none = items); `setup.html`.
  Sections are reached through the vault's menu and the status thread,
  never through tabs. Settings live in the vault page (`09` §6.3: one long
  page), not in an options page.
- **One request per first view**: the popup's `popup.open` returns status,
  page, hits, related and recent items with sigils already rendered in the
  background (cached per key), so the popup needs one round trip
  (ADR 0605).
- **Secrets on demand**: item views carry handles; a value is fetched with
  `vault.reveal` only when Show, Copy or the large display asks
  (`Field` got a `load` property). The master password leaves the setup
  page's state as soon as the account exists.
- **The page's hostname**: the bold registrable part comes from the
  client's sigil key of a matching item; without one, the last two labels
  stand in until `pr-match` (C-08) brings the Public Suffix List. It is
  display only; nothing decides on it.
- **No pretending**: actions of later packages stay visible where `09`
  places them but say what is true: Enter on a hit says
  "Ausfüllen kann diese Vorabversion noch nicht. Du kannst stattdessen
  kopieren." (E-05); a copy says the clipboard is not cleared yet (the
  timer needs a context that outlives the popup, E-03); PIN, passkey,
  print, save and import say "Das kann diese Vorabversion noch nicht."
  Copying itself works.
- **Missing symbols**: the icon sprite has no platform or "back" symbols;
  device cards name the platform in a small-caps tag and the vault's
  back button is a quiet text button. Adding icons is `design/` (D-01).

## Consequences
The views can be critiqued now and keep their structure when the real
client arrives. The texts of the gaps are in I-01's files and go when the
features come.

I-01's rules bind the catalogue: `pr-i18n` embeds exactly six files per
language and its test bounds the catalogue at 300 messages. The shell's
texts therefore sit in the existing files (`common`, `lock`, `popup` for
vault, health, devices, settings and demo, `setup`), each under a heading
"Extension shell (E-00)", and reuse existing messages where the wording is
the same (for example "Codes", "Zurück", "Master-Passwort", "verbunden").
That brings the catalogue to 299 messages; the next package with texts
needs the bound raised in `pr-i18n` (reported to the coordinator).

The popup duplicates the pattern book's specimen logic instead of sharing
one component; merging them is left to E-03, which rewrites the popup
anyway.
