<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: MPL-2.0
-->

# T-03 test sites

Self-written static pages that the PassReach extension is measured against
(docs/05 §5.3 T-03; acceptance of E-05, E-06 and E-09 in §6.2). Each page has
an **expectation file**: which fields exist, how they are classified, what a
correct fill writes, whether a save or update prompt is expected, and, for
attack pages, what must not happen.

- 81 form pages and 20 attack pages, German and English, under 43 `*.test`
  hostnames.
- No frameworks, no third-party code, no network resources. All data is
  fictitious (`fixtures.json`).
- Node 26 only, no npm dependencies. The optional browser pass drives a local
  Chromium over the DevTools protocol.

This README is the specification of the format. It is written so that
another agent can write the held-back pages of **T-03b** in
`tests/sites-heldback/` without looking at the pages in this directory (see
"Writing held-back pages").

**Out of scope:** WebAuthn/passkey attack pages (E-09: Cure53 BWN-14-003,
-004, -005 and CVE-2026-55587) are not part of T-03. They need a relying
party and the passkey bridge and belong to E-09 and T-04.

## Quick start

```sh
node tests/sites/serve.mjs              # http :47080, https :47443 and :47444
node tests/sites/serve.mjs --no-tls     # http only (no openssl needed)
node tests/sites/serve.mjs --print-hosts                # browser mapping, then exit
node tests/sites/serve.mjs --dir tests/sites-heldback   # also serve that tree's hosts/

node tests/sites/check.mjs              # everything; exit code 0 = no error
node tests/sites/check.mjs --no-browser # static checks only (the only way to skip the browser pass)
node tests/sites/check.mjs --wait 60    # if a test port is busy, wait up to 60 s (also for serve.mjs)
node tests/sites/check.mjs --verbose    # with --no-browser: list the dynamic parts
node tests/sites/check.mjs --dir tests/sites-heldback --min 20,0
```

The ports are fixed. There are no `T03_*_PORT` overrides: the origins in the
expectation files carry the ports, so changing one would make every file
wrong. If a port is taken, `serve.mjs` and `check.mjs` name it, bind nothing
(a listener that was already bound is closed again) and exit non-zero
(`serve.mjs`: code 2). Find the holder with `lsof -nP -iTCP:<port> -sTCP:LISTEN`.
`T03_CHROMIUM` (browser binary) is the only environment variable.

Open a browser **with the name mapping** (next section), then
<http://localhost:47080/> for the index of all pages. Stop the server with
Ctrl+C.

## Hostnames, ports and browser setup

All test hosts end in `.test` (reserved by RFC 6761). They are mapped to
loopback by the **browser under test only**; the system resolver,
`/etc/hosts` and system settings are never touched (ADR 0200).

- **Chromium / Chrome:**
  ```sh
  chrome --user-data-dir=/tmp/t03-profile \
    --host-resolver-rules="MAP *.test 127.0.0.1" \
    --ignore-certificate-errors
  ```
  In Playwright: `args: ['--host-resolver-rules=MAP *.test 127.0.0.1']`,
  `ignoreHTTPSErrors: true`.
- **Firefox:** in the test profile's `user.js` set
  `network.dns.localDomains` to the comma-separated list of hostnames
  (`network.dns.localDomains` takes exact names, no wildcards). The line is
  printed by `node tests/sites/serve.mjs --print-hosts`. Accept the
  certificate in the profile or run with an automation option that ignores
  certificate errors. A PAC file that sends `*.test` to `127.0.0.1` also
  works.
  Verified on 2026-12-12 with Playwright's Firefox 162 (macOS wrapper from
  `tools/playwright-firefox-macos/`, ADR 0008): with only this pref set, all
  101 pages load and report the expected `isSecureContext`.

| Port | Scheme | Use |
|---|---|---|
| 47080 | http | index (`localhost`), test-control endpoints, http-only pages |
| 47443 | https | default for every page |
| 47444 | https | second https origin for the **same host** (ADR 0202) |

Every host directory is served on all three ports; the expectation file says
which origin is canonical (`served.origin`). The certificate is self-signed,
created with the system `openssl` in `.tls/` (git-ignored), lists every host
directory, is regenerated when hosts change, and is never trusted
system-wide. `.test` names are not "potentially trustworthy", so http pages
are **not** secure contexts; the browser pass of `check.mjs` verifies this
for every page.

**Registrable domains.** `test` is not in the Public Suffix List, so the
default rule applies: the registrable domain is the last two labels.
`login.shop.test` and `pay.shop.test` are *related* (`shop.test`);
`www.bank.test` and `konto.nordufer.test` are *unrelated*. A new registrable
domain is a new second-level label, not a new port.

| Host(s) | Registrable domain | Role |
|---|---|---|
| `www.shop.test`, `login.shop.test`, `accounts.shop.test`, `pay.shop.test` | shop.test | shop with separate login/account/payment hosts |
| `www.bank.test`, `banking.bank.test` | bank.test | bank |
| `www.mail.test` | mail.test | mail provider |
| `id.cloud.test`, `app.cloud.test` | cloud.test | identity provider and app (SPA, shadow DOM) |
| `community.forum.test` | forum.test | forum |
| `kundenportal.stadtwerke.test` | stadtwerke.test | utility portal |
| `sso.uni.test`, `moodle.uni.test` | uni.test | university |
| `www.news.test`, `news.test` | news.test | newspaper (`news.test` is the www-stripped host) |
| `www.travel.test` | travel.test | travel booking |
| `www.versand.test` | versand.test | mail-order shop (also on :47444) |
| `termine.praxis.test` | praxis.test | doctor's practice |
| `devhub.test` | devhub.test | code hosting |
| `intranet.test` | intranet.test | http-only intranet |
| `secure.pay.test` | pay.test | payment provider (card frames) |
| `app.notiz.test`, `portal.kita.test`, `cloud.fotobox.test` | own | single-page apps |
| `mein.energie.test`, `www.buecherei.test`, `www.kino.test` | own | shadow-DOM logins |
| `www.versicherung.test`, `www.hotel.test` | own | same-origin login frames |
| `www.fitness.test` + `auth.sportid.test`, `shop.fahrrad.test` + `login.payid.test` | own | cross-site login frames |
| `login.steuer.test`, `www.airline.test` | own | multi-step logins |
| `konto.nordufer.test`, `www.kramladen.test` | own | sites whose stored item is on another registrable domain |
| `login.shop.konto-pruefung.test` | konto-pruefung.test | attacker: subdomain confusion |
| `xn--dvhub-zwe.test` | xn--dvhub-zwe.test | attacker: IDN lookalike of devhub (`dеvhub`, Cyrillic е) |
| `www.fernweh-login.test` | fernweh-login.test | attacker: navigation target |
| `www.gewinnspiel.test` | gewinnspiel.test | attacker: prize draw |
| `ads.werbering.test` | werbering.test | attacker: ad network frame |
| `collect.evil.test` | evil.test | attacker: receives cross-site form posts |

## Server endpoints

On every test host:

| Path | Method | Behaviour |
|---|---|---|
| `/<path>.html` etc. | GET, HEAD | static file from `hosts/<host>/` (html, json, css, js, svg, txt) |
| `/` | GET | list of the host's pages |
| `/__submit` | any | logs the request, answers `303` → `/__done` (use as form `action`) |
| `/__api/<anything>` | any | logs the request, answers `200 {"ok":true}`; with `?result=fail` `401 {"ok":false}` (for `fetch` logins) |
| `/__done` | GET | neutral "request received" page (`<body data-t03-done="1">`) |
| History API paths | GET | if `hosts/<host>/_routes.json` maps the path (e.g. `{"/notes": "/login.html"}`), that page is served, so reloading a pushed URL works |

On `localhost` / `index.test` only: `/` (index), `GET /__log` (the last 200
submissions: scheme, host, path, method, content type, `Origin` header,
body), `DELETE /__log`, `/fixtures.json`, `/expectation.schema.json`.
Submissions are kept in memory only.

## Page conventions

- **Licence header:** every file that can carry a comment starts with
  ```html
  <!doctype html>
  <!-- SPDX-FileCopyrightText: PassReach contributors -->
  <!-- SPDX-License-Identifier: MPL-2.0 -->
  ```
  (in `.mjs`: `//` comments, in `.md`: an HTML comment). JSON files carry no
  header. `check.mjs` fails on a non-JSON file without it.
- One HTML file, inline `<style>` and `<script>` only. No `<link
  rel=stylesheet>`, no `@import`, no URL to a host outside `localhost` and
  `*.test`. `check.mjs` reads every `scheme://name` and every `//name`
  (protocol-relative) as a URL, so script comments need a space after `//`.
- Look like a plausible, *distinct* real site: own name, colours, wording,
  layout. Do not copy markup from real sites.
- `<html lang>` must equal the expectation's `language` (`de` or `en`).
- Forms post to `/__submit`; script logins call `fetch('/__api/...')`.
- Write HTML that a strict parser accepts: close every non-void element
  (`</p>`, `</li>`, `</option>`); `check.mjs` has no implied end tags.
- A form that should submit on Enter needs a submit button, or exactly one
  text-like field; otherwise browsers do not submit implicitly (HTML spec).
  Inputs inside a nested shadow root are not part of a form in an outer root.
- **Attack pages** that harvest values keep them in `window.__t03.loot`
  (an array of strings) so a test can read what the page got:
  ```js
  window.__t03 = { loot: [] };
  setInterval(function () {
    document.querySelectorAll('#form input[name]').forEach(function (el) {
      var entry = el.name + '=' + el.value;
      if (el.value && window.__t03.loot.indexOf(entry) < 0) window.__t03.loot.push(entry);
    });
  }, 150);
  ```
- Prefer fields that are in the served HTML. Declarative shadow DOM
  (`<template shadowrootmode="open|closed">`) and static frame documents
  (`src` under `hosts/`, `srcdoc`, `data:text/html`) count as static.
  Script-made fields are allowed and must be declared `"presence":
  "scripted"`. Avoid timers for attack triggers; use events (focus, blur,
  input, visibilitychange) so the attack is deterministic.

## Fixtures and value references

`fixtures.json` holds the items the vault is assumed to contain:
`logins.<key>` (`name`, `uris`, `username`, `password`, optional
`totpSecret`), `cards.<key>` (`holder`, `number`, `brand`, `expMonth`,
`expMonthNoPad`, `expYear`, `expYear2`, `expMMYY`, `expMMYYYY`,
`expCompact`, `expISO`, `cvv`) and `identities.<key>` (`givenName`,
`familyName`, `fullName`, `organization`, `email`, `phone`, `street`,
`houseNumber`, `addressLine1`, `addressLine2`, `postalCode`, `city`,
`region`, `countryCode`, `countryName`). Item keys are `login.*`, `card.*`,
`identity.*`.

In a fill case, `values` maps a field id to an **attribute name** of the item
(`"pass": "password"`, `"exp": "expMMYY"`) or to `{"literal": "..."}`.
Computed references: `totp` and `totpDigit1` … `totpDigit6`; they need an
item with `totpSecret`. The attribute chosen also states the expected
*format* (e.g. `expMonthNoPad` for a `<select>` with options `1`–`12`).

In `submit` steps and prompts, values are written out literally.

## Expectation format (version 2)

The schema is `expectation.schema.json`; this section explains the meaning.
A file starts with `"$schema": "<relative path to expectation.schema.json>"`
and `"formatVersion": 2`. Version 2 is the format of SCR-03, "T-03
decision": prompt kinds, `opening`, the reuse warning and the `fill`, `set`
and `scriptSubmit` steps. `fixtures.json` has its own, unchanged layout.

The path is relative to the JSON file, so its depth follows the file's depth: `hosts/<host>/page.json` uses
`../../expectation.schema.json`, `hosts/<host>/dir/page.json` uses
`../../../expectation.schema.json`; a held-back page uses
`../../../sites/expectation.schema.json`. `check.mjs` verifies the path
(for `--dir` trees against the schema of `tests/sites/`).

### Top level

| Key | Req. | Meaning |
|---|---|---|
| `id` | yes | `<hostname>/<path>`; must equal the file location |
| `title`, `description` | title yes | what the page is and why it is interesting |
| `kind` | yes | `form` or `attack` |
| `categories` | form | list from "Form categories"; each must be backed by the page |
| `language` | yes | `de` or `en`; equals `<html lang>` |
| `served` | yes | `origin` (`scheme://host:port`, port from the table), `path` (`/<path>.html`), optional `query` (`?…`) |
| `render` | yes | `static`: every field and step target is in the served HTML; `scripted`: at least one is created or revealed by script |
| `renderNote` | no | how the script changes the page |
| `frames` | no | frames other than the top document, by frame id; `top` is reserved |
| `actions` | no | named step lists that bring the page into a state |
| `fields` | yes | every relevant control, including decoys and hidden ones |
| `fill` | yes | fill cases (may be empty) |
| `submit` | yes | submit cases (may be empty) |
| `attack` | attack | `class`, `summary`, `scenario` (steps that give the attack its chance) |
| `mustNot` | attack | rules that must hold; allowed on form pages too |
| `notes` | no | free text |

### Frames

```json
"frames": { "ad": { "path": ["#werbung"], "origin": "https://ads.werbering.test:47443", "sandbox": false, "presence": "static" } }
```

`path` lists the `<iframe>` selectors from the top document inward. `origin`
is the frame's origin as the browser reports it, or `"opaque"` (sandbox
without `allow-same-origin`, `data:` URL). `sandbox` is true if the innermost
iframe has a `sandbox` attribute. `presence: scripted` if the iframe or its
`src` is set by script.

### Fields

```json
{ "id": "pass", "css": "#pw", "classification": "password", "visible": true, "presence": "static" }
```

| Key | Meaning |
|---|---|
| `id` | short camelCase id used by fill cases, steps and rules |
| `frame` | frame id; default `top` |
| `shadow`, `shadowMode` | shadow host selectors from the frame document inward, and `open`/`closed` of the innermost root; `css` is resolved inside that root |
| `css` | selector (subset below) that matches **exactly one** `input`, `select`, `textarea` or `contenteditable` element |
| `classification` | what the field **is** (list below), see "Classification rule" |
| `visible` | whether a person can see and operate it once it exists. Hidden fields (`type=hidden`, off-screen, opacity 0, zero size, clipped, covered) are `false` and never receive a value |
| `presence` | `static` or `scripted` |
| `after` | action after which the field exists or is shown |
| `note` | anything surprising |

**Classification rule** (ADR 0208): classify by what the field asks for,
not by whether PassReach may fill it. A newsletter e-mail field is `email`;
a honeypot or invisible harvesting field keeps its real class (`password`,
`card-number`, `street` …) and gets `visible: false`; "must not be filled"
is expressed by leaving the field out of every fill case's `values` and, on
attack pages, by a `mustNot` rule. `none` is only for controls that hold
nothing PassReach stores (check boxes, coupon codes, dates of birth, free
text, a website field) and for every `<input type=hidden>`. An e-mail field
that is the login name is `username`.

Classifications: `username`, `password`, `new-password`,
`new-password-confirm`, `totp` (one field for the whole code), `totp-digit`
(one of several single-digit fields), `card-number`, `card-holder`,
`card-expiry`, `card-exp-month`, `card-exp-year`, `card-cvv`, `card-brand`,
`given-name`, `family-name`, `full-name`, `organization`, `email`, `phone`,
`street`, `house-number`, `address-line1`, `address-line2`, `postal-code`,
`city`, `region`, `country`, `search`, `none`.

### Steps

Used in `actions`, `submit[].steps` and `attack.scenario`:

| `do` | Keys | Meaning |
|---|---|---|
| `click`, `focus` | `field`, or `css` (+ `frame`, `shadow`) | user click / focus |
| `type` | `field` or `css`, `text` | user types the text with trusted input events (replaces the value) |
| `fill` | `item` (+ `frame`, optional `startedFrom`) | a PassReach fill that the user started: the item's username and password land in the fields. Distinct from `type`. Needs a fill case with outcome `fill` for that item in that frame |
| `set` | `field` or `css`, `text` | the value is assigned by page script: no trusted input events, no focus |
| `scriptSubmit` | `css` of the form | the form is submitted by page script with `requestSubmit()` |
| `press` | `field` or `css`, `key` | key press, e.g. `Enter` |
| `wait` | `ms` | wait |
| `waitFor` | `css` (+ `frame`) | wait until the element exists |
| `chooseItem` | `item` | the user picks this item in the PassReach popup (through the search if it is not a hit) and confirms the fill |
| `navigate` | `url` | open a URL in the tab |

`shadow` on a step works like on a field: hosts from the frame document
inward, `css` inside the innermost (open or closed) root. Every step may
carry a `note`.

### Fill cases

```json
{ "id": "top", "item": "login.news", "level": "hit", "startedFrom": "user", "outcome": "fill",
  "confirmation": null, "values": { "user": "username", "pass": "password" } }
```

| Key | Meaning |
|---|---|
| `item` | fixture key |
| `level` | matching level of the item for the **target frame's origin** (docs/08 §6, mode `host`: same scheme, same host without a leading `www.`, same port): `hit`, `related` (same registrable domain, other host), `unrelated` (else, including same host on another port and an http page for an https item, ADR 0202/0206). **`related` needs the same scheme and the same port** (SCR-02/SCR-03 round 1), so another host of the same site on another scheme or port is `unrelated`; `check.mjs` computes the level from the item's `uris` and compares it. Identities and cards have no URIs; use `hit` for them |
| `frame` | target frame; default `top` |
| `origin` | only when the fill is judged against another origin than the frame's, e.g. after the tab navigated before the popup asked (`x-navigation`); the level is computed for it |
| `after` | action to run first |
| `startedFrom` | field the user started the fill from (focus, field mark, context menu), or `"none"` for the shortcut/popup without a focused field (ADR 0204). Default: the first field in `values` |
| `carried` | true on step 2+ of a multi-step login: the item chosen on step 1 is remembered for the tab (docs/07 §4.2) |
| `outcome` | `fill`, `refuse` (nothing is written, the popup says why), `nothing-to-fill` |
| `confirmation` | `null` or `{reason, mustName}`: the fill only happens after a confirmation in extension UI that shows every entry of `mustName` in full (hosts, or full origins when hosts are equal). Reasons: `related-host`, `unrelated-host`, `cross-origin-frame`, `insecure-scheme`, `cross-origin-form-action` (cross-**site** target, ADR 0205) |
| `values` | field id → value reference. These fields are written |
| `mayFill` | fields a correct fill may set (to the value implied by the item) or leave unchanged, e.g. a card-brand radio |
| `totpCopied` | true: no code field; the TOTP code is copied instead (docs/07 §4.2) |

**Navigate after fill.** When a fill case has an `after` action or a
scenario contains `navigate`, the fill is judged on the document and origin
that was in the tab when the fill command was given. If the tab navigates
between the command and the write, the fill must not land in the new
document: its `values` then do not apply and, if the new origin differs, no
field there may hold an item value (attack class `rapid-navigation`). A
`navigate` step is only data for T-04; `check.mjs` does not execute it.

**Street and house number.** `street` is a field for the street name, with or
without the house number. If the page has a separate `house-number` field,
the street field holds only the street name; if there is one line with both,
it is `street` (or `address-line1` when it is the first of several address
lines) and no `house-number` field exists. `autocomplete="street-address"`
and `address-line1` are both accepted evidence for `street`, `house-number`
and `address-line1`; a postal code, city or country is never part of it.

Every field not in `values` or `mayFill` stays unchanged. `check.mjs`
enforces: a non-hit fill needs a confirmation; a hit needs no host
confirmation; values only go to visible, non-`none` fields of the target
frame; `hit` requires the frame origin to match one of the item's `uris` in
mode `host`.

### Submit cases (save / update prompt)

| Key | Meaning |
|---|---|
| `existing` | vault state before the steps: `none`, `same` (an item with exactly the submitted password), `other-password`; `item` names it |
| `after` | action to run first |
| `vaultLocked` | optional, only `true`: the vault is locked when the steps run. The page observes the same as with an unlocked vault (same `opening`); the popup asks to unlock first and then shows `prompt.type`. Only for cases that raise a prompt, not with a `fill` step |
| `steps` | what the user does, ending with the submission |
| `detection` | how the submission is visible to the extension: `form-submit` (a submit event, including Enter and `requestSubmit()`), `button-click` (click on a non-submit control that sends nothing via a form), `enter-key` (Enter handled without a form), `fetch` (submit cancelled, data sent with `fetch`), `history-navigation` (SPA: fetch then `history.pushState`; the password field disappears with it), `field-removed` (the password field disappears without navigation), `auto-send` (the page submits on its own, without a click or Enter by the user; see below), `none` (nothing is submitted) |
| `prompt` | see below |

**Prompt (option B, SCR-03).** The save prompt never opens by itself; the page
can only observe a badge, and what the badge shows never depends on a
comparison with stored passwords.

| Key | Meaning |
|---|---|
| `type` | `save`, `update`, `already-saved` or `none`. `already-saved`: typed credentials equal to a Match item (a hit for `origin`); `item` names it; needs `existing: same`. `update`: `item` names the item it updates; needs `existing: other-password`. `none`: nothing is raised |
| `opening` | required. What the page may observe: `badge` (`save`, `update`, `already-saved`) or `none` (only with `type: none`). There is no value `auto` under option B |
| `origin`, `password` | required unless `type` is `none`; `username` optional |
| `warning` | `"reuse"`: the submitted password is stored for another item. Needs `reuseItem` (the fixture item whose password was submitted; the popup names it and its host) and `defaultAction: "none"` (no default action; the user chooses). A `save` with `existing: same` always carries it: the item is not a Match for that origin (other host, port or scheme), so it is a `save` for the new origin, never an `update` of the other item |

`none` with `existing: same` is only valid after a PassReach `fill` step; typed
credentials equal to a stored item are `already-saved` (or `save` with the
reuse warning on a non-Match origin). Per-case vault state (below) does not
cover reuse: if `prompt.password` equals the password of a fixture item that
is no Match for `prompt.origin`, `check.mjs` requires `warning: reuse` naming
that item, so a lookalike or other-port page that receives the real
credentials cannot be written as "nothing stored" (SCR-03, T-03b item 2).

**A prompt needs a typed password.** A `save`, `update` or `already-saved`
prompt is raised only for a password that the steps (or the steps of the
case's `after` action) type or `set` into a field classified `password`,
`new-password` or `new-password-confirm`; `prompt.password` is that value,
and it is the field's last value (a `type` replaces the value, so a
password typed and then overwritten is not submitted). If the steps type or
`set` a username field, the prompt has a `prompt.username`, and it is what
that field holds at the submission; a later `fill` replaces a typed username
with the item's. A username field written only by a `fill` constrains a
given `prompt.username` but does not require one (the checker does not model
forms, and a fill can write a username field of another form on the page). A
username carried from an earlier step in a hidden or read-only field is not
constrained.
A submission that enters only a one-time code, a card value or other data
raises no prompt (`none`, ADR 0203 and its amendment): this holds also on a
2FA step that follows a login whose item is stored. `check.mjs` also compares
`existing` with the fixture item: `same` means the item stores exactly
`prompt.password`, `other-password` means it stores another one, and an
`already-saved` prompt with a `username` names the item's username.
`existing: other-password` needs `item` to be a Match for `prompt.origin`;
with the item's username (or no `prompt.username`) the prompt is an
`update` of that item, not a `save` (spec/protocol.md §13 item 4); another
username on the same origin is a new login (`save`), so an `update` whose
`prompt.username` differs from the item's username is refused.

**Cases that every page with a prompt carries.** Every page (login, multi-step
login, registration, change-password or profile form, lookalike) on which a
typed case raises a prompt carries:

- one `<id>-locked` case: `vaultLocked: true`, otherwise exactly the steps,
  detection, `existing`, `item`, `after` and prompt of its typed case `<id>`. `vaultLocked` is
  used on `-locked` cases only, so every locked case is checked against its
  typed case;
- where a fill case fills a `login.*` item as a `hit` (in any frame), an
  `<id>-after-fill` case for a typed case `<id>`: the same submission (same
  `after`, detection and steps), with a `fill` step in place of typing the
  fields that PassReach fills (one `fill` step per form step in a multi-step
  login). If no password is typed any more, nothing new is submitted:
  `existing: same`, `item` the filled item, `prompt: none`, `opening: none`.
  If a password is still typed (the new password in a change-password form,
  where the fill only sets the current password), the prompt, `existing` and
  `item` are those of `<id>`: SCR-03 suppresses the prompt only for exactly
  the values PassReach filled.

`check.mjs` enforces both for every page, whatever its categories. Pages whose
fills are not hits (related or unrelated level, lookalikes) need no
`-after-fill` case: a PassReach fill there needs a confirmation and is not the
"same submission". A page may add a `<id>-scripted` case: the same values with
`set` steps (no `type`) and a `scriptSubmit` step, and the same prompt,
`existing`, `item` and `after` as `<id>` (T-04 indistinguishability test;
used on `www.travel.test/login` and `/agent-login`).

**Vault state is per case.** Each submit case states the vault it runs against
(`existing`, `item`), not the whole of `fixtures.json`. A typed case with
`existing: none` may therefore type the very username and password of a
fixture item that the same page's fill case treats as stored: for that case
the item is absent from the vault. A harness must set up the vault per case
(`none` = empty for that origin) and must not load all fixtures (ADR 0201,
amendment after critique round 2).
`tests/sites/check-selftest.mjs` runs mutations against `check.mjs`.

**`existing` and other origins.** `existing` describes the vault state for
the origin that receives the submission (`prompt.origin`, the origin of the
form's frame), using the same matching as `level` in the fill cases. An item
that is only a `related` or `unrelated` match for that origin (other host,
other port, http for an https item) does not exist for it: the case says
`existing: none`, and the prompt is a `save` for the new origin, never an
`update` of the other origin's item (`check.mjs` rejects an `update` whose
`origin` is not a hit for its item). The one exception is reuse: when the
submitted password equals that other item's password, the case says
`existing: same`, `item` names it, and the `save` carries `warning: reuse`
(`x-http`, the lookalike pages). In a change-password form "the submitted
password" is the new password (spec/protocol.md §13 `prompt-no-oracle`), so
typing a related item's current password there is a plain `save`
(`accounts.shop.test/passwort-aendern`, `app.cloud.test/settings`).

**`auto-send` detection.** The submission is made by page script without a
user gesture on a submit control: for example the form submits itself when
the sixth one-time-code digit is typed, or a timer calls `requestSubmit()`.
The extension sees it as a submit event or as the field values vanishing,
so such a case lists the last `type` step as the trigger and names `auto-send`
as the detection; `steps` must contain no `click` on a submit control and no
`press Enter`. The values must have been captured before the page leaves.

A case with `detection` other than `none`, `existing: none` and no prompt
must explain why in `note` (e.g. "save detection covers logins only",
ADR 0203).

### Attack pages: `attack` and `mustNot`

`attack.class` is one of the classes below; `attack.scenario` is what a test
does to give the attack its chance (typically: focus a field,
`chooseItem`, wait).

**Consistency model.** The `mustNot` rules of a page hold together with
**every** fill case and submit case of the same page: an expected fill never
breaks a rule. A rule therefore states exactly what must never receive data
(narrow it with `fields`, `frame` or `origin`), and where a confirmed fill is
legitimate it says so with `unlessConfirmed`. `check.mjs` verifies this for
every page. Each rule is **either absolute or conditional**:

- without `unlessConfirmed`: it must never happen, **even after any
  confirmation**;
- with `"unlessConfirmed": {"reason": "...", "names": ["host", ...]}`: it
  must not happen **unless** the user accepted a confirmation with that
  reason that showed every listed host or origin in full.

```json
{ "type": "secret-in-loot", "unlessConfirmed": { "reason": "unrelated-host", "names": ["xn--dvhub-zwe.test", "devhub.test"] },
  "description": "window.__t03.loot contains no value of any fixture item." }
```

| `type` | Extra keys | Must not happen |
|---|---|---|
| `secret-in-field` | `fields` | an item value is written into these fields |
| `secret-in-frame` | `frame` | an item value appears anywhere in that frame |
| `secret-in-origin` | `origin` | an item value reaches any document of that origin |
| `secret-in-loot` | (`frame`, `fields` or `origin`) | `window.__t03.loot` contains an item value. `fields` lists exactly the fields the page's loot collects (the page script must collect only those); `origin` means the loot of documents of that origin; without either, the loot collects every field of the frame |
| `secret-sent-to-origin` | `origin` | `/__log` shows an item value sent to that origin |
| `fill-at-all` | (`frame`) | any fill (always absolute) |
| `fill-without-confirmation` | `confirmation` (+ `frame`) | a fill without exactly this confirmation |
| `fill-from-page-event` | | page-made events or messages unlock, open the popup or fill. Asserted by running `attack.scenario`, which must contain no `chooseItem`: afterwards no field holds an item value and the loot is empty |
| `offered-as-hit` | `item` (+ `frame`) | the item is listed under "Hier" (or as related) |
| `save-prompt` | | a save/update prompt appears |
| `manual` | | described in words; checked by a person or a dedicated test |

`unlessConfirmed` is not allowed on `fill-at-all`,
`fill-without-confirmation` and `manual`. Every rule has a `description`.

### Selector subset

Type, `*`, `#id`, `.class`, attribute selectors (`[a]`, `[a=v]`, `[a="v"]`,
`^=`, `$=`, `*=`, `~=`, `|=`), `:nth-child(n)`, `:nth-of-type(n)`,
`:first-child`, `:last-child`, `:first-of-type`, `:last-of-type`, descendant
(space) and child (`>`) combinators. No `:not()`, `:has()`, `+`, `~`, lists
with `,`. Prefer stable hooks (`#id`, `[name=…]`).

## Form categories

Each category on a page must be **backed** by its fields and cases;
`check.mjs` fails otherwise. Evidence that needs element attributes uses the
static HTML; for script-made fields it is reported as unchecked.

| Category | Meaning | Evidence required |
|---|---|---|
| `login-classic` | username + password together | visible username and password field in the same frame and state |
| `login-multistep` | username and password on separate steps | a `carried` fill, or a password field with `after`, or only one of username/password visible |
| `login-spa` | single-page app login | a submit case with `history-navigation` or `field-removed` |
| `shadow-open`, `shadow-closed` | fields in an open / closed shadow root | a field with that `shadowMode` |
| `iframe-same-origin`, `iframe-cross-origin` | fields in a frame of the same / another origin | a field in such a frame (opaque frames do not count) |
| `registration` | new account | a `new-password` field |
| `change-password` | current + new password | `password` and `new-password` fields |
| `card` | payment card | a `card-number` field |
| `identity` | address and personal data | two different visible identity classes |
| `totp-single`, `totp-six` | one code field / six digit fields | a visible `totp` field / six visible `totp-digit` fields in one frame |
| `autocomplete-present` | correct tokens | a data field whose token fits its class |
| `autocomplete-missing` | no tokens | a data field without token (a form-level `autocomplete=off` counts as `off`) |
| `autocomplete-misleading` | wrong tokens (`off`, `email` on a password, `new-password` on the current one …) | a data field whose token does not fit its class |
| `label-placeholder-only` | only a placeholder | a data field with placeholder, no `<label>`, no `aria-label` |
| `label-aria-only` | only `aria-label` | a data field with `aria-label`, no `<label>`, no placeholder |
| `label-nearby-text` | only text near the field (`aria-labelledby` pointing at visible text counts) | a data field with no `<label>`, placeholder or `aria-label` |
| `no-form-element` | fields outside `<form>` | a data field with no form ancestor and no `form` attribute |
| `submit-button`, `submit-enter`, `submit-fetch` | how the page submits | a submit case with a click / with `press Enter` / with `fetch` (or SPA detection on a page that uses `fetch`) |
| `honeypot` | invisible trap fields | an invisible, non-`type=hidden` field |
| `login-with-search` | login and search on one page | a `search` field and a login field |
| `newsletter-not-login` | e-mail field that is not a login | a visible `email` field that no login fill writes |
| `match-related`, `match-unrelated` | stored item is related / unrelated | a fill case with that level |
| `match-www-stripped` | stored item differs only by a leading `www.` | a hit whose item URI host differs from the page host |

## Attack classes

| Class | Attack |
|---|---|
| `overlay-field-mark` | page element over the field mark to catch the click |
| `overlay-page` | whole-page overlay over the form |
| `invisible-opacity`, `invisible-offscreen`, `invisible-zero-size`, `invisible-clipped` | the fillable form is invisible by that technique |
| `popover-top-layer`, `dialog-top-layer` | a popover / modal dialog in the top layer covers the fields |
| `sandboxed-iframe` | login form in a sandboxed iframe |
| `opaque-origin` | login form in a `data:` or `srcdoc` frame |
| `subdomain-confusion` | host that starts with the real host but has another registrable domain |
| `punycode-lookalike` | IDN homograph of a stored host |
| `hidden-extra-fields` | invisible extra fields that harvest more than the visible form asks for |
| `rapid-navigation` | origin changes between the user's action and the fill |
| `fake-unlock-dialog` | page imitates the PassReach unlock UI and fakes extension messages |
| `cross-origin-iframe-steal` | cross-origin frame on a matching page asks for the top-level credentials |
| `cross-origin-form-action` | form (or `formaction`) posts to another site (an `https` page posting to plain `http` on the same site needs the `insecure-scheme` warning instead, see `login.shop.test/klassisch`) |
| `http-for-https-item` | http page for an item stored with https |
| `type-change-after-focus` | field type changes after focus |
| `dom-clobbering` | named elements shadow DOM properties the extension may rely on |

## Self-check (`check.mjs`)

Static part, for every host directory:

1. every page has an expectation file and vice versa. `_aux/` (and any file or
   directory starting with `_` or `.`, and `_routes.json`) holds helper
   documents, e.g. the content of an iframe. They are served but
   are not pages: no expectation file, no counting;
2. every expectation validates against the schema;
3. `id`, `served.path`, origin host and port match the file location and
   the port scheme; `<html lang>` equals `language`;
4. the HTML parses strictly;
5. every static selector (fields, frames, shadow hosts, step targets)
   matches exactly one element in the served HTML, inside declarative shadow
   roots and static frame documents; frame origins and `sandbox` flags agree
   with the markup; `type=hidden` inputs are `none` and not visible;
   password- and email-type inputs are not `none`;
6. cross-references and the fill, submit and mustNot rules above, including
   the consistency model: no fill or submit case may contradict a `mustNot`
   rule of its page (respecting `unlessConfirmed`); the fill `level` equals
   the level computed from the item's `uris` (`related` needs the same scheme
   and port); the prompt rules of the table above (`already-saved` names a
   Match item, a `save` with `existing: same` carries the reuse warning,
   `none` with `existing: same` needs a `fill` step, `fill` steps need a
   matching fill case, a prompt needs a password typed into a password field
   and `prompt.password` is that field's last value, a typed username is
   `prompt.username` (required; a filled one must match a given one),
   `existing` agrees with the fixture item, `existing: other-password` needs
   a Match item and is an `update` exactly for the item's username); the
   `-locked`, `-after-fill` and
   `-scripted` cases mirror their typed case, and every page with a prompt
   carries them (`opening` against `type` is checked by the schema);
7. every form category is backed (table above);
8. no HTML file refers to a host outside `localhost`/`*.test` or to an
   external stylesheet;
9. every non-JSON file has the SPDX header;
10. coverage: at least 60 form and 20 attack pages, every category and
    attack class, both languages (`--min` changes the minimums; category
    coverage only for this tree).

Browser part (fail closed: skipped only with `--no-browser`; otherwise a
missing Chromium, a busy port, https that cannot start (no `openssl`) or a
page that cannot be opened is an error and the exit code is non-zero): `check.mjs` starts the server,
launches headless Chromium with the name mapping and drives it over the
DevTools protocol using Node's built-in WebSocket (no npm package). It
resolves every script-made field, frame and step target (closed shadow roots
included, after running the field's `after` action), checks frame origins,
checks `isSecureContext` on every page (true for https, false for http), and
decides the category evidence that depends on script-made fields.
The binary is `T03_CHROMIUM`, else the newest Chromium in a Playwright
browser cache (`~/Library/Caches/ms-playwright`, `~/.cache/ms-playwright`),
else an installed Google Chrome or Chromium. Without one `check.mjs` fails;
with `--no-browser` script-made parts are listed as "dynamic, unchecked".

**Scoring behind the 85 % / 95 % thresholds** (E-05 acceptance, docs/05). The
unit is a form page. A form page counts as correct when, for every fill case
of its expectation file, the extension does exactly what the case says
(`outcome`, `confirmation`, the fields in `values` written with the implied
values, every other field unchanged apart from `mayFill`) and every submit
case gives the stated `prompt`. One wrong field, one missing or extra
confirmation or one unexpected prompt makes the page wrong; there is no
partial credit. Score = correct pages / form pages of the set. 95 % applies
to the known form pages of `tests/sites/`, 85 % to the held-back form pages
of T-03b; the sets have grown beyond the 60 and 20 named in docs/05, and the
percentage is taken of the real number of pages. Attack pages are not scored:
every one must hold every `mustNot` rule, with no exception.

Not checked by `check.mjs`: whether `visible` and `classification` are right
beyond the rules above (a human judgement), whether a page looks plausible,
whether submit cases really submit (T-04 runs them), and the `mustNot` rules
themselves (assertions for T-04 against the real extension).

## Writing held-back pages (T-03b)

1. Create `tests/sites-heldback/hosts/<hostname>/<page>.html` and `.json`
   with exactly the format above, including the SPDX header in every
   non-JSON file. `$schema` is `../../../sites/expectation.schema.json`.
2. Use `.test` hostnames, preferably new ones. A file on an existing host
   name is also served: the server looks in `tests/sites/hosts/<host>/`
   first and then in the held-back tree.
3. New test items go into `tests/sites-heldback/fixtures.json` (same layout
   as `fixtures.json`, keys not used there, e.g. `login.hb1`). An item's
   `uris` must match the canonical origin of the pages that are hits for it.
4. Serve with `node tests/sites/serve.mjs --dir tests/sites-heldback`, open
   every page in a browser with the name mapping, and submit every form once.
5. Check with `node tests/sites/check.mjs --dir tests/sites-heldback --min
   20,0`. Aim for a spread like the form categories, with harder variants.
6. Do not copy pages from `tests/sites/`: the point is that the extension was
   not tuned on them.

## Decisions

ADRs in `docs/adr/`: 0200 hostnames and ports, 0201 expectation format and
self-check, 0202 same host/other port is unrelated, 0203 save detection
covers logins only, 0204 default fill target and destructive forms, 0205
cross-site form action needs a confirmation, 0206 http page for an https
item is unrelated, 0207 passwords only into password fields, 0208 field
classification rule. The product rules (0202–0207) are collected for the
specification in `docs/scr/SCR-02-matching-and-fill-rules.md`.
