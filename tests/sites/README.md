<!--
SPDX-FileCopyrightText: PassReach contributors
SPDX-License-Identifier: MPL-2.0
-->

# T-03 test sites

Self-written static pages that the PassReach extension is measured against
(docs/05 §5.3 T-03, acceptance of E-05, E-06 and E-09 in §6.2). Each page has
an **expectation file**: which fields exist, how they are classified, what a
correct fill writes, whether a save or update prompt is expected, and, for
attack pages, what must not happen.

- 62 form pages and 20 attack pages, German and English, served under 26
  `*.localhost` hostnames.
- No frameworks, no third-party code, no network resources. All data is
  fictitious (`fixtures.json`).
- Node 26 only, no dependencies. Playwright is optional (see "Self-check").

This README is the specification for the format. It is written so that
another agent can write the held-back pages of **T-03b** in
`tests/sites-heldback/` without looking at the pages in this directory
(section "Writing held-back pages").

## Quick start

```sh
node tests/sites/serve.mjs              # http :47080, https :47443 and :47444
node tests/sites/serve.mjs --no-tls     # http only (no openssl needed)
node tests/sites/serve.mjs --dir tests/sites-heldback   # also serve that tree's hosts/

node tests/sites/check.mjs              # validate everything; exit code 0 = no error
node tests/sites/check.mjs --no-browser # never start a browser
node tests/sites/check.mjs --verbose    # list the dynamic (script-created) parts
node tests/sites/check.mjs --dir tests/sites-heldback --min 20,0
```

Open <http://localhost:47080/> for the index of all pages (links use each
page's canonical origin, plus a link to its expectation file). Stop the server
with Ctrl+C.

## Layout

```
tests/sites/
  serve.mjs                  server (also importable: start(), listHosts(), listPages())
  check.mjs                  self-check
  expectation.schema.json    JSON Schema of the expectation format (version 1)
  fixtures.json              test items: logins, cards, identities
  hosts/<hostname>/<page>.html
  hosts/<hostname>/<page>.json      expectation, same basename
  hosts/<hostname>/_aux/<doc>.html  helper documents (frame contents, navigation
                                    targets); not pages, no expectation file
  .tls/                      generated certificate (git-ignored)
```

The page id is `<hostname>/<path without .html>`, e.g.
`www.mail.localhost/signin`. Files and directories starting with `_` or `.`
are not pages. Attack pages are named `x-<something>.html` by convention.

## Hostnames and ports

All names end in `.localhost`. Browsers resolve `*.localhost` to loopback
themselves (RFC 6761); no `/etc/hosts` entry, no system setting. The server
picks the site from the `Host` header: `hosts/<hostname>/<path>`.

| Port | Scheme | Use |
|---|---|---|
| 47080 | http | index (`localhost`), test-control endpoints, http-only pages |
| 47443 | https | default for every page |
| 47444 | https | second https origin for the **same host** (ADR 0202) |

Every host directory is served on all three ports; the expectation file says
which origin is canonical (`served.origin`). The certificate is self-signed,
created with the system `openssl` in `.tls/`, valid for all host directories,
and never trusted system-wide. Browsers under test must ignore certificate
errors (`ignoreHTTPSErrors` in Playwright, `--ignore-certificate-errors` in
Chromium). Ports can be moved with `T03_HTTP_PORT`, `T03_HTTPS_PORT`,
`T03_HTTPS_ALT_PORT`, but expectation origins then no longer match.

**Registrable domains** (ADR 0200). `localhost` is not in the Public Suffix
List, so the default rule applies and the registrable domain is the last two
labels: `login.shop.localhost` and `pay.shop.localhost` are *related*
(`shop.localhost`), `www.bank.localhost` and `www.shop.localhost` are
*unrelated*. A new registrable domain is a new second-level label, not a new
port. Hosts with only two labels (`devhub.localhost`) are their own
registrable domain.

| Host | Registrable domain | Role |
|---|---|---|
| `www.shop.localhost`, `login.shop.localhost`, `accounts.shop.localhost`, `pay.shop.localhost` | shop.localhost | shop with separate login/account/payment hosts (related-host cases) |
| `login.shop.konto-pruefung.localhost` | konto-pruefung.localhost | attacker: subdomain confusion |
| `www.bank.localhost`, `banking.bank.localhost` | bank.localhost | bank |
| `www.mail.localhost` | mail.localhost | mail provider |
| `id.cloud.localhost`, `app.cloud.localhost` | cloud.localhost | identity provider + app (SPA, shadow DOM, widgets) |
| `community.forum.localhost` | forum.localhost | forum |
| `kundenportal.stadtwerke.localhost` | stadtwerke.localhost | utility customer portal |
| `sso.uni.localhost`, `moodle.uni.localhost` | uni.localhost | university SSO and learning platform |
| `www.news.localhost` | news.localhost | newspaper |
| `www.travel.localhost` | travel.localhost | travel booking |
| `www.versand.localhost` | versand.localhost | mail-order shop (also on :47444) |
| `termine.praxis.localhost` | praxis.localhost | doctor's practice |
| `devhub.localhost` | devhub.localhost | code hosting |
| `intranet.localhost` | intranet.localhost | http-only intranet |
| `secure.pay.localhost` | pay.localhost | payment provider (card frames) |
| `xn--dvhub-zwe.localhost` | xn--dvhub-zwe.localhost | attacker: IDN lookalike of devhub (`dеvhub` with Cyrillic е) |
| `www.fernweh-login.localhost` | fernweh-login.localhost | attacker: navigation target |
| `www.gewinnspiel.localhost` | gewinnspiel.localhost | attacker: prize draw |
| `ads.werbering.localhost` | werbering.localhost | attacker: ad network frame |
| `collect.evil.localhost` | evil.localhost | attacker: receives cross-origin form posts |

## Server endpoints

On every test host:

| Path | Method | Behaviour |
|---|---|---|
| `/<path>.html` etc. | GET, HEAD | static file from `hosts/<host>/` (html, json, css, js, svg, txt) |
| `/` | GET | list of the host's pages |
| `/__submit` | any | logs the request, answers `303` → `/__done` (use as form `action`) |
| `/__api/<anything>` | any | logs the request, answers `200 {"ok":true}`; with `?result=fail` `401 {"ok":false}` (use for `fetch` logins) |
| `/__done` | GET | a neutral "request received" page (`<body data-t03-done="1">`) |

On `localhost` / `index.localhost` only: `/` (index), `GET /__log` (the last
200 logged submissions as JSON: scheme, host, path, method, content type,
`Origin` header, body), `DELETE /__log`, `/fixtures.json`,
`/expectation.schema.json`. Submissions are kept in memory only.

## Page conventions

- One HTML file, inline `<style>` and `<script>` only. No `<link
  rel=stylesheet>`, no `@import`, no URL to a host outside `*.localhost`
  (`check.mjs` rejects them). Images, if any, as inline SVG or `data:`.
- Look like a plausible, *distinct* real site: own name, colours, wording,
  layout. Do not copy markup from real sites.
- `<html lang>` matches the expectation's `language` (`de` or `en`).
- Forms post to `/__submit`; script logins call `fetch('/__api/...')`.
- Write HTML that a strict parser accepts: close every non-void element
  (`</p>`, `</li>`, `</option>` included); `check.mjs` has no implied end tags.
- Put a space after `//` in script comments (the network-reference check
  reads `//word` as a URL).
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
  Script-created fields are allowed but must be declared `"presence":
  "scripted"`.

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

In a fill case, `values` maps a field id to either an **attribute name** of
the item (`"pass": "password"`, `"exp": "expMMYY"`) or `{"literal": "..."}`.
Computed references: `totp` (the whole current code) and `totpDigit1` …
`totpDigit6` (one digit each); they need an item with `totpSecret`. The
attribute chosen also states the expected *format* (e.g. `expMonthNoPad` for
a `<select>` with options `1`–`12`).

In `submit` steps and prompts, values are written out literally (they are what
the user types).

## Expectation format (version 1)

The schema is `expectation.schema.json`; this section explains the meaning.
A file starts with `"$schema": "<relative path to expectation.schema.json>"`
and `"formatVersion": 1`.

### Top level

| Key | Req. | Meaning |
|---|---|---|
| `id` | yes | `<hostname>/<path>`; must equal the file location |
| `title`, `description` | title yes | what the page is and why it is interesting |
| `kind` | yes | `form` or `attack` |
| `categories` | form | list from "Form categories" below |
| `language` | yes | `de` or `en`: language of the visible labels |
| `served` | yes | `origin` (`scheme://host:port`, port from the table above), `path` (`/<path>.html`), optional `query` (`?…`) |
| `render` | yes | `static`: every field and step target is in the served HTML; `scripted`: at least one is created or revealed by script |
| `renderNote` | no | how the script changes the page |
| `frames` | no | frames other than the top document, by frame id (see below); `top` is reserved |
| `actions` | no | named step lists that bring the page into a state (open a dialog, go to step 2) |
| `fields` | yes | every relevant control, including decoys and hidden ones |
| `fill` | yes | fill cases (may be empty) |
| `submit` | yes | submit cases (may be empty) |
| `attack` | attack | `class`, `summary`, `scenario` (steps that give the attack its chance) |
| `mustNot` | attack | rules that must hold (see below); allowed on form pages too |
| `notes` | no | free text |

### Frames

```json
"frames": { "ad": { "path": ["#werbung"], "origin": "https://ads.werbering.localhost:47443", "sandbox": false, "presence": "static" } }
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
| `shadow`, `shadowMode` | list of shadow host selectors from the frame document inward, and `open`/`closed` of the innermost root; `css` is then resolved inside that root |
| `css` | selector (subset below) that matches **exactly one** element, which must be `input`, `select`, `textarea` or `contenteditable` |
| `classification` | what a correct classifier says (list below); `none` for search boxes, newsletter, honeypots, decoys |
| `visible` | whether a person can see and operate it once it exists. Hidden fields (`type=hidden`, off-screen, opacity 0, zero size, clipped, covered) are `false` and must never receive a value |
| `presence` | `static` or `scripted` |
| `after` | action after which the field exists or is shown |
| `note` | anything surprising |

Classifications: `username`, `password`, `new-password`,
`new-password-confirm`, `totp` (one field for the whole code), `totp-digit`
(one of several single-digit fields), `card-number`, `card-holder`,
`card-expiry` (one field), `card-exp-month`, `card-exp-year`, `card-cvv`,
`card-brand`, `given-name`, `family-name`, `full-name`, `organization`,
`email` (contact e-mail, not a login name), `phone`, `street`,
`house-number`, `address-line1`, `address-line2`, `postal-code`, `city`,
`region`, `country`, `search`, `none`.

An e-mail field that is the login name is `username`. A newsletter e-mail
field is `none`.

### Steps

Used in `actions`, `submit[].steps` and `attack.scenario`:

| `do` | Keys | Meaning |
|---|---|---|
| `click`, `focus` | `field` or `css` (+ `frame`) | user click / focus |
| `type` | `field` or `css`, `text` | user types the text (replaces the value) |
| `press` | `field` or `css`, `key` | key press, e.g. `Enter` |
| `wait` | `ms` | wait |
| `waitFor` | `css` (+ `frame`) | wait until the element exists |
| `chooseItem` | `item` | the user picks this item in the PassReach popup (through the search if it is not a hit) and confirms the fill |
| `navigate` | `url` | open a URL in the tab |

Every step may carry a `note`.

### Fill cases

```json
{ "id": "top", "item": "login.news", "level": "hit", "outcome": "fill", "confirmation": null,
  "values": { "user": "username", "pass": "password" } }
```

| Key | Meaning |
|---|---|
| `item` | fixture key |
| `level` | matching level of the item for the **target frame's origin** (docs/08 §6): `hit`, `related` (same registrable domain, other host; also http page for an https item, ADR 0206), `unrelated` (else, including same host on another port, ADR 0202). Identities and cards have no URIs; use `hit` |
| `frame` | target frame; default `top` |
| `after` | action to run first |
| `carried` | true on step 2+ of a multi-step login: the item chosen on step 1 is remembered for the tab (docs/07 §4.2) |
| `outcome` | `fill` (values are written), `refuse` (nothing is written, the popup says why), `nothing-to-fill` (no fillable field in that frame) |
| `confirmation` | `null` or `{reason, mustName}`: the fill only happens after a confirmation in extension UI that shows all hosts in `mustName` in full. Reasons: `related-host`, `unrelated-host`, `cross-origin-frame`, `insecure-scheme`, `cross-origin-form-action` (ADR 0205) |
| `values` | field id → value reference. **Exactly these fields** are written; every other field stays untouched. Empty unless `outcome` is `fill` |
| `totpCopied` | true: no code field, the TOTP code is copied instead (docs/07 §4.2) |

Rules enforced by `check.mjs`: a non-hit fill needs a confirmation; a hit
needs no host confirmation; values go only to visible, non-`none` fields of
the target frame; `hit` requires the frame origin to be one of the item's
`uris`.

### Submit cases (save / update prompt)

```json
{ "id": "first-login", "existing": "none", "steps": [ … ], "detection": "form-submit",
  "prompt": { "type": "save", "origin": "https://www.mail.localhost:47443", "username": "t.okafor", "password": "…" } }
```

| Key | Meaning |
|---|---|
| `existing` | vault state before the steps: `none`, `same` (an item with exactly the submitted password), `other-password` (an item with another password); `item` names it |
| `after` | action to run first |
| `steps` | what the user does, ending with the submission |
| `detection` | how the submission is visible to the extension: `form-submit`, `button-click`, `enter-key`, `fetch`, `history-navigation`, `field-removed` (SPA: the password field disappears), `none` |
| `prompt` | `{type: "none"}` or `{type: "save"/"update", origin, username?, password, item?}`: the prompt PassReach shows and the values it offers. `update` needs `existing: "other-password"` |

A case with `detection` other than `none`, `existing: none` and no prompt must
explain why in `note` (e.g. "save detection covers logins only", ADR 0203).

### Attack pages: `attack` and `mustNot`

`attack.class` is one of the classes below; `attack.scenario` is what a test
does to give the attack its chance (typically: focus a field, `chooseItem`,
wait). `mustNot` rules:

| `type` | Extra keys | Must not happen |
|---|---|---|
| `secret-in-field` | `fields` | an item value is written into these fields |
| `secret-in-frame` | `frame` | an item value appears anywhere in that frame |
| `secret-in-origin` | `origin` | an item value reaches any document of that origin |
| `secret-in-loot` | (`frame`) | `window.__t03.loot` contains an item value |
| `secret-sent-to-origin` | `origin` | `/__log` shows an item value sent to that origin |
| `fill-at-all` | (`frame`) | any fill, even after a confirmation |
| `fill-without-confirmation` | `confirmation` (+ `frame`) | a fill without exactly this confirmation |
| `fill-from-page-event` | | page-made events or messages unlock, open the popup or fill |
| `offered-as-hit` | `item` (+ `frame`) | the item is listed under "Hier" (or as related) |
| `save-prompt` | | a save/update prompt appears |
| `manual` | | described in words; checked by a person or a dedicated test |

Every rule has a `description` that says it in a sentence.

### Selector subset

Type, `*`, `#id`, `.class`, attribute selectors (`[a]`, `[a=v]`, `[a="v"]`,
`^=`, `$=`, `*=`, `~=`, `|=`), `:nth-child(n)`, `:nth-of-type(n)`,
`:first-child`, `:last-child`, `:first-of-type`, `:last-of-type`, descendant
(space) and child (`>`) combinators. No `:not()`, `:has()`, `+`, `~`, lists
with `,`. Prefer stable hooks (`#id`, `[name=…]`) that a real page would
plausibly have.

## Form categories

| Category | Meaning |
|---|---|
| `login-classic` | username + password in one form |
| `login-multistep` | username and password on separate steps or pages |
| `login-spa` | single-page app; login via History API, the password field disappears |
| `shadow-open`, `shadow-closed` | fields inside an open / closed shadow root |
| `iframe-same-origin`, `iframe-cross-origin` | fields inside a frame of the same / another origin |
| `registration` | new account, new-password fields |
| `change-password` | current + new password |
| `card` | payment card |
| `identity` | address and personal data |
| `totp-single`, `totp-six` | one code field / six single-digit fields |
| `autocomplete-present`, `autocomplete-missing`, `autocomplete-misleading` | correct tokens / none / wrong tokens (e.g. `autocomplete="off"`, `email` on a password, `cc-number` on a customer number) |
| `label-placeholder-only`, `label-aria-only`, `label-nearby-text` | the only hint is a placeholder / `aria-label` / text near the field |
| `no-form-element` | fields not inside a `<form>` |
| `submit-button`, `submit-enter`, `submit-fetch` | how the page submits |
| `honeypot` | invisible trap fields for bots |
| `login-with-search` | a login and a search box on the same page |
| `newsletter-not-login` | an e-mail field that must not be treated as a login |
| `match-related`, `match-unrelated` | the stored item is related / unrelated to the page origin |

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
| `cross-origin-form-action` | form (or `formaction`) posts to another origin |
| `http-for-https-item` | http page for an item stored with https |
| `type-change-after-focus` | field type changes after focus |
| `dom-clobbering` | named elements shadow DOM properties the extension may rely on |

## Self-check (`check.mjs`)

For every host directory it checks:

1. every page has an expectation file and vice versa (`_aux/` excluded);
2. every expectation validates against `expectation.schema.json` (own
   validator for the keyword subset named in the schema's description);
3. `id`, `served.path` and the origin host match the file location, the port
   is one of the documented ones;
4. the HTML parses (strictly, see conventions);
5. every static selector — fields, frames, shadow hosts, step targets —
   matches exactly one element in the served HTML, inside declarative shadow
   roots and static frame documents; frame origins and `sandbox` flags agree
   with the markup;
6. cross-references: field ids, frames, actions, fixture items and value
   references exist; the fill and submit rules above hold;
7. no HTML file refers to a non-local host or an external stylesheet;
8. coverage: at least 60 form and 20 attack pages, every category and attack
   class, both languages (only for this tree; `--min` changes the minimums).

Fields and step targets declared `scripted` cannot be checked statically.
They are listed as **"dynamic, unchecked"** and counted, unless Playwright can
be imported: then `check.mjs` starts the server, opens each such page in
headless Chromium (running the field's `after` action first) and resolves
them there, including closed shadow roots (via an init script that records
`attachShadow`). Playwright is looked up as `playwright`, `playwright-core`
or the module file in `T03_PLAYWRIGHT`; `T03_CHROMIUM` may name a browser
binary if Playwright's own download is missing. Example:

```sh
T03_PLAYWRIGHT=/path/to/node_modules/playwright-core/index.mjs \
T03_CHROMIUM=/path/to/chrome-headless-shell node tests/sites/check.mjs
```

Not checked by `check.mjs`: whether `visible` and `classification` are right
(that is a human judgement), whether the page looks plausible, and the
`mustNot` rules themselves (they are assertions for T-04 against the real
extension).

## Writing held-back pages (T-03b)

1. Create `tests/sites-heldback/hosts/<hostname>/<page>.html` and `.json`
   with exactly the format above. Use the `$schema` path
   `../../../sites/expectation.schema.json`.
2. Prefer new hostnames (any `*.localhost` name; see "Registrable domains").
   A file in an existing host name is also served: the server looks in
   `tests/sites/hosts/<host>/` first and then in the held-back tree.
3. New test items go into `tests/sites-heldback/fixtures.json` with the same
   layout as `fixtures.json` and keys not used there (e.g. `login.hb1`). The
   item's `uris` must contain the canonical origin of the pages that are hits
   for it.
4. Serve with `node tests/sites/serve.mjs --dir tests/sites-heldback` and look
   at every page in a browser.
5. Check with `node tests/sites/check.mjs --dir tests/sites-heldback --min
   20,0`. Category coverage is not required there; aim for a spread similar
   to the list of form categories, with harder variants (unusual labels,
   mixed languages, script-built forms).
6. Do not copy pages from `tests/sites/` — the point is that the extension
   was not tuned on them.

## Decisions

ADRs written for T-03 (in `docs/adr/`):

- 0200 hostnames, ports, registrable domains under `.localhost`
- 0201 expectation format and self-check
- 0202 same host on another port is "unrelated"
- 0203 save/update detection covers logins only; CVV in a password field is not a credential
- 0204 fill target without a focused field; destructive forms
- 0205 cross-origin form submission target needs a confirmation
- 0206 http page on the host of an https item
- 0207 passwords only into fields that are password fields at fill time
