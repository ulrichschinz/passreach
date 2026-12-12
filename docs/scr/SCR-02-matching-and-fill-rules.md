# SCR-02 — Matching and fill rules made precise by T-03

- Status: **applied** 2026-12-12 (branch `f02b-spec-clarifications`, together with SCR-03); see "Edits made by this SCR"
- Date: 2026-12-12
- Origin: work package T-03 (test sites), critique round 1
- Affected packages: **C-08** (`pr-match`), **E-05** (detect and fill), **E-06** (save and update); T-04 asserts the rules against the T-03 pages

## Why
Writing expectation files for 100 pages forced decisions that docs/04 §6.2,
docs/07 §4.2–4.3 and docs/08 §6 leave open or state only implicitly. The
T-03 pages already expect these rules, so E-05/E-06 must implement them and
the specification should say them. Each rule has an ADR with the reasoning.

## Rules

| # | Rule | ADR | Where it belongs | Packages |
|---|---|---|---|---|
| 1 | Same host on another port is **unrelated** ("Kein Bezug"), not related; likewise another host of the same site with another scheme or port (Related needs the same scheme and port, or both default; SCR-03 fix round 1). The warning shows `host:port` for both sides when the hosts are equal. A save there is a new login, never an update. | 0202 | 08 §6 table, after "Verwandt" | C-08, E-05, E-06 |
| 2 | An `http://` page on the host of an `https` item is **unrelated**: only through the search, no "Verwandte Seiten" entry, no "merken"; fill only after a warning (`insecure-scheme`) naming both origins with scheme. A submission there gives the same prompt behaviour whatever was submitted: a badge-only save prompt for the `http` origin (rule 8), never an update of the `https` item; an http URI is never added by a quick click (amended by SCR-03 fix round 2; was: "same credentials submitted → no save prompt", which made the prompt an oracle for a network attacker on `http`). | 0206 | 08 §6, the bullet "`http://` zählt nie als Treffer" | C-08, E-05, E-06 |
| 3 | Save/update detection covers **logins only** (a password or new-password field with a username, possibly from the previous step). Card, address and identity forms raise no prompt in v1; a CVV in a password-type field is not a credential; one-time codes are never offered for saving. | 0203 | 07 §4.3, "Erkennung" | E-06 |
| 4 | **Default fill target** without a focused field: the first visible form with a current-password field, else the first visible login-like form. Forms for destructive actions (delete/close account, revoke) are filled only if the fill was started from one of their fields. | 0204 | 07 §4.2, "Tastenkürzel" | E-05 |
| 5 | **Cross-site submission target**: if the effective target (`formaction` of the default button, else the form `action`) has another registrable domain than the frame, the fill needs a confirmation naming the target host (`cross-origin-form-action`). Same-site targets fill normally, except a plain-`http` target from an `https` page, which needs the `insecure-scheme` warning naming the target origin (08 §6 "Füllen auf http nur mit Warnung"). Attributes are read via the prototypes (`Element.prototype.getAttribute.call`), never via clobberable properties. | 0205 | 04 §6.2 as a new rule after rule 3 | C-08 (registrable domain), E-05 |
| 6 | **Password only into password fields**: the pre-fill re-check re-classifies the targets; a password is written only into a field that is `type=password` at that moment, else the whole fill is refused with a reason and a copy offer. | 0207 | 04 §6.2 rule 2 | E-05 |
| 7 | **Update only on a Match; reused stored password** (added from the held-back pages, T-03b; amended by SCR-03 fix round 1 for goal Z7): an `update` prompt is offered only for an item that is a Match for the submitting origin; on every Related or Unrelated origin (lookalike, other host, other port or scheme) a submission gives at most a `save` prompt for that origin — also with the same username and another password. (Fix round 1 made the opening depend on whether the password equals a stored one; fix round 2 replaced that by rule 8.) | 0202, 0206 | 07 §4.3, 08 §6, protocol §13 | E-06, C-08 |
| 8 | **No stored-password oracle** (`prompt-no-oracle`, added by SCR-03 fix round 2 for goal Z7): whether and how a save or update prompt opens never depends on a comparison with stored passwords. Every submission detected as a login raises a prompt that opens automatically where the browser allows; no prompt only when the submitted values are exactly those PassReach filled into the form or the origin is on "never for this site"; on **every** plain-`http` page the prompt is badge only, whatever was submitted. Stored-password comparisons run only after trusted user input in the password field and change only the prompt's content, never anything the page can observe (focus, timing, DOM, network). Reuse (the password equals that of a stored item whose URIs do not match this origin): the prompt warns, names that item and its host, has no default action, and saving needs an explicit choice. Locked vault: the same prompt the same way, asking to unlock. Script-submitted candidates must be indistinguishable to the page. | 0206 | 07 §4.3, 08 §6, protocol §13 | E-06, C-08, T-03, T-03b, T-04 |

## Measured cost of rule 6
Two of the 80 form pages have a case the rule refuses: the "Show password"
toggle switched on (`www.mail.test/signin-password`, case `shown`) and a CSS-masked
`type=text` PIN (`banking.bank.test/maskiert`). The attack page
`banking.bank.test/x-typwechsel` is the case the rule exists for. If the
coordinator prefers ease of use, the alternative is: fill when the field was
`type=password` at detection time **and** the change was made by the user
(toggle click); this needs a reliable "user-initiated" signal and is not
proposed.

## Adjusted expectations (T-03)
These expectation files encode the rules; T-04 asserts them:

- Rule 1: `www.versand.test/anmelden-b2b`.
- Rule 2: `login.shop.test/x-http` (level `unrelated`, confirmation `insecure-scheme` naming both origins; `mustNot` with `unlessConfirmed`), `intranet.test/login` (http item on http). After SCR-03 fix round 2 the submit case of `x-http` with the stored credentials expects a badge-only save prompt, not `none` (rule 8); T-03's owner adjusts the file.
- Rule 3: `pay.shop.test/kasse`, `www.news.test/abo`, `www.gewinnspiel.test/teilnahme`, all code-entry pages (submit cases with `prompt: none` and a note).
- Rule 4: `devhub.test/settings-password` (case with `startedFrom: "none"` fills the change form; case `from-delete-form` with `startedFrom: "delPass"` fills the delete form).
- Rule 5: `login.shop.test/x-formaction`, `www.mail.test/x-clobbering`, `community.forum.test/x-overlay-page` (cross-site: confirmation); `login.shop.test/schnell` (same-site: no confirmation); `login.shop.test/klassisch` (same host, http target: `insecure-scheme` warning).
- Rule 6: `www.mail.test/signin-password` (case `shown`), `banking.bank.test/maskiert`, `banking.bank.test/x-typwechsel`.

## Not changed
docs/08 §6 otherwise applies as written, including the www-stripping in
mode `host` (`news.test/anmelden` is a hit for an item stored for
`www.news.test`) and the `localhost` rule (T-03 no longer uses
`*.localhost`, ADR 0200).

## Edits made by this SCR (applied 2026-12-12)
- `docs/08-protokoll-praezisierung.md`: note "Änderungen durch SCR-02" at the top; §6 gets
  rule 1 (other port is "Kein Bezug"), rule 2 (http page on the host of an https item) and
  rule 7 (no update across hosts) as bullets below the table.
- `docs/04-systemarchitektur.md`: note at the top; §6.2 rule 2 extended by rule 6
  (password only into fields that are `type=password` at fill time); rule 5 added as
  rule **3a** (submission target), so that the existing rule numbers stay valid.
- `docs/07-produkt-und-paritaet.md`: note at the top; §4.2 gets rule 4 (fill target without
  a focused field, destructive forms) after "Tastenkürzel"; §4.3 gets rule 3 (logins only)
  and rule 7 after "Erkennung".
- `spec/protocol.md` §13 mirrors rules 1, 2 and 7 (the English spec must not contradict
  `08` §6).
- ADRs 0202–0207 keep their text; only their status line now says accepted and applied.
- Amended by SCR-03 fix round 1 (2026-12-12): rules 1, 2 and 7 as above; the held-back T-03b
  expectations for the lookalike case must follow the amended rule 7 (see SCR-03).
- Amended by SCR-03 fix round 2 (2026-12-12): rule 2 (no exception without a prompt on
  `http`), rule 7 (no opening that depends on stored passwords) and the new rule 8; ADR 0206
  carries a dated amendment note. T-03, T-03b and T-04 follow rule 8 (see SCR-03).
