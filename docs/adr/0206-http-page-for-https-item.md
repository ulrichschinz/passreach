# 0206 — http page on the host of an https item is "Kein Bezug"

- Status: accepted (applied to 04/07/08 via SCR-02 on 2026-12-12; was: proposed product rule, collected in SCR-02) (corrected in the T-03 fix round)
- Date: 2026-12-12
- Work package: T-03 (affects C-08, E-05, E-06)

## Decision
docs/08 §6 says `http://` never counts as a hit for an `https` item. An http
page on the same host is therefore **unrelated** ("Kein Bezug"), consistent
with ADR 0202 (same host, other port): it appears only through the search,
not under "Verwandte Seiten", and offers no "merken". Filling needs the
warning confirmation (`insecure-scheme`) that names both origins with their
scheme and says the connection is not encrypted. When the submitted
credentials equal the stored ones, no save prompt is shown.

## Rationale
Security: never send a password over plain http without a warning, and never
make an http URI part of the item by a quick click. The first version listed
the page as "related", which contradicted docs/08 §6 and ADR 0202.

## Amendment 2026-12-12 (SCR-03 fix round 2)
The sentence "When the submitted credentials equal the stored ones, no save prompt is
shown" is withdrawn. It made the prompt an oracle: a network attacker who controls
`http://H` could submit candidate passwords by script and see from the popup (blur,
`document.hasFocus()`) whether one equals the stored password of the `https` item. Now a
submission on the `http` page gives the same prompt behaviour whatever was submitted: a
badge-only save prompt for the `http` origin (as on every plain-`http` page), never an
update of the `https` item, and no http URI by a quick click. The full rule is "no
stored-password oracle" (SCR-02 rule 8; `docs/08` §6; `spec/protocol.md` §13).

## Amendment 2026-12-12 (SCR-03 fix round 3)
The prompt rule is now option B, "badge only" (owner's choice between options A and B
pending, SCR-03): no save or update prompt opens automatically on any page, so the `http`
page needs no rule of its own. A submission there gives only the toolbar badge, whatever
was submitted; when the user opens the popup it offers a save for the `http` origin —
with the reuse warning naming the `https` item and its host, and no default action, when
the password equals that item's — never an update of the `https` item, and no http URI by
a quick click. Rule `prompt-no-oracle`: SCR-02 rule 8; `docs/08` §6; `spec/protocol.md` §13.
