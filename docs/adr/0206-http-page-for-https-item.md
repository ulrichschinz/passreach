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
