# 0206 · http page on the host of an https item

Status: accepted (T-03) · Date: 2026-12-11

## Decision
An `http://` page on the same host as an `https://` item is listed under
"Verwandte Seiten" (level related), never as a hit (docs/08 §6). Filling
needs a confirmation that says the connection is not encrypted
(`insecure-scheme`) and names the host. When the submitted credentials equal
the stored ones, no save prompt is shown (no http URI is added to the item).

## Rationale
Security: never silently send a password over plain http, and never make an
http URI part of the item by a quick click. Ease of use: the user can still
fill knowingly, e.g. on an intranet that has no TLS.
