# 0202 — Same host on another port is "unrelated", not "related"

- Status: accepted (applied to 04/07/08 via SCR-02 on 2026-12-12; was: proposed product rule, collected in SCR-02)
- Date: 2026-12-11
- Work package: T-03

## Context
docs/08 §6 defines "hit" as same host, same scheme and same port (or both
default), and "related" as same registrable domain **but another host**. A
page on the same host with another port fits neither rule literally.

## Decision
Same host, other port is **unrelated**. A fill needs the unrelated-host
warning, and because the host names are equal the warning shows `host:port`
for both sides. A save on that origin is a new login, not an update.

## Rationale
Security first: different ports are different origins and often different
services (admin panels, dev servers). "Related" would allow a lighter
confirmation and a one-click "remember for this site".
