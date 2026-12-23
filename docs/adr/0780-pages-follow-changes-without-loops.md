# 0780 — Pages follow changes without loops

- Status: accepted
- Date: 2026-12-23
- Work package: final review of daily use, extension

## Context
Every request made the background push the status while a change waited for
the server. A page without a state answered each push with a new `app.state`
request and dropped the answer under way. With the server unreachable, popup
and vault page stayed on "Loading…" and no password could be read. The list
of an open vault page, on the other hand, did not follow changes at all.

## Decision
1. **A push reports a change, never that somebody asked.** The background
   sends a status only if it differs from the last one it sent
   (`background/pushes.ts`), and "items" only after a request that writes, or
   after a sync that brought something. Which requests write is a list there;
   a test keeps reading requests out of it and asks for a decision on every
   new `vault.*` request.
2. **A page always shows an answer it gets.** Pushes never discard one
   (`app/follow.ts`). An answer is dropped only if the question changed (other
   view, other item).
3. **One request of a kind at a time**, with at most one more after it. The
   state is asked for again only if a push that came meanwhile differs from
   the answer.

Rules 2 and 3 hold even if rule 1 is broken one day: the page would ask more
often than needed, but it would show the vault.

All pages that ask because of a push use this: app state (popup, vault, setup,
passkey window), item list, tags, open item and open conflicts. When the list
changes under the user, the keyboard selection and the chosen items stay on
their items, never on whatever took their place.

The status line has its own words for `Restoring` and `ServerBehind` (ADR
0765, ADR 0725); offline and an untrusted server come first.

## Consequences
- A page that relied on a repeated push without a change would not get it; no
  page does.
- Health report, devices and settings are still read when they are opened.
