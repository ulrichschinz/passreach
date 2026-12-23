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
   - The last status sent must be the one the pages show. The real client
     reports no events, so the background compares after every request, every
     sync, also a failed one, and when a page connects; a difference goes to
     all pages, never to one alone.
   - What failed may have changed something on the way: a writing request that
     failed counts as one that wrote. A failed sync counts as one that brought
     something, at once if the server answered (in the restore phase every
     sync ends that way), else together with the next sync that works.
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

**Live sync catches up first** (`background/live.ts`). The event stream only
says what happens while it is open. So a sync comes before it after every
unlock, every error and every end of the stream, and its report is told like
that of any other sync. The pauses grow to 60 s, and shrink again only after a
stream that lasted; "online" from the browser ends a pause.

The status line has its own words for `Restoring` and `ServerBehind` (ADR
0765, ADR 0725); offline and an untrusted server come first. A server that
answers is not offline, also if it answers that it was restored or cannot be
trusted: the client sets the connection by that (`note_outcome`).

## Consequences
- A page that relied on a repeated push without a change would not get it; no
  page does.
- A change that another device makes in the moment between the catch-up and the
  opening of the stream shows up with the next hint, sync or reconnect.
- Health report, devices and settings are still read when they are opened.
