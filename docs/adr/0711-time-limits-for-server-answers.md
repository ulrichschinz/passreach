# 0711 — Time limits for server answers

- Status: accepted
- Date: 2026-12-22
- Work package: security review before real use, finding X-LOCKHANG

## Context
The browser transport (`pr-wasm`) had no time limit at all; `fetch` has none
of its own. A sync could wait for ever and hold the gate of ADR 0700, so no
later sync ran either. The change hints use a stream that is silent for a
long time by design, so one limit for everything would break them.

## Decision
1. Every request has a limit until its answer begins: 20 s plus the time the
   body needs at 32 bytes per ms (`pr_sync::answer_timeout_ms`), so a large
   attachment on a slow line is not cut.
2. For a normal answer each part of the body has the 20 s limit as well,
   and the whole body 5 min plus the time what has arrived takes at 32 bytes
   per ms (`pr_sync::body_timeout_ms`): a server that sends a byte now and
   then does not hold a sync either.
3. The event stream has the limit only until its head arrives; then it may be
   silent.
4. A limit that runs out is `Offline`: nothing is wrong with the server's
   identity, and the retry of ADR 0700 applies.
5. The native and the browser transport follow the same rules. In the
   browser, dropping a request aborts it.

## Consequences
- A server that needs longer than 20 s for an answer counts as offline.
- Test: `a_silent_server_is_offline_but_a_silent_event_stream_is_not`.
