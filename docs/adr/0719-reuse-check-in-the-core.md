# 0719 — The reuse check runs in the core, outside the frozen client API

- Status: accepted
- Date: 2026-12-22
- Work package: security review of the extension, lane "filling"

## Context
`spec/protocol.md` §13 asks for a warning when a submitted password belongs
to another site's item: the page may be a copy (X-REUSE). Comparing in the
extension would mean revealing every password into JavaScript, writing a
security-log entry for each, and failing for items that ask again.

## Decision
- `items_with_password` on the real and the fake client returns the
  summaries of the items, trashed ones left out, that hold a given password.
  It reveals and logs nothing. pr-wasm exposes it as `itemsWithPassword`,
  like `watchOnce` beside the frozen `Client` trait.
- The popup's save card names up to three such items that are no hit of the
  page, with their address and the page's, says that the page may be a copy,
  and has no main button.
- The check runs only when the popup opens (no stored-password oracle).
- A fill record is used up by the first submission it covers (X-RECORD).

## Consequences
The method belongs into the client API at its next revision; the CLI and
later clients then get it through the trait.
