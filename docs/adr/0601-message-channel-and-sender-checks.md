# 0601 — The message channel: sender kinds, allow-table, typed requests

- Status: accepted
- Date: 2026-12-14
- Work package: E-00

## Context
The card asks for a typed message channel with sender checks; E-01 names
them: every message is checked against `sender.id`, `sender.origin`,
`sender.frameId`, `sender.tab`, with a table of allowed messages per sender
kind (`04` §6.2 rule 4: authenticate by the browser's sender, never by
payload). E-00 has no content scripts yet, and key holding (SCR-06) and the
field mark (SCR-04) are being specified, so the router must take new
senders and requests without a redesign.

## Decision
- **One table** (`src/shared/protocol.ts`): the type `Api` maps each
  request kind to parameters and result; the constant `API` gives each kind
  a parameter parser and the sender kinds allowed to send it. The type
  checker requires a parser, a table entry and a handler
  (`background/handlers.ts`) for every kind. A request is
  `{ v: 1, kind, params }` and nothing else.
- **Sender kinds** (`background/senders.ts`, pure, unit-tested): `popup`,
  `vault`, `setup` (extension pages, by the path of `sender.url`) and
  `content` (an `http(s)` frame of a tab with a frame id). Rules:
  `sender.id` must be ours; the origin is built from `sender.url`, and
  where the browser also reports `sender.origin` (Chromium) both must
  agree; an extension page must be one of the three known paths (own keys
  only), at frame 0 of its tab or in a view without tab (popup, side
  panel, sidebar); opaque, `data:`, `about:`, `file:` and credential URLs
  are refused. Any other file of the package (the pattern book) gets
  nothing.
- **Order of checks**: sender → allow-table → parameters → handler. A
  refused sender or kind gets `{ code: "forbidden" }` without the
  parameters being looked at, the same answer for an unknown kind, so a
  content script learns nothing about what exists. Bad parameters of an
  allowed kind get `invalid`. Parsers accept exactly the expected keys and
  plain objects only, cap string lengths, and leave structured values
  (filters, settings, trust states) to the WASM boundary, which checks
  them fully (ADR 0575).
- **Answers**: client errors keep their stable code, the serialized error
  and the I-01 message (ADR 0573); anything else is `internal`, never a
  stack or a developer message.
- **Table in E-00**: `content` may send nothing; `setup.*` only from the
  setup page, which reaches nothing of the vault; `demo.*` (ADR 0603) only
  from the vault page; `popup.open` only from the popup. Pushes go over a
  port named `events`, which only extension pages may open.
- **Extending**: E-01 adds its requests to the same table; E-05 adds
  content-script requests with `from: ["content"]` and gets the tab id,
  frame id and origin from the classified sender. New sender kinds (an
  offscreen document) are a new case in `classify` and a new value of
  `SenderKind`.

## Consequences
The rules run in Node (unit tests) and in both browsers
(`tests/ext/loads.spec.ts`). Rejected: a sender check inside each handler
(easy to forget), and an allow-list by request prefix (a new request would
inherit rights silently).
