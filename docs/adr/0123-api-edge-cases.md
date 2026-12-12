# 0123 — API edge cases: order of checks, cursors, repeats, error mapping

- Status: accepted
- Date: 2026-12-12
- Work package: F-02 follow-up (spec clarifications after F-05); spec change SCR-03

## Context
The mock server (F-05, ADRs 0502, 0503, 0505) met 17 places where `spec/api.md` and
`spec/errors.md` were silent or ambiguous and chose a behaviour. The spec must decide them
before G0 so that the mock, the client contract (F-04) and `pr-format` (C-02), built in
parallel, converge on one reading.

## Decision
The per-item rules, the alternatives and the reasons are in
`docs/scr/SCR-03-api-edge-cases.md`; the normative text is `spec/api.md` §1.7–§1.9 and the
endpoint sections. The principles behind them:
- **Every answer a conforming client can receive is signed and verifiable.** Missing or
  invalid nonces are answered over the zero nonce; bodies are hashed as sent up to the
  protocol ceiling. Only requests no conforming client sends (oversized beyond the
  ceiling, foreign methods, overlong targets) get an unsigned answer and a closed
  connection.
- **One order of checks** (§1.7): availability and per-source limit, nonce, transport,
  authentication, body schema, request rules, authorization, state. Rate limits come
  before anything that reveals existence.
- **Error classes by what the client can do:** `400` for anything a correct client never
  sends (including request-internal rules); `409` only for "not on the head, reload and
  rebuild"; `422 BadSignature` for signing rules; `413` for every bound tied to
  `ServerLimits`, even where the schema also bounds it.
- **Uniform exclusive cursors named `after`;** a position at or beyond the end gives an
  empty page with the head, never an error, so a server that is behind stays visible.
- **Repeats are safe:** creating or setting endpoints answer an identical repeat with the
  first success; appends answer with their conflict code and the client looks for its own
  entry first.
- **Both sides check** what both can check (commit authors, revisions, KDF floors); the
  client never relies on the server's check.
- Vectors are fixed where they contradicted the rules (genesis commits at
  `author_chain_seq 0`), not the other way round.

**Fix round 1 (critique round 1, 2026-12-12):** a value below its minimum is never
`TooLarge` (blob size below 584 → `BadRequest`); blob chunk upload, `complete` and download
are authorized per owning account; only the `200` event stream is unsigned; a lost response
to an Enroll append is resolved by reading bootstrap for the own entry (the token is spent
atomically with the append, the repeat gets `401`); `POST /v1/accounts` answers a
byte-identical repeat with the same `account_id` (rejected: a client-side bootstrap check
on `InviteUsed`, a special path unlike every other creating endpoint); an empty page whose
head is above `after` is ServerUntrusted; chain entries of another account are `Forbidden`.
For the fill rules (SCR-02 rule 7): update only on a Match, a reused stored password on a
non-matching origin gives a badge-only save prompt naming the item (goal Z7), the `http`
exception is bounded, and Related needs the same scheme and port.

## Consequences
The mock differs from the spec in about a dozen places (list at the end of SCR-03). One
new error code (`RangeNotSatisfiable`, 416) and one client sub-code (`CommitRevision`).
The bootstrap chain page may be empty. Fix round 1 adds four invalid vectors (1029 invalid,
rule stage 97), a per-invitation request hash on the server, and changes the T-03b
expectation for lookalike submissions. Rejected: a `405` and a `415` code (a pure client
bug is `BadRequest`), and an inclusive snapshot cursor.
