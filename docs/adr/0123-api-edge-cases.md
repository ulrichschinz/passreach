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

**Fix round 2 (critique round 2, 2026-12-12):** the save prompt is no oracle for stored
passwords — its opening never depends on a stored-password comparison, comparisons run
only after trusted input and change only the trusted prompt's content, and every plain-`http`
page gets a badge-only prompt (rule `prompt-no-oracle`, SCR-02 rule 8; replaces the round-1
opening rule and the `http` exception). `auth/*` and restore are limited only per (device
or account, source) pair; failed token authentications fill a per-source failure bucket that
never refuses a valid token. A page and its head come from one consistent read. A client
loads a snapshot only on `SnapshotRequired` and checks its head against the known head; the
outbox merges against the locally kept base. A purged item touched offline is re-created
under a new `item_id` (rejected: carrying the highest purged revision in `SnapshotResponse`,
more format and server state for a case the simple rule avoids). Enroll own entries are
found by content hash among all entries of the enrolment.

**Fix round 3 (critique round 3, 2026-12-12):** the save prompt is **badge only** (option
B; the owner's choice between A, automatic opening, and B is pending and recorded in
SCR-03): no prompt ever opens by itself; no badge only for values PassReach filled in the
same login flow (in-memory fill record, also after a lock) and for "never for this site"
origins (hashed copy in `storage.session`); stored passwords are compared only in the
popup the user opens, without side effects; the trusted-input gate is dropped. A client
that gets `429` on a Token endpoint below its own limit authenticates again. Only a global
signing budget bounds signing load (every `429` is signed); the lock-out claim is qualified
for attackers who know a `device_id` or `account_id`. `SnapshotRequired` to a client that
reached the head less than 89 days ago is ServerUntrusted (`SnapshotUnexpected`); a client
further behind accepts a higher snapshot head on trust (residual risk); a head inside the
gap a snapshot left is Restoring; snapshot restarts are bounded. Re-creation drops
tombstones, uses one new id per purged id, keeps blobs and never duplicates account-vault
singletons; the server rejects reuse of purged ids. The account request hash is kept at
least 7 days after consumption.

**Round 4 (critique round 4, 2026-12-12, wording only):** the signing budget covers every
response signed before a token has authenticated, including Token/Enroll requests
answered at api §1.7 steps 2–4 (checked in step 1); `SnapshotUnexpected` clears by itself
once the last pull is 89 days old, clock skew is a stated residual risk and the 90-day
retention is a floor; T-04 timing uses a Bonferroni-corrected two-sample
Kolmogorov–Smirnov test; a login submission needs exactly one current-password field;
exception (a) uses a fill record up once, exception (b) hashes the serialized origin
under the new label `passreach/v1/never-origin`; re-authentication after `429` at most
once per episode; refused or closed requests touch no limiter entry; clients never delete
an account-vault singleton; ADR 0203 amended. No vector changed.

## Consequences
The mock differs from the spec in about a dozen places (list at the end of SCR-03). One
new error code (`RangeNotSatisfiable`, 416) and one client sub-code (`CommitRevision`).
The bootstrap chain page may be empty. Fix round 1 adds four invalid vectors (1029 invalid,
rule stage 97), a per-invitation request hash on the server, and changes the T-03b
expectation for lookalike submissions. Fix round 2 changes no vector; it changes the T-03
expectations for typed known credentials and `http` pages (a prompt, not `none`). Fix round 3 changes no
vector; it adds the client sub-code `SnapshotUnexpected`, changes the T-03 expectation
format (`already-saved`, `opening: badge`, `warning: reuse`, new step kinds; nine cases
change) and adds T-01 and T-04 cases. Rejected: a `405` and a `415` code (a pure client
bug is `BadRequest`), and an inclusive snapshot cursor.
