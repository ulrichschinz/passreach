# 0573 — One typed error with I-01 message ids

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
`04` §2: "typed error codes; the client explains causes (network, VPN, TLS,
identity, auth, conflict)". `spec/errors.md` defines API codes and the client
verification states with sub-codes. I-01 holds the user texts as Fluent
messages for Rust and TypeScript.

## Decision
- Every API call fails with one `ClientError` enum (`#[non_exhaustive]`).
  Variants carry the data the UI needs to explain the cause (host, port,
  attempts, retry time, the two hosts of a fill confirmation); developer
  details (`InvalidInput.argument`, `Internal.detail`) are never shown and
  never contain secrets.
- `ClientError::code()` gives a stable code for logs and the CLI `--json`.
- `ClientError::message()` gives the I-01 message id and its Fluent
  arguments. The contract suite checks that every returned id exists in
  both languages and that every variable is supplied.
- Errors without an I-01 text yet return `None`; the UI shows its generic
  error. The texts still missing, with proposed message ids and de/en
  wording, are kept in `crates/pr-client/pending-messages.md`; the I-01
  catalogue is changed only by I-01.
- API codes with their own client action in `spec/errors.md` §1 are typed
  variants, not `Server { code }`: `RateLimited { retry_after_secs }`,
  `QuotaExceeded`, `UnknownDevice`, `BadCredentials`. A wrong PIN is
  `WrongPin { remaining }`, distinct from `WrongPassword`; a wrong password
  of an import file is `WrongFilePassword`.
- `ConfirmationRequired { confirmations }` lists every warning a fill needs
  in one answer; each `Confirmation` carries its texts, its I-01 message
  and a single-use token (ADR 0577).
- Round 2: `InviteExpired` is gone (the server reports an unknown or
  expired invitation as `InviteInvalid`, `spec/errors.md`);
  `PairingAlreadyAnswered` is the typed `AlreadySet`, so the UI can say
  "start again"; the confirmation for an unrelated site no longer borrows
  the related site's text (`08` §6 asks for a stronger warning), and
  `PaymentData` has no text yet. Both are in `pending-messages.md`, with
  texts for `Restoring`, `GrantRejected`, a damaged item and a late
  pairing rejection.
- `ServerUntrusted` sub-codes are the spec's list plus `EnvelopeNotAnchored`
  (behaviour "treat as ServerUntrusted"). `GrantRejected` is its own
  `ClientError` variant and `TrustState`, because its behaviour differs:
  the grant is discarded and the old keys stay in use until a valid grant
  arrives, while sync continues.

- Amendment 2026-12-13 (SCR-03 alignment): the sub-codes `CommitRevision`
  and `SnapshotUnexpected` are added and show the rollback text until I-01
  has own texts (proposals in `pending-messages.md`). `Server { code }`
  carries only codes without their own client action; an unknown code is
  handled by its status class before it is reported (4xx shown, 5xx after
  back-off). `RangeNotSatisfiable` never reaches the API: the client
  fetches without `Range`, and a blob shorter than its item says is a
  damaged attachment.

- Amendment 2026-12-13 (critique round 3): `AttachmentDamaged` is a
  variant of its own (content that does not open, among it a blob shorter
  than its item says, `spec/api.md` §2.8); it has no text yet
  (`pending-messages.md`). `Vault::attachment` documents its errors: an
  unknown attachment and a blob the server does not hold complete yet are
  `NotFound` (`Attachment`); a blob the server refuses is
  `Server { code: "Forbidden" }`, shown with the generic server text,
  because no client action fits (it only happens for a blob of a vault the
  device may not read). A kit from before the latest key rotation gives
  `WrongPassword` at kit login: the client cannot tell it from a wrong
  password (`spec/protocol.md` §9.2), so the kit-login screen needs a text
  that names both (proposal in `pending-messages.md`). `BadCredentials`
  for a recovery code counts toward the server's limit, and beyond it the
  login gets `RateLimited` (shown with `lock-wait`).


- Amendment 2026-12-14 (F-04 follow-up to SCR-08): `PairingMismatch` →
  `pair-rejected` (the other device did not confirm; nothing was handed
  over), `PairingAlreadyAnswered` → `pair-taken` (someone else used the
  link; cancel on the other device), both added to the catalogue with the
  security-log text `log-kit-shown` under the I-01 rules (`just i18n`
  green). `pair-mismatch-help` stays the UI's help text after its own "no".
  The sentence of the round-3 amendment that `BadCredentials` for a
  recovery code counts toward the server's limit is withdrawn: a wrong
  code fails at the bootstrap envelope and reaches no server limit; only an
  enrolment's identity login counts (ADR 0570 amendment 2026-12-14,
  item 7).

## Consequences
- New error variants are additive thanks to `#[non_exhaustive]`.
- The mapping from sub-code to text is coarse (rollback/fork texts, signature
  texts, a generic untrusted text); finer texts can come later without an
  API change.
