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
  error. Texts requested from I-01 (or a later UI package):
  `NoAccount`, `AccountExists`, `PlatformKeyUnavailable`,
  `RepromptRequired`, `NotFound`, `TooLarge`, `KdfTooWeak`, `InviteUsed`,
  `PairingExpired`, and `ConfirmationRequired` for `CrossSiteFormAction`
  (SCR-02 rule 5).
- `ServerUntrusted` sub-codes are the spec's list plus `EnvelopeNotAnchored`
  and `GrantRejected`, which `spec/errors.md` §2 lists as separate states but
  whose behaviour is "treat as untrusted" / "discard and show".

## Consequences
- New error variants are additive thanks to `#[non_exhaustive]`.
- The mapping from sub-code to text is coarse (rollback/fork texts, signature
  texts, a generic untrusted text); finer texts can come later without an
  API change.
