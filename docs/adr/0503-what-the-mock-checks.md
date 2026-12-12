# 0503 — What the mock checks, the zero-signature convention, unlisted errors

- Status: accepted
- Date: 2026-12-12
- Work package: F-05

## Context
The F-05 card says the mock does not verify signatures. A mock that accepts
everything would let clients pass tests that `passreachd` fails, so it should
enforce everything that needs no cryptography. Several error cases have no code
in `api.md`.

## Decision
- **Checked:** encoding and closed schemas (ADR 0501); ids, queries and limits;
  sessions, enroll tokens, nonce expiry and single use, constant-time verifier
  comparison with a dummy verifier for unknown accounts; chain links (`seq`,
  `prev_hash`) and the structural signing rules of `protocol.md` §5.3 (active
  signer, unique device ids, revoke targets, rotation order and epochs, genesis
  signer); `vault_heads` currency (`HeadsStale`) on chain appends and rekey, not
  on restore uploads (historic heads); envelope hashes against entries; commit
  CAS, shape (sorted ops and purged, disjoint, zero parent iff counter 0),
  author account and active author device, records exactly matching the ops,
  `state_root`; quota; blob chunk sizes and SHA-512; the rekey replay rule
  (byte-for-byte comparison with the last applied request).
- **Not checked:** any signature; `author_chain_seq` (the spec vectors use 1 for
  genesis commits made at chain seq 0); revision monotonicity; KDF floors; rate
  limits other than `POST /v1/pairing` (10/hour/device, ADR 0115) — the others
  are fault switches.
- **Zero-signature convention:** a signature consisting only of zero bytes is
  invalid (`BadSignature`, or `BadCredentials` on the identity login). This is
  the only signature rule and holds for a real verifier as well, so the same
  contract tests exercise `BadSignature` against the mock and `passreachd`.
- **Unlisted cases** (all may return `BadRequest` per api.md §2): request-level
  rule violations (wrong entry type, envelope hash or epoch mismatch, entries
  not adjacent, grant set, split rotation pair, missing or unnamed restore
  envelope) → `BadRequest`; signing-rule violations → `BadSignature`; links →
  `ChainConflict`; `device_add_recovery` with a session token or any other type
  with an enroll token → `Forbidden`; entry types with their own endpoint
  (`genesis`, `pw_envelope_hash`, `recovery_set`, `rotation_begin`,
  `identity_rotate`) on `POST /v1/account/chain` → `BadRequest`; restore for an
  unknown account → `NotFound`; second `POST /v1/pairing` with the same id and
  hand-over twice → `AlreadySet`; hand-over before hello → `BadRequest`; base
  record never stored → `Gone`; blob size above the maximum → `TooLarge` (the
  vectors call it a schema failure); blob complete with chunks missing and a
  short non-final chunk → `BadRequest`; chunk index beyond the size → `TooLarge`;
  identical `POST /v1/vaults` retry → `200 {}`; a restore upload that sets a new
  password or recovery envelope clears the matching verifier until
  `PUT /v1/account/verifiers` (ADR 0122).

## Consequences
The contract tests encode these choices; each is listed in the F-05 report for
F-02 so that the spec can confirm or change them before G0.
