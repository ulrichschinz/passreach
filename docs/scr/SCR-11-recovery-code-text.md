# SCR-11 — Printed form of the recovery code (R-01)

- Status: **accepted** 2026-12-22, moved into `spec/protocol.md` §4.4 (and
  §9.3) with vectors in `spec/vectors/text/RecoveryCodeText.json`. Proposed
  and implemented 2026-12-14.
- Affected: C-03 (`pr-account`: `RecoveryCode::to_text`, `from_typed`), real
  client, CLI, extension. No wire format changes (the code never leaves the
  device; only `recovery_auth` and the envelope do).

## Definition
- The code is 32 random bytes (§4.4, unchanged).
- Printed: `RC-` followed by the canonical unpadded upper-case Base32
  (RFC 4648 alphabet `A–Z 2–7`) of the 32 bytes: 52 characters, the 4 unused
  trailing bits zero, in 13 groups of 4 separated by `-`.
- The prefix `RC-` keeps it apart from the Account Secret Key, which has the
  same length (§9.3).
- Typed input: spaces and `-` anywhere are ignored, lower case is accepted,
  the `RC` prefix is optional; exactly 52 characters in canonical form are
  required. There are no check bits: a typo fails when the envelope does not
  open (`BadCredentials` in the client; the server sees no attempt). A check
  value would need a new registered label and a new text form; this version
  has none.

## Vectors
| bytes | printed |
|---|---|
| `00 01 02 … 1f` | `RC-AAAQ-EAYE-AUDA-OCAJ-BIFQ-YDIO-B4IB-CEQT-CQKR-MFYY-DENB-WHA5-DYPQ` |
| `ff` × 32 | `RC-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-7777-777Q` |
| (refused) | `RC-7777-…-7777` (last character `7`: trailing bits not zero) |

The vector file also lists typed forms that must be accepted (`typed`) and
six refused texts.

Tests: `crates/pr-account/tests/envelopes.rs`
(`recovery_code_text_spec_vectors`, `recovery_code_text_vectors`, `recovery_code_text_round_trip`).
