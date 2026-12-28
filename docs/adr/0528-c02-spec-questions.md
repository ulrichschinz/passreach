# 0528 — Spec questions from C-02 for G0

- Status: accepted by the owner 2026-12-28 as answered by SCR-08 (`spec/` is not changed by C-02)
- Date: 2026-12-12
- Work package: C-02

## Context
Building and critiquing `pr-format` turned up points where `spec/` is
silent, weaker than its own text, or makes vectors harder to use. C-02
implements a reading for each (named below) and does not edit `spec/`.

## Questions and proposals
1. **Byte limits of responses and local containers** (details and numbers
   in ADR 0522): `CommitsResponse` and `SnapshotResponse` 16 MiB per page
   (the server ends a page early); `LocalSealed` 64 MiB + 128 bytes;
   `RekeyPending` 9 MiB + 236 bytes; an item limit per vault, which would
   bound `StateList`.
2. **Id-map limit in the reference decoder.** `spec/tools/strict_cbor.py`
   does not implement the 1024-entry limit of maps keyed by 16-byte ids
   (`protocol.md` §2.1 rule 5 / §2.4); `validate.py` checks it as a rule
   (`id-map-limit`, stage `rule`). Decide the stage (profile or rule) and
   put the check where the stage says. `pr-format` checks it in the profile
   walk and reports it at the rule stage, as the vectors expect.
3. **`rule_id` on every rule vector.** 40 of 97 rule vectors have none
   (40 of 82 before SCR-03; the SCR-03 vectors all carry one);
   `tools/vectors/handed-off-rules.json` (`undeclared_rule_ids`) supplies
   them for now, checked against `validate.py`. Proposal: require
   `rule_id` whenever `fails` is `rule` (and check it in `validate.py`).
4. **Single-defect rule vectors.** `ChainListResponse/excluded-device-adds`
   and `excluded-device-revokes` break two rules: the excluded device's
   entry directly follows `rotation_begin`, so `chain-rotation-order` is
   broken as well as `chain-signer-valid`. Proposal: put the excluded
   device's entry after the rotation's `identity_rotate`/`rotation_end`.
   Likewise `begin-skips-epoch` and `end-before-rotate` also break the
   in-page pairing; a vector for each history-only part would help C-03.
5. **CDDL stage weaker than the CDDL.** The `cddl` tool 0.10.7 used by
   `validate.py` accepts nested maps and tag-24-wrapped values where
   `uint` or `tstr` is expected, so the CDDL stage of `validate.py` accepts
   bytes the CDDL forbids. Proposal: pin a tool version that checks these,
   or add the missing checks to `validate.py`, and add vectors for both
   shapes.
6. **"Omit defaults" for writers.** `protocol.md` says writers omit
   defaults only for `Uri` key 2 (`host`). For the other optional keys with
   a documented default (`favorite`, `reprompt`, `archived`, …) it is not
   said whether `false` is written or omitted; readers must keep both
   apart (no re-canonicalisation), so writers differ observably. Proposal:
   one sentence on writer behaviour for every defaulted key.
7. **Rules decidable from one structure that validate.py applies only to
   pages from genesis.** The in-page pairing of `rotation_begin` and
   `identity_rotate` holds for every page, but `validate.py` checks it only
   through the history of a page that starts at genesis. `pr-format`
   checks it on every page (ADR 0521). Proposal: state it as a page rule.
8. **Valid `ChainAppendRequest` vectors for every allowed type.** SCR-03
   (`chain-append-type`) allows `device_add`, `device_add_recovery`,
   `device_revoke`, `security_state`, `recovery_revoke` and
   `rotation_end`, but the spec has valid `ChainAppendRequest` vectors only
   for the first two (`device-add`, `recovery`). A decoder that refused
   `rotation_end` or `device_revoke` would pass every vector. Proposal: add
   valid vectors `device-revoke`, `security-state`, `recovery-revoke` and
   `rotation-end`, each wrapping the `ChainEntry` vector of the same name
   with the signature count of its type. `pr-format` covers this for now in
   `tests/split_rules.rs` (`chain_append_types`).
9. **A near-zero nonce for `response-zero-nonce`.** The rule compares all
   16 bytes of the `ServerResponseSigInput` nonce. Proposal: a valid vector
   with status 200 and a nonce of fifteen zero bytes and one non-zero byte
   (first and last position), so that a check of only part of the nonce
   fails a vector. `pr-format` covers this in its own tests for now.

## Consequences
None for the code until the spec answers; each answer that changes a
limit or a rule is a one-line change in `pr-format` (ADR 0521, 0522).

## Amendment 2026-12-14 — answered by SCR-08
All nine questions are decided in `docs/scr/SCR-08-spec-job-2.md` §4 and
ADR 0128: page bounds 16 MiB and 100 000 items per vault (1); the id-map limit
is a rule-stage check (2); `rule_id` is required (3); every rule vector breaks
one rule, `reported_as` is empty (4); a shadow check in `validate.py` closes the
two cddl 0.10.7 defects (5); writers omit defaults (6); the rotation pairing is
a page rule (7); the missing valid vectors exist (8, 9).

Item 1 is applied in `pr-format` (package `c02b-scr08-followup`): the caps
and the `StateList` bound are in ADR 0522, amendment 2026-12-14.
