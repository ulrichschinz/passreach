# 0521 — Which structural rules pr-format enforces

- Status: accepted
- Date: 2026-12-12
- Work package: C-02

## Context
ADR 0306 assigns the rules outside the CDDL for `Record`, `Commit` and
`ItemBody`. The spec's rule vectors (`fails: "rule"`, ids from
`spec/tools/validate.py`) cover many more structures: chain entries,
signed objects, API bodies. Some of those rules can be checked from one
structure alone; others need hashes, signatures or the account chain.

## Decision
`pr-format` enforces a rule exactly when one decoded structure decides it,
without hashing and without state. In addition to ADR 0306 these are
`chain-prev-hash`, `chain-genesis-signer`, `state-list-sorted-unique`,
`rotation-devices-sorted-unique`, `id-map-limit`, `verifier-update`,
`snapshot-records-sorted` and `vault-genesis-counter-zero` (`Rule` in
`src/error.rs`). Rules that relate several objects, need a hash, a
signature or chain state belong to `pr-account` (C-03: `chain-*` links and
signers, `create-account-genesis`, envelope and recovery updates, rekey)
and `pr-vault` (C-04: `commits-*`, `push-records-match-ops`).

## Consequences
- `tests/spec_vectors.rs` lists the foreign rules with their owner. A rule
  vector of a foreign rule must be *accepted* by `pr-format` and still
  round-trip; it is counted as skipped (37 for C-03, 8 for C-04 at the
  time of writing). A new rule vector that `pr-format` accepts fails the
  test until someone assigns it deliberately.
- C-03 and C-04 must check those 45 vectors in their own tests.
