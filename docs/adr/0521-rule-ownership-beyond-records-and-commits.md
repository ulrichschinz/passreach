# 0521 — Which structural rules pr-format enforces

- Status: accepted (revised after security critique round 1)
- Date: 2026-12-12
- Work package: C-02

## Context
ADR 0306 assigns the rules outside the CDDL for `Record`, `Commit` and
`ItemBody`. The spec's rule vectors (`fails: "rule"`, ids from
`spec/tools/validate.py`) cover many more structures: chain entries,
signed objects, API bodies. Most of the rules beyond ADR 0306 protect the
client against a malicious server (chain pages, commit pages, bootstrap).
The first version of this ADR handed whole rules to C-03 and C-04 although
parts of them need neither a hash nor state, and the hand-off existed only
inside `pr-format`'s test, so nothing failed if the owners never checked
them.

## Decision
- **Criterion.** `pr-format` enforces every rule, and every part of a rule,
  that one decoded structure decides without hashing, without a signature
  and without state from outside the structure (the stored chain, earlier
  pages, the account epoch or device set). Only the parts that need a hash,
  a signature or such state go to `pr-account` (C-03) or `pr-vault` (C-04).
- **Enforced in full** (19): the 16 rules of the first version
  (`record-*`, `commit-*`, `item-field-ids-unique`, `chain-prev-hash`,
  `chain-genesis-signer`, `state-list-sorted-unique`,
  `rotation-devices-sorted-unique`, `id-map-limit`, `verifier-update`,
  `snapshot-records-sorted`, `vault-genesis-counter-zero`) plus
  `rekey-grants`, `restore-upload` and `commits-records-complete`.
- **Split** (13): `pr-format` checks the part named first, the owner the
  rest.
  - `chain-page-linked`: consecutive `seq` / `prev_hash` link (C-03).
  - `chain-head-hash`: head `seq` not below the last entry / head hash (C-03).
  - `chain-rotation-order`: inside a page `rotation_begin` is directly
    followed by its `identity_rotate` with the same signer and epoch, and
    the head is never an unpaired `rotation_begin` / the history part:
    epoch = account epoch + 1, remaining devices known, pairing across
    pages, `rotation_end` (C-03).
  - `create-account-genesis`: genesis type, account ids, account-vault id /
    envelope hashes (C-03).
  - `envelope-update-entry`, `recovery-update-entry`: entry type (and the
    account for recovery) / envelope hash (C-03).
  - `rekey-entry`: entry types, key-envelope epoch / envelope hashes (C-03).
  - `rekey-atomic`: `seq + 1`, epoch, signer / `prev_hash` link (C-03).
  - `restore-envelope`: an envelope is uploaded exactly when the latest
    uploaded entry names one / it is the named one (C-03).
  - `commits-consecutive`, `commits-head-hash`: counters / hash links (C-04).
  - `commits-records-match`, `push-records-match-ops`: items, revisions
    and vault / `record_hash` (C-04).
- **Handed off whole** (5, C-03): `chain-current-ik`, `chain-signer-valid`,
  `chain-device-unique`, `chain-revoke-target`, `chain-signature`.
- **One list, machine-checked.** `tools/vectors/handed-off-rules.json` is
  the only record of what is handed off: per rule its owner (package and
  crate), the handed-off part, `pr-format`'s part with its vector or test,
  and the vectors `pr-format` accepts for the owner. `pr-format`'s native
  test and the pr-vectors suite `pr-format/structures` take their skip list
  from it and fail on any entry that is no longer needed.
  `tools/vectors/js/handed-off.mjs` (run by `just vectors`) fails as soon
  as an owner's crate directory exists without a coverage declaration for
  every rule and vector listed for it (`tools/vectors/README.md`).

## Consequences
- At the time of this decision, 82 rule vectors: 63 rejected by their
  declared rule, 2 rejected by another rule they also break (`reported_as`
  in the file), 17 accepted and handed off (14 to C-03, 4 rules to C-04
  with 3 vectors). Superseded by the amendment below: 97 rule vectors
  (78 / 2 / 17) since SCR-03.
- Split parts without a vector of their own are covered by
  `crates/pr-format/tests/split_rules.rs`; the owners write tests for their
  parts that have no vector (the file says which).
- The C-03 and C-04 cards in `docs/05-implementierungsplan.md` carry the
  hand-off as an acceptance criterion.
- A new spec rule is one line in `Rule` (`src/error.rs`) plus its check;
  a new hand-off is one entry in the file.

## Amendment 2026-12-13: SCR-03
SCR-03 (ADR 0123) added four rules and extended two. All new parts are
decided by one decoded structure, so `pr-format` enforces them and
nothing new is handed off:
- **Enforced in full** (now 23): `snapshot-cursor` (`next` only on a page
  with records, equal to the last record's `item_id`), `chain-append-type`
  (`ChainAppendRequest` carries `device_add`, `device_add_recovery`,
  `device_revoke`, `security_state`, `recovery_revoke` or `rotation_end`),
  `audit-ascending` (event ids strictly ascending),
  `response-zero-nonce` (the all-zero nonce of `ServerResponseSigInput`
  only with status 400, 429, 503).
- **Split, `pr-format`'s part extended:** `chain-page-linked` now also
  requires one `account_id` for all entries of a page;
  `create-account-genesis` now also requires both vault genesis commits to
  name the genesis account as `author_account_id`, the genesis signer as
  `author_device_id` and `author_chain_seq` 0. The handed-off parts
  (`prev_hash` link, envelope hashes) are unchanged.
- Rule vectors are now 97: 78 rejected by their declared rule, 2 under
  `reported_as`, 17 handed off (unchanged).
