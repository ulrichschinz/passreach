# SCR-16 — Safety number: 66 bits from a fixed word list

- Status: **proposed and implemented** 2026-12-22, from the findings of the
  account review; accepted by the owner with the merge.
- Settles the PROVISIONAL entry "SAS word list" and the open point "the exact
  SAS word extraction". Decision and reasons: ADR 0744.
- Affected: C-03 (`pr-account`), C-07 (pairing), Q-02 (vectors).

## Why
The provisional list had 64 words, so six words carried 36 bits. Whoever
holds the pairing link and controls the server can search for a key pair
with the same words; 36 bits take minutes.

## Change
- `spec/sas-words.txt` (new): 2048 words, normative.
  `spec/tools/gen_sas_words.py` derives it from the EFF large word list
  (CC-BY-3.0-US) and `--check`s it.
- `spec/protocol.md` §9.1 step 3 and §15: six words of 11 bits each, the
  first 66 bits of the hash. The words are the same in every language.
- Vectors: `text/SafetyNumber` and, for the rule of §4.1 that had none,
  `text/MasterPasswordNfkc` (ADR 0743). Counts: 138 → 140 structures.
- `spec/cddl/40-pairing-session.cddl`: comment only.

Both devices of a pairing must run a version with this change; an older one
shows other words, and the pairing is refused by the user.

## Tests
`crates/pr-account/tests/text_vectors.rs`, `sas::tests`.
