# 0744 — Safety number: six words of 11 bits, one list for all languages

- Status: accepted
- Date: 2026-12-22
- Work package: C-03, C-07 (account review, decision point 7; SCR-16)

## Context
Six words from 64 gave 36 bits. The spec left the list and the extraction
open.

## Decision
- 2048 words, 11 bits each, six words: 66 bits.
- One list for every language. Two devices of one person often run in
  different languages; with translated lists they would show different words
  for the same pairing. The words are plain English ones of 4 to 7 letters.
- The list comes from the EFF large word list, which `pr-gen` already uses. A
  script picks the words: the first four letters are unique, no two words
  differ in one letter only, offensive or easily confused words are left out.
  Licence CC-BY-3.0-US, named in `REUSE.toml`.

Rejected: digits (22 of them for the same strength, easily misread); BIP-39
(many pairs that sound alike); a German list next to the English one.

## Consequences
- German users compare English words. They only need to see that both texts
  are equal, not to understand them.
- The list is normative and must not change without a new SCR: a changed list
  shows different words on two versions.
