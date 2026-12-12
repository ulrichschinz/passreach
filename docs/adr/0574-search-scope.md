# 0574 — Search covers non-sensitive values only

- Status: accepted
- Date: 2026-12-12
- Work package: F-04

## Context
`04` §3.1: `vault.search(query)` is "full text in the memory index". If the
index held sensitive values (passwords, card numbers, TOTP secrets), the
search would answer "is there an item whose password contains `x`?", an
oracle for secrets that any code with access to the search function (popup,
content-facing messaging) could query letter by letter.

## Decision
`Vault::search` matches names, notes, template ids, addresses, tags, field
labels and the values of non-sensitive fields of items outside the trash.
Sensitive values are never indexed. Several terms must all match; `#tag`
terms filter by tag and its sub-tags; terms of four or more characters
tolerate one edit (insertion, deletion, substitution or transposition).
Matches in the name rank first.

## Consequences
- A user cannot find an item by a fragment of its password or card number;
  Bitwarden behaves the same for passwords.
- C-13 refines ranking and typo tolerance (one edit from five characters per
  `05` §6.1); the contract suite only asserts what both satisfy (exact and
  prefix terms, tags, no sensitive matches).
