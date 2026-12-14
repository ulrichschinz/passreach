# 0620 — pr-vault errors: server faults, author faults and build faults are separate types

- Status: accepted
- Date: 2026-12-14
- Work package: C-04

## Context
`spec/protocol.md` §6.4 separates a server that breaks the chain rules
(the vault goes to `ServerUntrusted` with a sub-code from `spec/errors.md`
§2) from an author whose validly signed record does not open (only that
item is "damaged (by device X)", the chain continues). Some outcomes are
neither: the author's account chain is not verified far enough yet, the
server head lies below the local head (ancestor check, §6.9), a snapshot
head moved between pages. The spec names the sub-codes but not which one
every manipulation maps to.

## Decision
- Three error types: `VerifyError` (server input does not verify),
  `OpenError` (record does not open: `MissingKey` or `Damaged(Damage)`),
  `BuildError` (this device cannot build). `MergeError` only for bodies that
  do not re-encode.
- `VerifyError::Untrusted(Untrusted)` carries exactly the sub-codes of
  `spec/errors.md` §2 that vault verification can raise; a unit test checks
  every code against the spec text. Non-fault outcomes are their own
  variants: `ChainBehind { account_id, seq }`, `HeadBelow(head)`,
  `SnapshotMoved`.
- Mapping where the spec leaves a choice (security first, then the most
  specific code):
  - counter not `local + 1`, or an empty page with a head above the local
    head → `CommitGap` (also for old commits re-sent: rollback inside a page);
  - `parent_hash` mismatch, a commit of another vault, an empty page whose
    head has the local counter with another hash, two cut-off heads that
    disagree on a counter → `CommitFork`;
  - device unknown at `author_chain_seq`, added later than that seq, or its
    account may not write the vault → `CommitAuthor`;
  - device inactive at `author_chain_seq`, beyond its cut-off, no cut-off
    head for the vault, or a pinned cut-off not met → `CommitAfterRevoke`;
  - a record whose hash is not its op's, that no op names, or that belongs
    to another vault → `RecordHashMismatch`; the latest op's record missing
    → `RecordMissing`;
  - snapshot head commit failing the author checks → `SnapshotAuthor`; its
    signature failing → `CommitSignature`; records out of order or a page
    after the last → `StateRootMismatch` (the state cannot be built).
- A page is accepted whole or not at all: a failure in commit k rejects
  commits before k too. The vault stops taking data anyway (§6.4), and
  partial acceptance would add state for no gain.
- No variant carries item content or key material.

## Consequences
- C-06 maps `Untrusted` to the client state and shows `code()`; it handles
  `ChainBehind` by loading the chain (pr-account), `HeadBelow` by
  `check_ancestor`, `SnapshotMoved` by restarting (at most 5 times).
- Rejected: one flat error enum (would mix author and server faults, which
  the spec forbids); partial page acceptance.
