# 0621 — Author checks through an `Authors` trait; revocation cut-offs pin the vault chain

- Status: accepted
- Date: 2026-12-14
- Work package: C-04

## Context
§6.4 steps 2–3 need the author device's `DK_sig` at `author_chain_seq`,
whether it was active there, and, if it was revoked later (`device_revoke`)
or left out of a `rotation_begin`, the `[counter, commit_hash]` recorded
for this vault: its commits are valid only "in the chain up to exactly this
head". The account chain is C-03's (`pr-account`, in parallel). A commit of
the revoked device with a counter below the cut-off cannot be judged until
the chain reaches the cut-off counter.

## Decision
- `pr-vault` asks a trait `Authors::author(vault, account, device, seq)`
  for `AuthorKey { key, cutoff: Active | At(head) | NoHead }` or an
  `AuthorError` (`ChainBehind`, `Unknown`, `NotAllowed`, `Inactive`).
  `AuthorTable` is a plain implementation (devices with added seq and
  optional end seq plus the ending entry's `vault_heads`, verified seq per
  account, writers per vault); pr-account/pr-sync fill it from verified
  chains or implement the trait themselves. Write permission for personal
  vaults is "the owning account"; shared vaults (Phase 4) plug in through
  the same trait.
- `ChainBehind` is checked before the device lookup, so a device added
  after the locally verified head is not mistaken for an unknown one.
- Cut-off rule: counter above the cut-off → `CommitAfterRevoke`; equal
  counter with another hash → `CommitAfterRevoke`; below → the cut-off head
  is stored as a **pin** in `VaultState` (counter → hash). Every later
  commit at a pinned counter must have the pinned hash, else
  `CommitAfterRevoke`. Two pins that disagree on one counter →
  `CommitFork`. This is the only way to enforce "up to exactly this head"
  without keeping commits pending.
- Snapshots: pins below the snapshot head cannot be checked any more and
  are dropped (same residual risk as accepting the head on trust, §6.7
  item 3); a pin at the head is checked; a cut-off above the head is
  `CutoffAhead` (amended by ADR 0627, which also makes a page at the server
  head below a pin `CutoffAhead` and forbids building at or below a pin).

## Consequences
- `VaultState` carries pins; pr-store must persist them with the state
  (`VaultState::from_stored`).
- The trait is the interface C-03/C-06 implement; nothing in pr-vault
  depends on pr-account.
