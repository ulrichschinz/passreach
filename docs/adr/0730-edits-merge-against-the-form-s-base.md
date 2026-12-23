# 0730 — A saved form is merged against the content it showed

- Status: accepted
- Date: 2026-12-22
- Work package: C-07 (vault review, finding B4)

## Context
`Vault::update` promises to merge an edit that started from an older
revision (`spec/protocol.md` §7.2), but the real client applied the draft to
the current content. A form that was open while a sync brought a newer
revision reverted it, without a conflict entry.

The revision of the server's record does not name what a form showed: a
local change that is not uploaded yet has no revision, and after a merge the
revision it seemed to get belongs to another content.

## Decision
- `update` applies the draft to the **base** (the content the form showed)
  and merges base, draft (local side) and current content with the item merge
  of ADR 0622. The stored value stays where both changed the same; the
  form's value goes to `conflicts[]`, a password also to the history.
- `ItemView::revision` names the base. It is the record's revision when the
  view shows the record. When it shows a local change, it is a number from
  2^52 on (below 2^53, exact in JavaScript) that the client gives to exactly
  this content and remembers until lock; at most 64 contents.
- **Unknown base** (older than the 10 kept revisions, or a number of an
  earlier session or another client): merge without a base, as §7.2 says for
  `Gone`. Everything that differs becomes a conflict. A field the form left
  unchanged and that is gone stays deleted.
- A form keeps the revision it was opened with, whatever its page loads
  meanwhile. Plain values sent back unchanged are no change.
- People see the numbers of `Vault::history`; the CLI prints those.
- **Cleared values** lose like others: the conflict entry of emptied notes,
  sigil or section holds the empty value, in every merge. A removed field or
  address that changed elsewhere stays without an entry (§7.2); the
  extension and `passreach edit` tell the user.
- **Not saved means unchanged.** If the outbox cannot be written, a create,
  edit, copy, attachment change or resolved conflict is taken back in memory
  (`Replica::undo`), unless it was sent, is being sent, or was merged or
  changed again meanwhile. The change before it is written again, because a
  write whose outcome is unknown may have replaced its row. Otherwise saving the
  form again would treat the failed attempt as another change.

## Consequences
- No format change: the bases live in memory, and a restart locks the vault
  and ends open forms anyway.
- An item deleted elsewhere while its form is open cannot be saved: the save
  fails with "not found", the form keeps its content.
- Rejected: predicting the next revision for a local change (another device
  may take that number first, and its content would be silently reverted);
  a hash of the content as the number (it would let a caller test guesses of
  a hidden value).
