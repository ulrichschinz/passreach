# 0834 — A full password history loses its oldest entry, wherever it stands

- Status: accepted by the owner 2026-12-28; the limit of 20 passwords stays
- Date: 2026-12-24
- Work package: client, C-04, C-07 (findings of the 24-hour soak, rounds 7 and 9)
- Extends ADR 0622 and 0761

## Context
`password_history` holds the 20 newest entries (`spec/protocol.md` §7.2). A merge chooses them
by time and puts the entries that only one side had behind those of the other. An edit and the
return to an old revision put the replaced password in front and cut the list after 20
entries: by place, not by time. With a full history, the first changes after a merge therefore
dropped the newest entries of the losing device and kept the oldest. A password that a device
had saved and replaced again before its first sync stood nowhere else, not in a conflict entry
either: it was gone after one or two more password changes, without a word.

## Decision
- There is one function for this, `pr_vault::remember_passwords`. It drops the oldest entries
  by time, then by the hash of the value, exactly as the merge does. Edits and the return to
  an old revision use it.
- The passwords just replaced always stay, also if the clock of the device is behind and their
  time is older than that of all others. Taking the other value of a conflict does the same.
- The soak test knows times: a replaced password may be missing only if 20 entries that are not
  older are there. Before, it took any password as lost whose absence no change accounted for,
  also if the limit did, and noticed nothing in a full history.

## Consequences
- No change of the format. Histories written so far need no repair, their order does not matter
  any more. What was dropped does not come back.
- The limit stays: the 21st newest password goes without a message. Every return to an old
  revision and every conflict adds entries, also of the same password with another time, so 20
  entries can be fewer than 20 passwords.
- If a clock is behind, the next merge or change can still drop the entry as the oldest.
- Tests: `a_full_password_history_loses_its_oldest_entry` (`pr-client`),
  `a_replaced_password_pushes_out_the_oldest_entry` and
  `a_password_replaced_by_the_other_value_stays_in_the_history` (`pr-vault`).
