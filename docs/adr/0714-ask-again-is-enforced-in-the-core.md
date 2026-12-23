# 0714 — "Ask again" is enforced in the core

- Status: accepted
- Date: 2026-12-22
- Work package: security review before real use, findings X-REPROMPT-OFF,
  X-CAPTURE

## Context
An item with "ask again" (`reprompt`) could be edited: one update switched
the protection off and the password was there without the master password. On
the real client the opposite was true as well: nothing could open the
"confirm again" window, so such items could not be shown or filled at all.
A captured password for such an item was lost, because the comparison with
the stored one failed after the capture had been taken.

## Decision
1. `Account::confirm_access` works on the real client. It takes the master
   password only and opens the window for five minutes. A lock, or a clock set
   back before its start, closes it.
2. Without the window the client refuses (`RepromptRequired`) the values, the
   one-time code and the attachments of the item. It also refuses every edit
   that takes the protection away: "ask again" switched off, or a hidden field
   made visible. This holds for the result of the merge with a newer content
   (ADR 0730), also for a field that comes back from an older form. Restoring
   a revision always needs the window: an old revision may show a field that
   the item does not have any more. Resolving a conflict always needs it
   (ADR 0731). An edit that also sets a new value is refused too, so the answer
   tells nothing about the stored one. Other edits need no window.
3. Popup and vault show the question for the master password when the client
   refuses and then repeat the request. Fetching codes never opens the
   question by itself; a button does. The CLI asks in the same way.
4. The shortcut and the context menu cannot ask. They open the popup, where
   the browser allows that.
5. The save offer treats an unreadable password as unknown: the same user
   name offers an update. A captured password is given up only after the save,
   the update or the answer "never" succeeded. If the item to update is gone
   or in the trash, a new login is offered.

## Consequences
- The window holds for all items, not for one.
- Without a user name (a change-password form) an "ask again" item cannot be
  recognised; the password is offered as a new login.
- Tests: `tests/real_lock.rs`, contract test
  `ask_again_cannot_be_edited_away` and
  `old_revisions_do_not_go_around_ask_again`, `ext/ask-again.spec.ts`,
  `ext/real-lock.spec.ts`.
