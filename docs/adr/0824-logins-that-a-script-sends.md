# 0824 — The capture also notices logins that a script sends

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-24
- Work package: extension (E-06)

## Context
The capture script noticed a form that is sent, a click on a submit button and Enter, and read
fields of the type `password`. Many pages do otherwise: the user makes the password visible (the
field becomes `text`), the form is in an open shadow root, or a script sends the values from a
`button type=button`, a link or a box. There was no offer, and a new password was lost to the
vault. On sign-up forms with a repeat field the user name was lost.

## Decision
1. **Shown passwords.** The script remembers which fields were password boxes (the elements, no
   values) at the user's clicks and keys. It also takes a text field for a password if both its
   autocomplete token and its name say so. The token alone is not enough.
2. **Open shadow roots** are searched for fields and events. Closed ones stay closed.
3. **Buttons of a script.** A click on something that submits nothing counts only if all hold:
   the event is trusted; the password is still the one the user typed with trusted `input` events
   (ADR 0837); the control comes after the field; the form has no visible submit button; and the control is
   either a button of that form or says that it sends ("Sign in", "Weiter" and the like). Labels
   for a forgotten password, another way in, a generator or help never count.
4. Two equal new passwords are a sign-up, and its user name is reported.
5. **Unchanged:** top frame only, no sandboxed documents, the origin comes from the browser, one
   constant message without an answer, the badge as the only sign, the lifetime of offers. No
   value is kept in the page.

## Consequences
- A page cannot make an offer through rule 3 with a password that its script put in after the
  user's last input; the user name may be the page's (ADR 0837). It can still submit a form by
  script (`requestSubmit`), as before; that sets the same badge.
- A wrong guess costs a `+` badge that the user dismisses.
- Not noticed: one box per character, frames, closed shadow roots, fields that are replaced by an
  unnamed one, controls without a clear label or before the field. The handbook lists them.
- Tests: `tests/save-shapes.spec.ts` (what is reported and what is not),
  `tests/save-capture.spec.ts`, `tests/ext/save-offer.spec.ts`.
