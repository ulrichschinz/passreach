# 0837 — What the user typed stays, and only that counts; one address asks for one server

- Status: accepted by the owner 2026-12-28
- Date: 2026-12-26
- Work package: extension (E-05, E-06; findings of the checks of live 7)
- Extends ADR 0207, corrects ADR 0824

## Context
1. For 10 s after a fill the script watches the password field. If it stopped being a password
   field, user name and password were emptied. That also happened when the user clicked the page's
   "show password", and it emptied values typed by hand, such as a user name that was there before.
2. ADR 0824 said that a page cannot make an offer with values of its own script from a button
   that a script serves. It could: after one typed character the page could replace the password.
3. `https://*/` is a valid address. As a permission it means every site. A prepared link for
   sign-up, pairing, kit sign-in or recovery could make the extension ask for all of them.

## Decision
1. **After a fill** a page that shows the password by itself still loses what the fill wrote.
   - Nothing is cleared if the user asked for it: a trusted click, press, Enter or Space at most one
     second before, on something that is no text field, does not sign in or send, and stands in the
     form of the field (without a form: in a box around both) or says that it shows something.
   - A field the user typed into after the fill, or that already held the value before it, is never
     cleared. If the user changed the password itself, the page may show it.
2. **The capture** keeps a salted digest of each password field at the user's last input. A click
   on a script's button reports a password only if one of these fields still holds it. A password
   that PassReach generated into the field counts too: it is not saved yet, and this offer is its
   way into the vault. The digest stays in the memory of the content script; no value is kept.
   A value that the page only shortened counts as well: without the blanks at its ends at any
   time, or cut at its end by the page's own handlers right after the input. The script looks
   for that once, in the next task, and keeps the digest of the shorter value then,
   next to that of the whole one: some pages change the field only for a moment. All a page
   gains is an offer with the beginning of what the user typed.
3. **Server addresses** with `*` in the host or with user info before an `@` are refused, for the
   permission and as the server's address. The address is checked as the browser reads it, so
   `%2A` and the full-width asterisk are refused as well.

## Consequences
- The user name is not compared. Many pages set it themselves (a remembered name, an earlier step);
  a page can still name another one, and the user sees it on the card.
- A page can still put text into the password field before the user's next character; the value
  then counts. It can also submit a form by script. Both only set a badge that the user dismisses.
- A page that rewrites the password after the last key in another way (keeps only its digits, for
  example, or cuts it later) gets no offer from a script's button. Sending the form and Enter are
  not affected.
- A page can use a click of the user in the login form, on a checkbox for example, to show the
  password. That is the price of show buttons without a word or in any language.
- Other odd hosts name one server and stay allowed: a port is dropped (permissions have none), a
  trailing dot is a host of its own, IPv6 and punycode are asked for as the browser writes them. An
  empty host is no address.
- Tests: `tests/fill-shown.spec.ts`, `tests/save-shapes.spec.ts`, `tests/content-checks.spec.ts`,
  `tests/unit/origins.spec.ts`, `tests/unit/background-checks.spec.ts`,
  `tests/ext/save-offer.spec.ts`.
