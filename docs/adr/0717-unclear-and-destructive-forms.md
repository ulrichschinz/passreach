# 0717 — Unclear forms are asked about, destructive forms need the focus

- Status: accepted
- Date: 2026-12-22
- Work package: security review of the extension, lane "filling"

## Context
Some hosters mark the password field of their login form
`autocomplete="new-password"`, so such forms were filled when any login word
appeared. That also handed stored passwords to registration and reset forms
that merely mention a login (X-NEWPW). "Delete my account" forms were filled
against ADR 0204 (X-DESTRUCTIVE), and several ways of hiding a field went
unnoticed (X-VISIBLE).

## Decision
- A form whose only password field is a new-password field counts as a login
  if it has exactly one other text field (the user name), one password field,
  no words of signing up or setting a password, and every submit button says
  "sign in" and nothing else. It is filled.
- A heading or label for new customers ("Neues Kundenkonto", "Neu hier?")
  over such a form: `unsure`, since "anmelden" also means "register". The
  same if only a label or a side button of a form that signs in speaks of
  signing up. A side button that resets a forgotten password means nothing.
- Submit buttons, an address or a heading that speak of signing up or of
  setting a password without signing in, a second password field, no user
  name, or a hint "new" on the field: nothing is filled.
- Anything between is `unsure`: the popup asks "Is this a login?" and fills
  only on the user's word. The keyboard command fills nothing there.
- A form whose password field is not marked as new is judged by its buttons,
  not by any word in it. A button that signs up: nothing is filled, even if
  the form offers "Sign in with Google". A submit button that says "sign in"
  and nothing else, or a login heading over the field: a login, even next to
  a "Register" button. Words of both, a heading for new customers, an
  address that registers, a label that offers to sign up, or a heading or
  button that sets a password: `unsure`.
- Of the headings over a field, the nearest one that speaks of signing in or
  signing up decides; a neutral one between ("Zugangsdaten") does not hide
  it. "Already registered?" counts as a login only if the button signs in.
- Forms whose buttons, address or headings speak of deleting or closing an
  account or of revoking are skipped unless the focus is in one of their
  fields. A verb alone ("Löschen", "Delete permanently") is enough on a
  submit button or on the only button; next to others a bare "Löschen" may
  clear a field. Buttons that clear a field, close a dialog or help with a
  forgotten password say nothing about the form. The label and description of
  the field and the name of the dialog count like headings. The headings are the last one before the field and those above it
  in the outline, wherever they stand. A form whose button only signs in is
  not made destructive by a heading, nor is one with a user name under a
  login heading or a heading that names a topic ("Vertrag kündigen oder
  ändern"). The focus counts only once the user has clicked or typed in the
  page (`navigator.userActivation`): a page can focus its own field. The popup says so if there is no other
  login form.
- Hidden are also: opacities that multiply below 0.1 over the ancestors,
  `filter: opacity()`, places no scrolling reaches, and fields under opaque
  `pointer-events: none` boxes. For those, the paint order is worked out from
  the stacking contexts, and opacity from colours, gradient stops, the
  pixels of readable pictures and the box's own fading. A box counts only
  with evidence, and not if it is blended (`mix-blend-mode`): a login that is visible must not end in "no form".

## Consequences
- The words are German, English and some French and Spanish. A sign-up form
  in another language with a sign-in-like button could still be taken for a
  login; one without falls into the question if its field is marked as new,
  and is filled if it is not.
- These click-through covers are not seen: pseudo-elements, background files
  (`url()`), pictures from another site, SVG drawings, frames, and shapes
  made with borders or shadows, and blended boxes. Boxes with `clip-path`, a mask or a rotation
  count with their whole rectangle. The page can only hide its own form this
  way.
- A form that deletes something and says so only in running text is not
  recognised.
- A page that focuses its own destructive field after the user clicked
  elsewhere in it still counts as started there.
