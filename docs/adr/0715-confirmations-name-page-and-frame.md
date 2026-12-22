# 0715 — A confirmation holds for the page and frame it named

- Status: accepted
- Date: 2026-12-22
- Work package: security review of the extension, lane "filling"

## Context
The popup asked "Fill on login.firma.test?", and the background filled
whatever the active tab showed when the answer came. A page can navigate
while the question stands, so an answer given for one site could hand the
password to another (X-CONFIRM). `fill.remember`, `gen.save` and
`gen.fillAndSave` had the same pattern. A login frame of another origin was
filled at the level the item has for the page *around* it, although
`spec/protocol.md` §13 compares with the frame's origin (X-FRAME), and the
values went to every frame, each of which then decided whether it was meant.
Hosts alone hid a difference in port or scheme (X-PORT), and an http item on
its own http page ended in a refusal without a question (X-HTTP).

## Decision
- `PageInfo` carries the tab id. `fill.item`, `fill.relation`,
  `fill.remember`, `gen.save` and `gen.fillAndSave` require a `PageRef`
  (origin and tab id) of the page the popup showed. The background still
  reads the page from the browser and only compares: another origin or tab,
  or a page it may no longer see, gives `pageChanged`. Nothing happens, and
  the popup says so and loads the new page.
- With a frame origin the item is compared with the frame. A plain-http page
  around the frame still needs the "unrelated" confirmation; an http frame
  in an https page is never filled.
- The background finds the direct subframes of exactly the confirmed origin
  and sends the values to those frame ids only, one after another.
- What a question shows comes from the client (`fill.relation`): hosts,
  `host:port` when only the port differs, whole origins when a scheme
  matters, addresses for `prefix` and `regex` items. On a plain-http page
  every entry asks first.
- The page's whole address goes to the matching, so `prefix` and `regex`
  items work.

## Consequences
- A same-origin navigation keeps the confirmation; the content script checks
  the origin again before it writes.
- Strict mode (`activeTab` only) was not open to this across origins, tested
  with a real click on the toolbar button and no host permission: Chromium
  ends the grant with a navigation to another origin, Firefox with every
  navigation. The extension then neither sees the address nor may inject.
  Comfort mode was affected.
- In Firefox's strict mode a fill after a reload of the page needs the popup
  opened again.
