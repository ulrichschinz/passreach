# 0445 — Sigils, Heimsiegel and Entfalten from pr-sigil

- Status: accepted (revised in the D-01 fix round)
- Date: 2026-12-12
- Work package: D-01

## Context
`pr-sigil` (D-02) is merged. It renders a finished SVG per sigil and gives
the home seal as strokes and marks. The first D-01 round used hand-made
demo sigils and coloured dot-grid placeholders, which read as dice. The
critique asked for real sigils and for the Heimsiegel and its "Entfalten"
motion now, as the strongest identity moment.

## Decision
- `Sigil` takes `{ kind: "svg", svg }` — pr-sigil's output, shown as an
  `<img>` with a `data:` URL, so no SVG string passes through `innerHTML`
  and no script in it can run — or `{ kind: "empty" }`, an engraved empty
  3×3 grid without colour for entries that have no sigil yet. There is no
  coloured placeholder any more.
- `HomeSeal` draws pr-sigil's home-seal strokes and marks itself, with
  `pathLength` 1 per stroke, so they can be drawn in: every stroke takes
  half of `motion.unfold` (320 ms), staggered so the last one ends at
  320 ms; folding runs the same transition backwards. Colours come from the
  tokens (`brass.ink` strokes and dots, `patina` curves and rings,
  `bg.surface` tile, a radial `brass` glow), so one shape serves both
  themes and matches pr-sigil's own Nacht and Papier colours. Under reduced
  motion all durations are 0.
- Where: the lock screen (hero, 96 px), every confirmation dialog
  including "Gerät widerrufen" and the unlock dialog (56 px). On unlock
  the seal draws itself in while the list arrives below. On lock the
  strokes do **not** fold (deviation from `09` §4, decided in D-01
  critique round 3, m3): the only Heimsiegel on screen while locking is the
  lock screen's own, and it must stay recognisable there (`09` §5, §6.1).
  Folding it would leave the lock screen without its seal, or need a fold
  and a redraw that delay the password field by 640 ms. The lock layer
  rises over the list with the seal fully drawn; the fold exists as the
  reverse transition of `HomeSeal` (pattern book plate 4, "Falten").
- Demo assets: `just demo-sigils` runs `cargo run -p pr-sigil --example
  render` and `design/demo-sigils.mjs`, which copies chosen sigil SVGs
  (example.com, github.com, wikipedia.org, bücher.example, sparkasse.de,
  paypal.com, paypa1.com, bbc.co.uk, an app, an item, the brand on brass,
  a letter override) into `src/patterns/sigils/` and writes the four home
  seals of the example as geometry-only TypeScript (`home-seals.ts`).

## Consequences
The pattern book shows exactly what users will see. In the product the
seal's shape will come from pr-wasm (E-00); `HomeSeal` takes the same
`strokes`/`marks` structure. The demo SVGs are generated, MPL-2.0 like the
crate, and annotated in `REUSE.toml`.
