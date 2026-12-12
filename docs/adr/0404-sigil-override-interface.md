# 0404 — Interface for user-chosen sigils (`sigil_override`)

- Status: accepted
- Date: 2026-12-12
- Work package: D-02

## Context
`08` §5 key 16 (`sigil_override`) and `09` §5 allow one or two letters, or
a symbol from the symbol set, on a freely chosen tile colour. D-01 owns the
symbol set; the CBOR shape of the field is not defined anywhere yet.

## Decision
- `SigilOverride { glyph: Glyph::Letters(&str) | Glyph::Symbol(&str), tile:
  TileColor }` with `to_svg(size, &dyn SymbolSet)`. The tile colour is one
  of the twelve tile colours, so the stroke colour rule still applies.
- **Letters:** one or two Unicode scalar values, each of general category
  Lu, Ll, Lt, Lm or Lo, taken from `unicode-properties` (Unicode 18).
  Rejected even so:
  - emoji-capable letters (Emoji property, e.g. U+2139 ℹ);
  - the invisible Hangul fillers U+115F, U+1160, U+3164 and U+FFA0
    (category Lo, default-ignorable);
  - the very wide Arabic ligatures U+FDF0–U+FDFB (Lo, e.g. U+FDFA).

  Categories outside the five exclude combining marks (also lone ones),
  enclosed and circled letters (So), Roman numerals (Nl), digits, symbols,
  joiners and spaces. `OverrideError::InvalidLetters` covers every case.
- **Graphemes:** the rule counts scalars, not grapheme clusters, and asks
  the caller for NFC text. Since every allowed scalar is a letter, one or two
  scalars always give one or two graphemes, so the bound holds without a
  segmentation crate. A precomposed letter (`é` as U+00E9) works; a
  decomposed one does not.
- Letters are drawn as given (no case change), centred, weight 700, size 56
  (one letter) or 44 (two), font stack
  `'Atkinson Hyperlegible Next', system-ui, sans-serif`. Only letters reach
  the SVG, so no markup can be injected.
- **Symbols:** `trait SymbolSet { fn symbol(&self, name) -> Option<Symbol> }`
  with `Symbol { view_box: u16, path: &str }`, drawn filled in the stroke
  colour inside the 22 % margin. Path data is checked against SVG path
  syntax (digits, command letters, separators) before it is written, even
  though it comes from the bundled set. `NoSymbols` is the empty set until
  D-01 delivers one.

## Consequences
D-01 implements `SymbolSet` for its icon subset; C-04 (or whoever owns the
item body) defines the CBOR encoding and maps it to `SigilOverride`. No
Braille form exists for overrides; the CLI can print the letters instead.
