// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! User-chosen sigils (`sigil_override`, `08` §5 key 16; `09` §5 rules):
//! one or two letters, or a symbol from the symbol set, on a chosen tile
//! colour. The symbol set itself comes from D-01 through [`SymbolSet`].

use crate::palette::TileColor;
use crate::svg::{self, VIEW};
use alloc::string::{String, ToString};
use core::fmt::{self, Write};
use unicode_properties::{GeneralCategory, UnicodeEmoji, UnicodeGeneralCategory};

/// Font stack for letters: the UI font of `09` §3, then fallbacks.
const FONT: &str = "'Atkinson Hyperlegible Next',system-ui,sans-serif";

/// Margin around a symbol, as for the dot grid.
const SYMBOL_MARGIN: u32 = 22;

/// Why an override cannot be drawn.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OverrideError {
    /// Not one or two letters (see [`validate_letters`]).
    InvalidLetters,
    /// The symbol set has no symbol of this name.
    UnknownSymbol,
    /// The symbol's path data contains characters that are not SVG path
    /// syntax, or its view box is zero.
    InvalidSymbol,
}

impl fmt::Display for OverrideError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InvalidLetters => "a sigil override needs one or two letters",
            Self::UnknownSymbol => "unknown symbol in sigil override",
            Self::InvalidSymbol => "invalid symbol data in the symbol set",
        })
    }
}

impl core::error::Error for OverrideError {}

/// A symbol of the symbol set: path data in a square view box
/// `0 0 view_box view_box`, drawn filled in the stroke colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Symbol<'a> {
    /// Side of the symbol's square view box (Phosphor icons use 256).
    pub view_box: u16,
    /// SVG path data (`d` attribute).
    pub path: &'a str,
}

/// The symbol set (owned by D-01). Names are stable identifiers stored in
/// `sigil_override`.
pub trait SymbolSet {
    /// The symbol with this name, if the set has it.
    fn symbol(&self, name: &str) -> Option<Symbol<'_>>;
}

/// An empty symbol set, until D-01 provides the real one.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoSymbols;

impl SymbolSet for NoSymbols {
    fn symbol(&self, _name: &str) -> Option<Symbol<'_>> {
        None
    }
}

/// What the user put on the tile.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Glyph<'a> {
    /// One or two letters, shown as given.
    Letters(&'a str),
    /// A symbol name from the [`SymbolSet`].
    Symbol(&'a str),
}

/// A user-chosen sigil: a glyph on a tile colour.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SigilOverride<'a> {
    /// The glyph.
    pub glyph: Glyph<'a>,
    /// The tile colour; strokes and letters use its stroke colour.
    pub tile: TileColor,
}

/// Letters that are in a letter category but must not be used: the
/// invisible Hangul fillers (default-ignorable) and the very wide Arabic
/// ligatures U+FDF0–U+FDFB.
fn is_denied_letter(c: char) -> bool {
    matches!(
        c,
        '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}' | '\u{FDF0}'..='\u{FDFB}'
    )
}

/// One letter: general category Lu, Ll, Lt, Lm or Lo, not emoji-capable,
/// not denied.
fn is_letter(c: char) -> bool {
    matches!(
        c.general_category(),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
    ) && !c.is_emoji_char()
        && !is_denied_letter(c)
}

/// Checks the letter rule (ADR 0404): one or two Unicode scalar values,
/// each a letter of general category Lu, Ll, Lt, Lm or Lo that is not
/// emoji-capable (for example U+2139) and not an invisible filler or a
/// very wide ligature.
///
/// Every letter must be a single scalar, so the caller passes NFC text;
/// combining marks, enclosed or circled letters (So), Roman numerals (Nl),
/// digits and symbols are rejected. Counting scalars instead of grapheme
/// clusters is a safe bound: two letter scalars are never more than two
/// graphemes, and no letter grapheme needs a third scalar after NFC.
///
/// # Errors
/// [`OverrideError::InvalidLetters`] otherwise.
pub fn validate_letters(text: &str) -> Result<(), OverrideError> {
    let mut count = 0usize;
    for c in text.chars() {
        if !is_letter(c) {
            return Err(OverrideError::InvalidLetters);
        }
        count += 1;
    }
    if (1..=2).contains(&count) {
        Ok(())
    } else {
        Err(OverrideError::InvalidLetters)
    }
}

/// Only path commands, numbers and separators may reach the SVG.
fn is_path_data(d: &str) -> bool {
    !d.is_empty()
        && d.chars()
            .all(|c| c.is_ascii_digit() || " ,.-+eEMmLlHhVvCcSsQqTtAaZz\n\t".contains(c))
}

impl SigilOverride<'_> {
    /// The SVG at `size` × `size` pixels.
    ///
    /// # Errors
    /// [`OverrideError`] if the letters break the rule or the symbol is
    /// unknown or malformed.
    pub fn to_svg(&self, size: u32, symbols: &dyn SymbolSet) -> Result<String, OverrideError> {
        let fill = self.tile.rgb().to_string();
        let ink = self.tile.stroke();
        let mut out = String::with_capacity(512);
        svg::open(&mut out, size);
        svg::tile(&mut out, &fill);
        match self.glyph {
            Glyph::Letters(text) => {
                validate_letters(text)?;
                let font_size = if text.chars().count() == 1 { 56 } else { 44 };
                let mid = VIEW / 2;
                // Alphabetic characters never need XML escaping.
                let _ = write!(
                    out,
                    "<text x=\"{mid}\" y=\"{mid}\" text-anchor=\"middle\" dominant-baseline=\"central\" font-family=\"{FONT}\" font-weight=\"700\" font-size=\"{font_size}\" fill=\"{ink}\">{text}</text>"
                );
            }
            Glyph::Symbol(name) => {
                let sym = symbols.symbol(name).ok_or(OverrideError::UnknownSymbol)?;
                if sym.view_box == 0 || !is_path_data(sym.path) {
                    return Err(OverrideError::InvalidSymbol);
                }
                let side = VIEW - 2 * SYMBOL_MARGIN;
                let _ = write!(
                    out,
                    "<svg x=\"{SYMBOL_MARGIN}\" y=\"{SYMBOL_MARGIN}\" width=\"{side}\" height=\"{side}\" viewBox=\"0 0 {vb} {vb}\"><path d=\"{d}\" fill=\"{ink}\"/></svg>",
                    vb = sym.view_box,
                    d = sym.path
                );
            }
        }
        svg::close(&mut out);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct OneSymbol;
    impl SymbolSet for OneSymbol {
        fn symbol(&self, name: &str) -> Option<Symbol<'_>> {
            match name {
                "key" => Some(Symbol {
                    view_box: 256,
                    path: "M10 10L246 246Z",
                }),
                "bad" => Some(Symbol {
                    view_box: 256,
                    path: "M0 0\"/><script/>",
                }),
                "zero" => Some(Symbol {
                    view_box: 0,
                    path: "M0 0",
                }),
                _ => None,
            }
        }
    }

    fn tile(i: u8) -> TileColor {
        TileColor::new(i).unwrap()
    }

    #[test]
    fn letters() {
        // Lu, Ll, Lt (U+01C5), Lm (U+02B0), Lo, mathematical bold (Lu).
        for ok in [
            "A",
            "Ab",
            "ß",
            "Жё",
            "日本",
            "\u{1C5}",
            "a\u{2B0}",
            "\u{1D400}",
            "가",
        ] {
            assert_eq!(validate_letters(ok), Ok(()), "{ok}");
        }
        for bad in [
            "",
            "abc",
            "1",
            "A<",
            " a",
            "&",
            "e\u{301}",  // combining mark after a letter
            "\u{301}",   // lone combining mark
            "\u{3164}",  // Hangul filler (Lo, invisible)
            "\u{FFA0}",  // halfwidth Hangul filler
            "\u{115F}",  // Hangul choseong filler
            "\u{FDFA}",  // very wide Arabic ligature (Lo)
            "\u{FDF2}",  // Arabic ligature
            "\u{2139}",  // information source: Ll, but emoji-capable
            "\u{24B6}",  // circled A (So)
            "\u{1F170}", // negative squared A (So, emoji)
            "\u{216B}",  // Roman numeral twelve (Nl)
            "\u{2160}",  // Roman numeral one (Nl)
            "\u{1F600}", // emoji
            "a\u{200D}", // zero-width joiner
        ] {
            assert_eq!(
                validate_letters(bad),
                Err(OverrideError::InvalidLetters),
                "{bad}"
            );
        }
        let one = SigilOverride {
            glyph: Glyph::Letters("G"),
            tile: tile(10),
        }
        .to_svg(32, &NoSymbols)
        .unwrap();
        assert!(one.contains(">G</text>") && one.contains("font-size=\"56\""));
        assert!(one.contains("fill=\"#FFF9EE\""));
        let two = SigilOverride {
            glyph: Glyph::Letters("Gh"),
            tile: tile(0),
        }
        .to_svg(32, &NoSymbols)
        .unwrap();
        assert!(two.contains("font-size=\"44\"") && two.contains("#15110D"));
        let bad = SigilOverride {
            glyph: Glyph::Letters("<x"),
            tile: tile(0),
        };
        assert_eq!(
            bad.to_svg(32, &NoSymbols),
            Err(OverrideError::InvalidLetters)
        );
    }

    #[test]
    fn symbols() {
        let ov = |name| SigilOverride {
            glyph: Glyph::Symbol(name),
            tile: tile(3),
        };
        let svg = ov("key").to_svg(56, &OneSymbol).unwrap();
        assert!(svg.contains("viewBox=\"0 0 256 256\"><path d=\"M10 10L246 246Z\""));
        assert_eq!(
            ov("nope").to_svg(56, &OneSymbol),
            Err(OverrideError::UnknownSymbol)
        );
        assert_eq!(
            ov("bad").to_svg(56, &OneSymbol),
            Err(OverrideError::InvalidSymbol)
        );
        assert_eq!(
            ov("zero").to_svg(56, &OneSymbol),
            Err(OverrideError::InvalidSymbol)
        );
        assert_eq!(
            ov("key").to_svg(56, &NoSymbols),
            Err(OverrideError::UnknownSymbol)
        );
    }

    #[test]
    fn errors_display() {
        use alloc::string::ToString;
        for e in [
            OverrideError::InvalidLetters,
            OverrideError::UnknownSymbol,
            OverrideError::InvalidSymbol,
        ] {
            assert!(!e.to_string().is_empty());
        }
    }
}
