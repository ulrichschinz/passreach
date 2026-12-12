// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Computed sigils (`09` §5).

use crate::grammar::{self, Diagonal, DotStyle, Mark, Pattern, Stroke};
use crate::palette::{Rgb, TileColor};
use crate::svg;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

/// What the key of a sigil names. The kind is hashed as its ASCII name
/// (ADR 0400), so the same key gives different sigils for different kinds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Kind {
    /// `web`: key is the registrable domain in A-label form, e.g.
    /// `example.com` or `xn--bcher-kva.example`.
    Web,
    /// `app`: key is the application package name, e.g. `com.example.app`.
    App,
    /// `item`: key is the 16 raw bytes of the `item_id`, for items without
    /// an address.
    Item,
    /// `brand`: the PassReach logo uses key `passreach`.
    Brand,
}

impl Kind {
    /// The bytes hashed for this kind.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Web => "web",
            Self::App => "app",
            Self::Item => "item",
            Self::Brand => "brand",
        }
    }
}

/// The grid size of a sigil.
const N: u8 = 3;

/// A computed sigil: its abstract description.
///
/// Two sigils are equal exactly when they are drawn identically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Sigil {
    tile: TileColor,
    pattern: Pattern,
}

impl Sigil {
    /// Computes the sigil of `key` for `kind`:
    /// `digest = SHA-512("passreach/v1/sigil" ‖ 0x00 ‖ kind ‖ 0x00 ‖ key)`.
    ///
    /// The key is used exactly as given; the caller passes the canonical
    /// form (for websites the registrable domain in A-label form, lower
    /// case, without a trailing dot; `pr-match` computes it).
    #[must_use]
    pub fn new(kind: Kind, key: &[u8]) -> Self {
        Self::derive(kind, key).0
    }

    /// Sigil of a website's registrable domain (A-label form).
    #[must_use]
    pub fn for_website(registrable_domain: &str) -> Self {
        Self::new(Kind::Web, registrable_domain.as_bytes())
    }

    /// Sigil of an app package name.
    #[must_use]
    pub fn for_app(package: &str) -> Self {
        Self::new(Kind::App, package.as_bytes())
    }

    /// Sigil of an item without an address, from its 16-byte `item_id`.
    #[must_use]
    pub fn for_item(item_id: &[u8; 16]) -> Self {
        Self::new(Kind::Item, item_id)
    }

    /// The PassReach logo sigil (kind `brand`, key `passreach`).
    #[must_use]
    pub fn brand() -> Self {
        Self::new(Kind::Brand, b"passreach")
    }

    /// Like [`Sigil::new`], and also returns how often the digest was
    /// rehashed because fewer than three edges were set (0 for most keys).
    #[must_use]
    pub fn derive(kind: Kind, key: &[u8]) -> (Self, u8) {
        let d = grammar::derive(N, b"sigil", &[kind.name().as_bytes(), key]);
        (
            Self {
                tile: TileColor::from_byte(d.digest[0]),
                pattern: d.pattern,
            },
            d.rehashes,
        )
    }

    /// Tile colour (`digest[0] mod 12`).
    #[must_use]
    pub const fn tile(&self) -> TileColor {
        self.tile
    }

    /// The seven independent edge bits (`digest[1]`, low seven bits).
    /// Bits 0–2: horizontal edge of row 0–2 in the left half; bits 3–4:
    /// left column, upper and lower; bits 5–6: middle column, upper and
    /// lower.
    #[must_use]
    pub const fn edge_bits(&self) -> u8 {
        self.pattern.edge_bits() as u8
    }

    /// Content of the upper and lower left cell (`digest[2]`, bits 0–1 and
    /// 2–3); the right cells mirror them.
    #[must_use]
    pub const fn diagonals(&self) -> [Diagonal; 2] {
        [self.pattern.diagonal(0), self.pattern.diagonal(1)]
    }

    /// Dot style (`digest[3] mod 3`).
    #[must_use]
    pub const fn dot_style(&self) -> DotStyle {
        self.pattern.dot_style()
    }

    /// All strokes in grid coordinates `0..=2`, mirror images included.
    #[must_use]
    pub fn strokes(&self) -> Vec<Stroke> {
        self.pattern.strokes()
    }

    /// Dots and rings drawn on top of the strokes.
    #[must_use]
    pub fn marks(&self) -> Vec<Mark> {
        self.pattern.marks()
    }

    /// The finished SVG at `size` × `size` pixels, in the tile colour with
    /// the stroke colour of `09` §2.3.
    #[must_use]
    pub fn to_svg(&self, size: u32) -> String {
        self.to_svg_with_colors(size, self.tile.rgb(), self.tile.stroke())
    }

    /// The SVG with other colours, e.g. the logo on a brass tile with ink
    /// strokes (`09` §5, „Wortmarke und Logo“).
    #[must_use]
    pub fn to_svg_with_colors(&self, size: u32, tile: Rgb, ink: Rgb) -> String {
        let layout = svg::SIGIL_LAYOUT;
        let fill = tile.to_string();
        let mut out = String::with_capacity(512);
        svg::open(&mut out, size);
        svg::tile(&mut out, &fill);
        svg::strokes(&mut out, &layout, ink, &self.strokes());
        svg::marks(&mut out, &layout, ink, &fill, &self.marks());
        svg::close(&mut out);
        out
    }

    pub(crate) const fn pattern(&self) -> &Pattern {
        &self.pattern
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kinds_separate_domains() {
        assert_ne!(Sigil::new(Kind::Web, b"x"), Sigil::new(Kind::App, b"x"));
        assert_eq!(
            Sigil::for_website("example.com"),
            Sigil::new(Kind::Web, b"example.com")
        );
        assert_eq!(
            Sigil::for_app("com.example"),
            Sigil::new(Kind::App, b"com.example")
        );
        assert_eq!(Sigil::for_item(&[7; 16]), Sigil::new(Kind::Item, &[7; 16]));
        assert_eq!(Sigil::brand(), Sigil::new(Kind::Brand, b"passreach"));
        assert_eq!(Kind::Item.name(), "item");
    }

    #[test]
    fn every_sigil_has_three_edges() {
        let mut rehashed = 0;
        for i in 0u32..2000 {
            let (s, r) = Sigil::derive(Kind::Item, &i.to_be_bytes());
            assert!(s.edge_bits().count_ones() >= 3);
            assert!(s.edge_bits() < 128);
            rehashed += u32::from(r > 0);
        }
        assert!(rehashed > 300 && rehashed < 620, "{rehashed}");
    }

    #[test]
    fn svg_shape() {
        let s = Sigil::for_website("example.com");
        let svg = s.to_svg(32);
        assert!(svg.starts_with("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"32\""));
        assert!(svg.contains("rx=\"28\""));
        assert!(svg.contains("stroke-width=\"9\""));
        assert!(svg.contains(&s.tile().rgb().to_string()));
        assert!(svg.ends_with("</svg>"));
        assert_ne!(svg, s.to_svg(33));
    }
}
