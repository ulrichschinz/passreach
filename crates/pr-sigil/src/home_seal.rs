// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The home seal (`09` §5, „Heimsiegel“): a 5×5 grid in the sigil grammar,
//! from 32 bytes of local randomness, in brass and patina.

use crate::grammar::{self, DotStyle, Mark, Pattern, Stroke};
use crate::palette::Theme;
use crate::svg::{self, Layout};
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write;

/// Grid size of the home seal.
const N: u8 = 5;

/// Narrower margin and stroke than a sigil, because the grid is finer
/// (ADR 0403).
const LAYOUT: Layout = Layout {
    margin: 16,
    spacing: 17,
    stroke: 6,
    dot_radius: 4,
    ring_radius: 8,
};

/// `id` of the gradient; there is one home seal per dialog.
const GLOW_ID: &str = "pr-home-seal-glow";

/// The home seal of one device.
///
/// It is derived from a 32-byte seed that the caller draws from the
/// operating system's CSPRNG at setup and keeps on the device (it is never
/// synced or paired). Like sigils it is for recognition, not a security
/// feature by itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct HomeSeal {
    pattern: Pattern,
}

impl HomeSeal {
    /// `digest = SHA-512("passreach/v1/home-seal" ‖ 0x00 ‖ seed)`, then the
    /// grammar of ADR 0400 on a 5×5 grid.
    #[must_use]
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        Self {
            pattern: grammar::derive(N, b"home-seal", &[seed]).pattern,
        }
    }

    /// The 22 independent edge bits (`digest[1..4]`, little-endian).
    #[must_use]
    pub const fn edge_bits(&self) -> u32 {
        self.pattern.edge_bits()
    }

    /// Dot style (`digest[6] mod 3`).
    #[must_use]
    pub const fn dot_style(&self) -> DotStyle {
        self.pattern.dot_style()
    }

    /// All strokes in grid coordinates `0..=4`, mirror images included.
    #[must_use]
    pub fn strokes(&self) -> Vec<Stroke> {
        self.pattern.strokes()
    }

    /// Dots and rings.
    #[must_use]
    pub fn marks(&self) -> Vec<Mark> {
        self.pattern.marks()
    }

    /// The SVG for `theme`: rounded `bg.surface` tile, soft radial brass
    /// glow, edges and dots in brass, diagonals, arcs and the ring in
    /// patina.
    #[must_use]
    pub fn to_svg(&self, size: u32, theme: Theme) -> String {
        let c = theme.seal_colors();
        let surface = c.surface.to_string();
        let strokes = self.strokes();
        let (edges, curves): (Vec<Stroke>, Vec<Stroke>) = strokes
            .into_iter()
            .partition(|s| matches!(s, Stroke::Edge { .. }));
        let marks = svg::visible_marks(self.marks(), size);
        let (dots, rings): (Vec<Mark>, Vec<Mark>) =
            marks.into_iter().partition(|m| matches!(m, Mark::Dot(_)));

        let mut out = String::with_capacity(1500);
        svg::open(&mut out, size);
        let _ = write!(
            out,
            "<defs><radialGradient id=\"{GLOW_ID}\" cx=\"50%\" cy=\"50%\" r=\"50%\"><stop offset=\"0\" stop-color=\"{g}\" stop-opacity=\"0.28\"/><stop offset=\"1\" stop-color=\"{g}\" stop-opacity=\"0\"/></radialGradient></defs>",
            g = c.glow
        );
        svg::tile(&mut out, &surface);
        svg::tile(&mut out, &alloc::format!("url(#{GLOW_ID})"));
        svg::strokes(&mut out, &LAYOUT, c.brass, &edges);
        svg::strokes(&mut out, &LAYOUT, c.patina, &curves);
        svg::marks(&mut out, &LAYOUT, c.brass, &surface, &dots);
        svg::marks(&mut out, &LAYOUT, c.patina, &surface, &rings);
        svg::close(&mut out);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seeds_give_different_seals() {
        let a = HomeSeal::from_seed(&[1; 32]);
        let b = HomeSeal::from_seed(&[2; 32]);
        assert_ne!(a, b);
        assert!(a.edge_bits() < 1 << 22);
        assert!(a.edge_bits().count_ones() >= 3);
    }

    #[test]
    fn svg_uses_theme_colours() {
        for i in 0u8..30 {
            let s = HomeSeal::from_seed(&[i; 32]);
            let night = s.to_svg(96, Theme::Night);
            let paper = s.to_svg(96, Theme::Paper);
            assert!(night.contains("#1B1815") && night.contains("#F2B03D"));
            assert!(paper.contains("#FFFDF8") && paper.contains("#8A5000"));
            assert!(night.contains("radialGradient"));
            let _ = (s.dot_style(), s.marks());
        }
    }
}
