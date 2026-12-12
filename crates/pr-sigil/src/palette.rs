// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Colours from `docs/09-design-system.md` §2: the twelve tile colours of
//! §2.3, their stroke colours, and the theme tokens the home seal uses.

use core::fmt;

/// An sRGB colour. `Display` writes it as `#RRGGBB` in upper case.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Rgb {
    /// Red channel.
    pub r: u8,
    /// Green channel.
    pub g: u8,
    /// Blue channel.
    pub b: u8,
}

impl Rgb {
    /// Builds a colour from a `0xRRGGBB` value.
    #[must_use]
    pub const fn from_hex(rgb: u32) -> Self {
        Self {
            r: (rgb >> 16) as u8,
            g: (rgb >> 8) as u8,
            b: rgb as u8,
        }
    }
}

impl fmt::Display for Rgb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "#{:02X}{:02X}{:02X}", self.r, self.g, self.b)
    }
}

/// The twelve tile colours of `09` §2.3, in index order.
pub const TILE_COLORS: [Rgb; 12] = [
    Rgb::from_hex(0xE0_7A_5F),
    Rgb::from_hex(0xD9_A4_41),
    Rgb::from_hex(0x8F_B3_39),
    Rgb::from_hex(0x3F_A7_96),
    Rgb::from_hex(0x3D_8B_D9),
    Rgb::from_hex(0x6C_6A_E0),
    Rgb::from_hex(0xA4_5D_D6),
    Rgb::from_hex(0xD6_5D_9E),
    Rgb::from_hex(0xB5_65_4A),
    Rgb::from_hex(0x5E_8C_61),
    Rgb::from_hex(0x4C_7A_9E),
    Rgb::from_hex(0x8A_7F_6E),
];

/// Stroke colour on every tile except `#4C7A9E` (ink).
pub const INK: Rgb = Rgb::from_hex(0x15_11_0D);

/// Stroke colour on the tile `#4C7A9E` (index 10).
pub const INK_LIGHT: Rgb = Rgb::from_hex(0xFF_F9_EE);

/// Index of the one tile colour that takes [`INK_LIGHT`] strokes.
const LIGHT_STROKE_TILE: u8 = 10;

/// One of the twelve tile colours, by index `0..12`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TileColor(u8);

impl TileColor {
    /// Number of tile colours.
    pub const COUNT: u8 = 12;

    /// The tile colour with this index, or `None` if `index >= 12`.
    #[must_use]
    pub const fn new(index: u8) -> Option<Self> {
        if index < Self::COUNT {
            Some(Self(index))
        } else {
            None
        }
    }

    /// `byte mod 12`, as in `09` §5 step 1.
    #[must_use]
    pub(crate) const fn from_byte(byte: u8) -> Self {
        Self(byte % Self::COUNT)
    }

    /// The index `0..12`.
    #[must_use]
    pub const fn index(self) -> u8 {
        self.0
    }

    /// The tile's fill colour.
    #[must_use]
    pub const fn rgb(self) -> Rgb {
        TILE_COLORS[self.0 as usize]
    }

    /// The stroke colour on this tile (`09` §2.3).
    #[must_use]
    pub const fn stroke(self) -> Rgb {
        if self.0 == LIGHT_STROKE_TILE {
            INK_LIGHT
        } else {
            INK
        }
    }
}

/// The two themes of `09` §2.1 and §2.2; the home seal is drawn on the
/// theme's `bg.surface` in its brass and patina.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Theme {
    /// „Nacht“ (dark).
    Night,
    /// „Papier“ (light).
    Paper,
}

/// Colours of the home seal for one theme.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SealColors {
    /// Background (`bg.surface`).
    pub surface: Rgb,
    /// Edges and dots: `brass` at night, `brass.ink` on paper (ADR 0403).
    pub brass: Rgb,
    /// Diagonals, quarter circles and the centre ring: `patina`.
    pub patina: Rgb,
    /// Colour of the soft radial glow behind the seal (`brass`).
    pub glow: Rgb,
}

impl Theme {
    /// The home seal colours of this theme.
    #[must_use]
    pub const fn seal_colors(self) -> SealColors {
        match self {
            Self::Night => SealColors {
                surface: Rgb::from_hex(0x1B_18_15),
                brass: Rgb::from_hex(0xF2_B0_3D),
                patina: Rgb::from_hex(0x5F_D4_B3),
                glow: Rgb::from_hex(0xF2_B0_3D),
            },
            Self::Paper => SealColors {
                surface: Rgb::from_hex(0xFF_FD_F8),
                brass: Rgb::from_hex(0x8A_50_00),
                patina: Rgb::from_hex(0x0A_6B_57),
                glow: Rgb::from_hex(0xF2_B0_3D),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::string::ToString;

    #[test]
    fn hex_display_and_stroke_rule() {
        assert_eq!(TILE_COLORS[0].to_string(), "#E07A5F");
        assert_eq!(TILE_COLORS[11].to_string(), "#8A7F6E");
        for i in 0..12 {
            let t = TileColor::new(i).unwrap();
            assert_eq!(t.index(), i);
            let want = if t.rgb() == Rgb::from_hex(0x4C7A9E) {
                "#FFF9EE"
            } else {
                "#15110D"
            };
            assert_eq!(t.stroke().to_string(), want);
        }
        assert_eq!(TileColor::new(12), None);
        assert_eq!(TileColor::from_byte(255).index(), 255 % 12);
    }

    #[test]
    fn themes_differ() {
        assert_ne!(Theme::Night.seal_colors(), Theme::Paper.seal_colors());
        assert_eq!(Theme::Paper.seal_colors().brass.to_string(), "#8A5000");
    }
}
