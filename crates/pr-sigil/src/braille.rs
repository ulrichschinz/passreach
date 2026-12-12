// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Terminal rendering (`09` §5 and §7): 4×2 Braille characters with 2×4
//! dots each, an 8×8 dot raster, coloured in the tile colour.
//!
//! The 3×3 grid points sit on dot columns and rows 0, 3 and 6, so every
//! stroke is one dot wide; column 7 and row 7 stay empty and separate the
//! sigil from the text after and below it (ADR 0402).

use crate::grammar::{DotStyle, Point, Stroke};
use crate::palette::{Rgb, TileColor};
use crate::sigil::Sigil;
use alloc::format;
use alloc::string::String;

/// Dots per grid step.
const STEP: i32 = 3;

/// A quarter circle of radius 3 dots, as offsets from its centre into one
/// quadrant (signs are applied per quadrant).
const ARC: [(i32, i32); 5] = [(0, 3), (1, 3), (2, 2), (3, 1), (3, 0)];

/// Bit of a dot inside a Braille cell, indexed `[row][column]` (Unicode
/// Braille Patterns, dots 1–8).
const BIT: [[u32; 2]; 4] = [[0x01, 0x08], [0x02, 0x10], [0x04, 0x20], [0x40, 0x80]];

/// A sigil as two lines of four Braille characters plus its colour.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BrailleSigil {
    /// The two lines, four characters each.
    pub rows: [String; 2],
    /// Foreground colour: the tile colour.
    pub color: Rgb,
    /// The tile, for the 256- and 16-colour fallbacks.
    pub tile: TileColor,
}

impl BrailleSigil {
    /// Both lines wrapped in 24-bit ANSI foreground colour codes. Whether
    /// colour may be used at all (`NO_COLOR`, `--plain`, pipes) and the
    /// 256/16-colour fallbacks are the caller's decision (`09` §7).
    #[must_use]
    pub fn to_ansi_truecolor(&self) -> [String; 2] {
        let Rgb { r, g, b } = self.color;
        self.rows
            .clone()
            .map(|row| format!("\u{1b}[38;2;{r};{g};{b}m{row}\u{1b}[39m"))
    }
}

impl BrailleSigil {
    /// Both lines with the nearest xterm 256-colour foreground.
    #[must_use]
    pub fn to_ansi_256(&self) -> [String; 2] {
        let c = self.tile.ansi256();
        self.rows
            .clone()
            .map(|row| format!("\u{1b}[38;5;{c}m{row}\u{1b}[39m"))
    }

    /// Both lines with a 16-colour foreground (readable on light and dark
    /// terminals where possible, ADR 0402).
    #[must_use]
    pub fn to_ansi_16(&self) -> [String; 2] {
        let c = self.tile.ansi16();
        self.rows
            .clone()
            .map(|row| format!("\u{1b}[{c}m{row}\u{1b}[39m"))
    }
}

struct Raster([[bool; 8]; 8]);

impl Raster {
    fn set(&mut self, x: i32, y: i32, on: bool) {
        if let (Ok(x), Ok(y)) = (usize::try_from(x), usize::try_from(y))
            && let Some(cell) = self.0.get_mut(y).and_then(|r| r.get_mut(x))
        {
            *cell = on;
        }
    }

    fn line(&mut self, a: (i32, i32), b: (i32, i32)) {
        let (dx, dy) = ((b.0 - a.0).signum(), (b.1 - a.1).signum());
        for k in 0..=STEP {
            self.set(a.0 + k * dx, a.1 + k * dy, true);
        }
    }
}

fn at(p: Point) -> (i32, i32) {
    (i32::from(p.x) * STEP, i32::from(p.y) * STEP)
}

impl Sigil {
    /// The sigil as Braille block for terminals. Dots at line ends are not
    /// drawn (the raster is too coarse); the centre ring is the eight dots
    /// around an empty centre.
    #[must_use]
    pub fn to_braille(&self) -> BrailleSigil {
        let mut r = Raster([[false; 8]; 8]);
        for s in self.strokes() {
            match s {
                Stroke::Edge { from, to } | Stroke::Diagonal { from, to } => {
                    r.line(at(from), at(to));
                }
                Stroke::Arc { from, to, center } => {
                    let (c, f, t) = (at(center), at(from), at(to));
                    let sx = (f.0 + t.0 - 2 * c.0).signum();
                    let sy = (f.1 + t.1 - 2 * c.1).signum();
                    for (ox, oy) in ARC {
                        r.set(c.0 + sx * ox, c.1 + sy * oy, true);
                    }
                }
            }
        }
        if self.dot_style() == DotStyle::CenterRing {
            let c = at(self.pattern().center());
            for dy in -1..=1 {
                for dx in -1..=1 {
                    r.set(c.0 + dx, c.1 + dy, dx != 0 || dy != 0);
                }
            }
        }
        let rows = [0usize, 1].map(|cy| {
            (0..4)
                .map(|cx| {
                    let mut bits = 0u32;
                    for (dy, row) in BIT.iter().enumerate() {
                        for (dx, bit) in row.iter().enumerate() {
                            if r.0[cy * 4 + dy][cx * 2 + dx] {
                                bits |= bit;
                            }
                        }
                    }
                    char::from_u32(0x2800 + bits).unwrap_or(' ')
                })
                .collect::<String>()
        });
        BrailleSigil {
            rows,
            color: self.tile().rgb(),
            tile: self.tile(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn four_by_two_characters() {
        for i in 0u8..50 {
            let b = Sigil::for_item(&[i; 16]).to_braille();
            for row in &b.rows {
                assert_eq!(row.chars().count(), 4);
                assert!(row.chars().all(|c| ('\u{2800}'..='\u{28FF}').contains(&c)));
            }
            let ansi = b.to_ansi_truecolor();
            assert!(ansi[0].starts_with("\u{1b}[38;2;"));
            assert!(ansi[1].ends_with("\u{1b}[39m"));
            assert!(b.to_ansi_256()[0].starts_with("\u{1b}[38;5;"));
            assert!(b.to_ansi_16()[1].ends_with("\u{1b}[39m"));
        }
    }

    #[test]
    fn raster_ignores_out_of_range() {
        let mut r = Raster([[false; 8]; 8]);
        r.set(-1, 0, true);
        r.set(8, 8, true);
        assert!(r.0.iter().flatten().all(|d| !d));
    }
}
