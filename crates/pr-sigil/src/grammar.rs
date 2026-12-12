// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The drawing grammar shared by sigils (3×3) and the home seal (5×5):
//! `09` §5 steps 2–5, generalised to any odd grid as described in ADR 0400.

use alloc::vec::Vec;
use sha2::{Digest, Sha512};

/// Common prefix of every PassReach label (`08` §1).
const LABEL_PREFIX: &[u8] = b"passreach/v1/";

/// Minimum number of independent edges; fewer means rehash (`09` §5 step 5).
const MIN_EDGES: u32 = 3;

/// Highest rehash counter; the counter is one byte (ADR 0401).
const MAX_REHASH: u8 = u8::MAX;

/// A point of the dot grid. `x` grows to the right, `y` downwards; both
/// count grid points from 0, so a 3×3 sigil uses `0..=2`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Point {
    /// Column, from the left.
    pub x: u8,
    /// Row, from the top.
    pub y: u8,
}

const fn pt(x: u8, y: u8) -> Point {
    Point { x, y }
}

/// One drawn stroke, in grid coordinates.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Stroke {
    /// A horizontal or vertical edge between neighbouring grid points.
    Edge {
        /// Start point.
        from: Point,
        /// End point.
        to: Point,
    },
    /// A diagonal across one cell (`/` or `\`).
    Diagonal {
        /// Start point.
        from: Point,
        /// End point.
        to: Point,
    },
    /// A quarter circle inside one cell, radius one grid step, centred on
    /// the cell corner nearest to the centre of the grid.
    Arc {
        /// Start point.
        from: Point,
        /// End point.
        to: Point,
        /// Centre of the circle.
        center: Point,
    },
}

impl Stroke {
    /// The two end points.
    #[must_use]
    pub const fn endpoints(&self) -> (Point, Point) {
        match *self {
            Self::Edge { from, to } | Self::Diagonal { from, to } | Self::Arc { from, to, .. } => {
                (from, to)
            }
        }
    }
}

/// Content of one left-half cell (`09` §5 step 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Diagonal {
    /// Two-bit value 0: nothing.
    None,
    /// Two-bit value 1: `/` (bottom left to top right).
    Rising,
    /// Two-bit value 2: `\` (top left to bottom right).
    Falling,
    /// Two-bit value 3: quarter circle.
    QuarterCircle,
}

impl Diagonal {
    const fn from_bits(bits: u32) -> Self {
        match bits & 0b11 {
            0 => Self::None,
            1 => Self::Rising,
            2 => Self::Falling,
            _ => Self::QuarterCircle,
        }
    }

    /// The two-bit value of `09` §5 step 3.
    #[must_use]
    pub const fn bits(self) -> u8 {
        match self {
            Self::None => 0,
            Self::Rising => 1,
            Self::Falling => 2,
            Self::QuarterCircle => 3,
        }
    }
}

/// Dot style (`09` §5 step 4).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DotStyle {
    /// Value 0: no dots.
    None,
    /// Value 1: a filled dot on every free line end, i.e. every grid point
    /// where exactly one stroke ends (ADR 0400).
    LineEnds,
    /// Value 2: a ring around the centre point.
    CenterRing,
}

impl DotStyle {
    const fn from_byte(byte: u8) -> Self {
        match byte % 3 {
            0 => Self::None,
            1 => Self::LineEnds,
            _ => Self::CenterRing,
        }
    }

    /// The value `0..3` of `09` §5 step 4.
    #[must_use]
    pub const fn value(self) -> u8 {
        match self {
            Self::None => 0,
            Self::LineEnds => 1,
            Self::CenterRing => 2,
        }
    }
}

/// A dot or ring drawn on top of the strokes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Mark {
    /// A filled dot on a grid point.
    Dot(Point),
    /// A ring around a grid point (the centre).
    Ring(Point),
}

/// The decoded pattern of an `n`×`n` grid; `n` is odd.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub(crate) struct Pattern {
    n: u8,
    edges: u32,
    diagonals: u32,
    dots: DotStyle,
}

/// Number of independent edges: `n·m` horizontal, `m·(n−1)` left vertical
/// and `n−1` middle vertical, with `m = n / 2`.
const fn edge_count(n: u8) -> u32 {
    let n = n as u32;
    let m = n / 2;
    n * m + m * (n - 1) + (n - 1)
}

/// Number of independent (left-half) cells: `m·(n−1)`.
const fn cell_count(n: u8) -> u32 {
    let n = n as u32;
    (n / 2) * (n - 1)
}

/// `count` bits little-endian from `bytes`.
fn take_bits(bytes: &[u8], count: u32) -> u32 {
    let mut value = 0u32;
    for (i, b) in bytes.iter().enumerate() {
        value |= u32::from(*b) << (8 * i);
    }
    if count >= 32 {
        value
    } else {
        value & ((1u32 << count) - 1)
    }
}

impl Pattern {
    /// Decodes the pattern from a digest: bytes from index 1 on, edges
    /// first, then two bits per left cell, then one byte for the dot style
    /// (ADR 0400). Byte 0 is the tile colour and not read here.
    fn from_digest(n: u8, d: &[u8; 64]) -> Self {
        let e = edge_count(n);
        let eb = e.div_ceil(8) as usize;
        let c = cell_count(n);
        let cb = (2 * c).div_ceil(8) as usize;
        let edges = take_bits(&d[1..1 + eb], e);
        let diagonals = take_bits(&d[1 + eb..1 + eb + cb], 2 * c);
        let dots = DotStyle::from_byte(d[1 + eb + cb]);
        Self {
            n,
            edges,
            diagonals,
            dots,
        }
    }

    pub(crate) const fn edge_bits(&self) -> u32 {
        self.edges
    }

    pub(crate) const fn dot_style(&self) -> DotStyle {
        self.dots
    }

    /// Diagonal of left cell `i` (row-major over the left half).
    pub(crate) const fn diagonal(&self, i: u32) -> Diagonal {
        Diagonal::from_bits(self.diagonals >> (2 * i))
    }

    pub(crate) const fn center(&self) -> Point {
        pt(self.n / 2, self.n / 2)
    }

    const fn mirror(&self, p: Point) -> Point {
        pt(self.n - 1 - p.x, p.y)
    }

    /// Every stroke, in a fixed order: independent edges in bit order, each
    /// followed by its mirror image; then cells in row-major order, each
    /// followed by its mirror image.
    pub(crate) fn strokes(&self) -> Vec<Stroke> {
        let n = self.n;
        let m = n / 2;
        let mut out = Vec::new();
        let mut bit = 0u32;
        let mut edge = |out: &mut Vec<Stroke>, from: Point, to: Point, mirrored: bool| {
            if self.edges >> bit & 1 == 1 {
                out.push(Stroke::Edge { from, to });
                if mirrored {
                    out.push(Stroke::Edge {
                        from: self.mirror(from),
                        to: self.mirror(to),
                    });
                }
            }
            bit += 1;
        };
        for y in 0..n {
            for x in 0..m {
                edge(&mut out, pt(x, y), pt(x + 1, y), true);
            }
        }
        for x in 0..m {
            for y in 0..n - 1 {
                edge(&mut out, pt(x, y), pt(x, y + 1), true);
            }
        }
        for y in 0..n - 1 {
            edge(&mut out, pt(m, y), pt(m, y + 1), false);
        }

        let mut cell = 0u32;
        for cy in 0..n - 1 {
            for cx in 0..m {
                let stroke = match self.diagonal(cell) {
                    Diagonal::None => None,
                    Diagonal::Rising => Some(Stroke::Diagonal {
                        from: pt(cx, cy + 1),
                        to: pt(cx + 1, cy),
                    }),
                    Diagonal::Falling => Some(Stroke::Diagonal {
                        from: pt(cx, cy),
                        to: pt(cx + 1, cy + 1),
                    }),
                    Diagonal::QuarterCircle => {
                        // Corner nearest the grid centre; cx < m, so x is cx + 1.
                        let (ox, cxc) = (cx, cx + 1);
                        let (oy, cyc) = if cy < m { (cy, cy + 1) } else { (cy + 1, cy) };
                        Some(Stroke::Arc {
                            from: pt(cxc, oy),
                            to: pt(ox, cyc),
                            center: pt(cxc, cyc),
                        })
                    }
                };
                if let Some(s) = stroke {
                    out.push(s);
                    out.push(self.mirror_stroke(s));
                }
                cell += 1;
            }
        }
        out
    }

    fn mirror_stroke(&self, s: Stroke) -> Stroke {
        match s {
            Stroke::Edge { from, to } => Stroke::Edge {
                from: self.mirror(from),
                to: self.mirror(to),
            },
            Stroke::Diagonal { from, to } => Stroke::Diagonal {
                from: self.mirror(from),
                to: self.mirror(to),
            },
            Stroke::Arc { from, to, center } => Stroke::Arc {
                from: self.mirror(from),
                to: self.mirror(to),
                center: self.mirror(center),
            },
        }
    }

    /// Dots and rings, in a fixed order (dots sorted by row, then column).
    pub(crate) fn marks(&self) -> Vec<Mark> {
        match self.dots {
            DotStyle::None => Vec::new(),
            DotStyle::CenterRing => alloc::vec![Mark::Ring(self.center())],
            DotStyle::LineEnds => {
                // Degree of every grid point (at most 5×5 = 25 points).
                let n = usize::from(self.n);
                let mut degree = [0u8; 25];
                for s in self.strokes() {
                    let (a, b) = s.endpoints();
                    for p in [a, b] {
                        if let Some(d) = degree.get_mut(usize::from(p.y) * n + usize::from(p.x)) {
                            *d = d.saturating_add(1);
                        }
                    }
                }
                let mut out = Vec::new();
                for y in 0..self.n {
                    for x in 0..self.n {
                        if degree.get(usize::from(y) * n + usize::from(x)) == Some(&1) {
                            out.push(Mark::Dot(pt(x, y)));
                        }
                    }
                }
                out
            }
        }
    }
}

/// `SHA-512("passreach/v1/" ‖ purpose ‖ 0x00 ‖ parts[0] ‖ 0x00 ‖ parts[1] …)`,
/// optionally followed by `0x00 ‖ counter` (ADR 0401).
fn digest(purpose: &[u8], parts: &[&[u8]], counter: Option<u8>) -> [u8; 64] {
    let mut h = Sha512::new();
    h.update(LABEL_PREFIX);
    h.update(purpose);
    for p in parts {
        h.update([0u8]);
        h.update(p);
    }
    if let Some(c) = counter {
        h.update([0u8, c]);
    }
    h.finalize().into()
}

/// Result of deriving a pattern: the digest whose pattern was accepted,
/// the pattern, and how many times it was rehashed.
pub(crate) struct Derived {
    pub(crate) digest: [u8; 64],
    pub(crate) pattern: Pattern,
    pub(crate) rehashes: u8,
}

/// Hashes, decodes and rehashes until at least [`MIN_EDGES`] independent
/// edges are set (`09` §5 step 5, ADR 0401).
pub(crate) fn derive(n: u8, purpose: &[u8], parts: &[&[u8]]) -> Derived {
    let d = digest(purpose, parts, None);
    let p = Pattern::from_digest(n, &d);
    if p.edges.count_ones() >= MIN_EDGES {
        return Derived {
            digest: d,
            pattern: p,
            rehashes: 0,
        };
    }
    let mut last = (d, p);
    for counter in 1..=MAX_REHASH {
        let d = digest(purpose, parts, Some(counter));
        let p = Pattern::from_digest(n, &d);
        if p.edges.count_ones() >= MIN_EDGES {
            return Derived {
                digest: d,
                pattern: p,
                rehashes: counter,
            };
        }
        last = (d, p);
    }
    fallback(last.0, last.1)
}

/// After 255 failed rehashes (probability below 10^-160 for 3×3) the last
/// digest is used with the first three edges forced on (ADR 0401).
fn fallback(d: [u8; 64], mut p: Pattern) -> Derived {
    p.edges |= 0b111;
    Derived {
        digest: d,
        pattern: p,
        rehashes: MAX_REHASH,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counts_match_09() {
        assert_eq!(edge_count(3), 7);
        assert_eq!(cell_count(3), 2);
        assert_eq!(edge_count(5), 22);
        assert_eq!(cell_count(5), 8);
    }

    #[test]
    fn layout_3x3_reads_bytes_1_to_3() {
        let mut d = [0u8; 64];
        d[1] = 0b1111_1111;
        d[2] = 0b1111_0110; // cell 0 = 2 (falling), cell 1 = 1 (rising)
        d[3] = 5; // 5 mod 3 = 2
        let p = Pattern::from_digest(3, &d);
        assert_eq!(p.edges, 0b111_1111);
        assert_eq!(p.diagonal(0), Diagonal::Falling);
        assert_eq!(p.diagonal(1), Diagonal::Rising);
        assert_eq!(p.dots, DotStyle::CenterRing);
    }

    #[test]
    fn layout_5x5_reads_bytes_1_to_6() {
        let mut d = [0xFFu8; 64];
        d[6] = 4;
        let p = Pattern::from_digest(5, &d);
        assert_eq!(p.edges, (1 << 22) - 1);
        assert_eq!(p.diagonals, 0xFFFF);
        assert_eq!(p.dots, DotStyle::LineEnds);
        assert_eq!(take_bits(&[0xFF; 4], 32), u32::MAX);
    }

    #[test]
    fn all_edges_and_mirror() {
        let p = Pattern {
            n: 3,
            edges: 0b111_1111,
            diagonals: 0,
            dots: DotStyle::LineEnds,
        };
        let s = p.strokes();
        // 3 horizontal + 2 left vertical, all mirrored, + 2 middle vertical.
        assert_eq!(s.len(), 12);
        assert_eq!(
            s[0],
            Stroke::Edge {
                from: pt(0, 0),
                to: pt(1, 0)
            }
        );
        assert_eq!(
            s[1],
            Stroke::Edge {
                from: pt(2, 0),
                to: pt(1, 0)
            }
        );
        // Every point has degree ≥ 2 when all edges are set: no free ends.
        assert!(p.marks().is_empty());
        let one = Pattern {
            edges: 0b000_0001,
            ..p
        };
        assert_eq!(
            one.marks(),
            alloc::vec![Mark::Dot(pt(0, 0)), Mark::Dot(pt(2, 0))]
        );
    }

    #[test]
    fn diagonals_and_arcs_mirror() {
        let p = Pattern {
            n: 3,
            edges: 0,
            diagonals: 0b11_01, // cell 0 rising, cell 1 quarter circle
            dots: DotStyle::CenterRing,
        };
        let s = p.strokes();
        assert_eq!(
            s,
            alloc::vec![
                Stroke::Diagonal {
                    from: pt(0, 1),
                    to: pt(1, 0)
                },
                Stroke::Diagonal {
                    from: pt(2, 1),
                    to: pt(1, 0)
                },
                Stroke::Arc {
                    from: pt(1, 2),
                    to: pt(0, 1),
                    center: pt(1, 1)
                },
                Stroke::Arc {
                    from: pt(1, 2),
                    to: pt(2, 1),
                    center: pt(1, 1)
                },
            ]
        );
        assert_eq!(p.marks(), alloc::vec![Mark::Ring(pt(1, 1))]);
        let upper = Pattern {
            diagonals: 0b10_11,
            ..p
        };
        assert_eq!(
            upper.strokes()[0],
            Stroke::Arc {
                from: pt(1, 0),
                to: pt(0, 1),
                center: pt(1, 1)
            }
        );
        assert_eq!(upper.diagonal(1), Diagonal::Falling);
        let none = Pattern {
            dots: DotStyle::None,
            ..p
        };
        assert!(none.marks().is_empty());
    }

    #[test]
    fn values_round_trip() {
        for b in 0..4 {
            assert_eq!(u32::from(Diagonal::from_bits(b).bits()), b);
        }
        for b in 0..3 {
            assert_eq!(DotStyle::from_byte(b).value(), b);
        }
        let s = Stroke::Arc {
            from: pt(0, 1),
            to: pt(1, 0),
            center: pt(1, 1),
        };
        assert_eq!(s.endpoints(), (pt(0, 1), pt(1, 0)));
    }

    #[test]
    fn fallback_forces_three_edges() {
        let d = [0u8; 64];
        let p = Pattern::from_digest(3, &d);
        let r = fallback(d, p);
        assert_eq!(r.pattern.edges.count_ones(), 3);
        assert_eq!(r.rehashes, 255);
    }

    #[test]
    fn digest_encoding_is_the_documented_one() {
        let mut h = Sha512::new();
        h.update(b"passreach/v1/sigil\x00web\x00example.com\x00\x07");
        let want: [u8; 64] = h.finalize().into();
        assert_eq!(digest(b"sigil", &[b"web", b"example.com"], Some(7)), want);
    }
}
