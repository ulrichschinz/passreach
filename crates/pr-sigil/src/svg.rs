// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! SVG writing. Every drawing uses the view box `0 0 100 100` with integer
//! coordinates, so the output is byte-for-byte stable; `width` and `height`
//! carry the requested pixel size.

use crate::grammar::{Mark, Point, Stroke};
use crate::palette::Rgb;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// Side of the view box; percentages of the tile are plain numbers.
pub(crate) const VIEW: u32 = 100;

/// Tile corner radius, 28 % (`09` §4).
pub(crate) const CORNER_RADIUS: u32 = 28;

/// Geometry of one grid in view-box units.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Layout {
    pub(crate) margin: u32,
    pub(crate) spacing: u32,
    pub(crate) stroke: u32,
    pub(crate) dot_radius: u32,
    pub(crate) ring_radius: u32,
}

impl Layout {
    fn at(&self, p: Point) -> (u32, u32) {
        (
            self.margin + u32::from(p.x) * self.spacing,
            self.margin + u32::from(p.y) * self.spacing,
        )
    }
}

/// `09` §5: 3×3 grid, 22 % margin, 9 % stroke (ADR 0402 for dot sizes).
pub(crate) const SIGIL_LAYOUT: Layout = Layout {
    margin: 22,
    spacing: 28,
    stroke: 9,
    dot_radius: 8,
    ring_radius: 12,
};

/// Opening tag with size and view box.
pub(crate) fn open(out: &mut String, size: u32) {
    let _ = write!(
        out,
        "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"{size}\" height=\"{size}\" viewBox=\"0 0 {VIEW} {VIEW}\">"
    );
}

/// The rounded tile.
pub(crate) fn tile(out: &mut String, fill: &str) {
    let _ = write!(
        out,
        "<rect width=\"{VIEW}\" height=\"{VIEW}\" rx=\"{CORNER_RADIUS}\" fill=\"{fill}\"/>"
    );
}

/// One `<path>` with all strokes as sub-paths, round caps and joins. Writes
/// nothing if `strokes` is empty.
pub(crate) fn strokes<'a>(
    out: &mut String,
    layout: &Layout,
    color: Rgb,
    strokes: impl IntoIterator<Item = &'a Stroke>,
) {
    let mut d = String::new();
    for s in strokes {
        let (from, to) = s.endpoints();
        let (x1, y1) = layout.at(from);
        let (x2, y2) = layout.at(to);
        if !d.is_empty() {
            d.push(' ');
        }
        match s {
            Stroke::Edge { .. } | Stroke::Diagonal { .. } => {
                let _ = write!(d, "M{x1} {y1}L{x2} {y2}");
            }
            Stroke::Arc { center, .. } => {
                let (cx, cy) = layout.at(*center);
                // Cross product of (from − c) and (to − c); positive means the
                // short way round is clockwise on screen (SVG sweep flag 1).
                let (ax, ay) = (i64::from(x1) - i64::from(cx), i64::from(y1) - i64::from(cy));
                let (bx, by) = (i64::from(x2) - i64::from(cx), i64::from(y2) - i64::from(cy));
                let sweep = u8::from(ax * by - ay * bx > 0);
                let r = layout.spacing;
                let _ = write!(d, "M{x1} {y1}A{r} {r} 0 0 {sweep} {x2} {y2}");
            }
        }
    }
    if d.is_empty() {
        return;
    }
    let _ = write!(
        out,
        "<path d=\"{d}\" fill=\"none\" stroke=\"{color}\" stroke-width=\"{}\" stroke-linecap=\"round\" stroke-linejoin=\"round\"/>",
        layout.stroke
    );
}

/// Dots in `ink`; a ring in `ink` filled with `hole` so that strokes
/// through the centre stop at the ring.
pub(crate) fn marks(out: &mut String, layout: &Layout, ink: Rgb, hole: &str, marks: &[Mark]) {
    for m in marks {
        match *m {
            Mark::Dot(p) => {
                let (x, y) = layout.at(p);
                let _ = write!(
                    out,
                    "<circle cx=\"{x}\" cy=\"{y}\" r=\"{}\" fill=\"{ink}\"/>",
                    layout.dot_radius
                );
            }
            Mark::Ring(p) => {
                let (x, y) = layout.at(p);
                let _ = write!(
                    out,
                    "<circle cx=\"{x}\" cy=\"{y}\" r=\"{}\" fill=\"{hole}\" stroke=\"{ink}\" stroke-width=\"{}\"/>",
                    layout.ring_radius, layout.stroke
                );
            }
        }
    }
}

/// Below this pixel size line-end dots are left out, so that dense
/// pictures stay legible (ADR 0402). Rings are always drawn.
pub(crate) const MIN_DOT_SIZE: u32 = 32;

/// The marks to draw at `size` pixels.
pub(crate) fn visible_marks(marks: Vec<Mark>, size: u32) -> Vec<Mark> {
    if size >= MIN_DOT_SIZE {
        return marks;
    }
    marks
        .into_iter()
        .filter(|m| !matches!(m, Mark::Dot(_)))
        .collect()
}

/// Closing tag.
pub(crate) fn close(out: &mut String) {
    out.push_str("</svg>");
}
