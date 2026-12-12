// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Writes the 20 vector sigils, the brand sigil (plain and on brass), the
//! home seals and a letter override as SVG files into an untracked folder,
//! and prints the Braille blocks.
//!
//! `cargo run -p pr-sigil --example render [OUT_DIR]`; the default folder is
//! `target/sigil-preview`.

#![forbid(unsafe_code)]

#[path = "../tests/common/mod.rs"]
mod common;

use pr_sigil::{Glyph, HomeSeal, INK, NoSymbols, Rgb, Sigil, SigilOverride, Theme, TileColor};
use std::path::PathBuf;

fn main() -> std::io::Result<()> {
    let out = std::env::args_os()
        .nth(1)
        .map_or_else(|| PathBuf::from("target/sigil-preview"), PathBuf::from);
    std::fs::create_dir_all(&out)?;
    for (i, v) in common::inputs().iter().enumerate() {
        let Ok(s) = Sigil::new(v.kind, &v.key) else {
            continue;
        };
        let label = if v.kind == pr_sigil::Kind::Item {
            common::hex(&v.key)
        } else {
            String::from_utf8_lossy(&v.key).into_owned()
        };
        let name = format!(
            "{i:02}-{}-{}.svg",
            v.kind.name(),
            common::hex(label.as_bytes()).get(..16).unwrap_or("")
        );
        std::fs::write(out.join(&name), s.to_svg(256))?;
        std::fs::create_dir_all(out.join("20px"))?;
        std::fs::write(out.join("20px").join(&name), s.to_svg(20))?;
        let b = s.to_braille();
        let [a, c] = b.to_ansi_truecolor();
        println!("{a}  {i:02} {} {}", v.kind.name(), label);
        println!("{c}");
    }
    let brand = Sigil::brand();
    std::fs::write(out.join("brand.svg"), brand.to_svg(256))?;
    std::fs::write(
        out.join("brand-on-brass.svg"),
        brand.to_svg_with_colors(256, Rgb::from_hex(0xF2_B0_3D), INK),
    )?;
    for (i, seed) in common::seeds().iter().enumerate() {
        let h = HomeSeal::from_seed(seed);
        std::fs::write(
            out.join(format!("home-seal-{i}-night.svg")),
            h.to_svg(256, Theme::Night),
        )?;
        std::fs::write(
            out.join(format!("home-seal-{i}-paper.svg")),
            h.to_svg(256, Theme::Paper),
        )?;
    }
    if let Some(tile) = TileColor::new(4) {
        let ov = SigilOverride {
            glyph: Glyph::Letters("Gh"),
            tile,
        };
        if let Ok(svg) = ov.to_svg(256, &NoSymbols) {
            std::fs::write(out.join("override-letters.svg"), svg)?;
        }
    }
    println!("wrote SVG files to {}", out.display());
    Ok(())
}
