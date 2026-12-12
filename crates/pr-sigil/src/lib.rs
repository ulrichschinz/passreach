// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach computed sigils and the home seal (SVG and Braille output).
//!
//! A sigil is a small square picture computed from a website's registrable
//! domain, an app's package name or an item's id, so that every client
//! shows the same picture for the same thing (`docs/09-design-system.md`
//! §5). The home seal is a larger picture of the same kind, computed from
//! local randomness, that marks the device's own dialogs.
//!
//! # Not a security feature
//!
//! Sigils help people *recognise* things. They do not authenticate
//! anything. There are only about 57 000 distinct sigils, so many unrelated
//! domains share one, and anyone can register a domain whose sigil matches
//! a target's within seconds. PassReach therefore never compares sigils to
//! decide whether a page is related to an item: URL matching (`pr-match`)
//! decides, and the popup shows both host names in full where they differ
//! (`09` §5). The same holds for the home seal: it makes forged dialogs
//! easier to notice, it does not prevent them.
//!
//! # Algorithm
//!
//! `digest = SHA-512("passreach/v1/sigil" ‖ 0x00 ‖ kind ‖ 0x00 ‖ key)`;
//! tile colour `digest[0] mod 12`; seven edge bits from `digest[1]`;
//! two diagonal values from `digest[2]`; dot style `digest[3] mod 3`; rehash
//! with an appended `0x00 ‖ counter` while fewer than three edges are set.
//! The exact encodings are in ADRs 0400–0405 (`docs/adr/`), and the fixed
//! vectors in `crates/pr-sigil/vectors/sigil-vectors.json` pin them.
//!
//! ```
//! use pr_sigil::Sigil;
//!
//! let sigil = Sigil::for_website("example.com")?;
//! let svg = sigil.to_svg(32);
//! assert!(svg.starts_with("<svg"));
//! let block = sigil.to_braille();
//! assert_eq!(block.rows[0].chars().count(), 4);
//! # Ok::<(), pr_sigil::KeyError>(())
//! ```

#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

mod braille;
mod grammar;
mod home_seal;
mod overrides;
mod palette;
mod sigil;
mod svg;

pub use braille::BrailleSigil;
pub use grammar::{Diagonal, DotStyle, Mark, Point, Stroke};
pub use home_seal::HomeSeal;
pub use overrides::{
    Glyph, NoSymbols, OverrideError, SigilOverride, Symbol, SymbolSet, validate_letters,
};
pub use palette::{
    INK, INK_LIGHT, Rgb, SealColors, TILE_ANSI_16, TILE_ANSI_256, TILE_COLORS, Theme, TileColor,
};
pub use sigil::{KeyError, Kind, Sigil};
