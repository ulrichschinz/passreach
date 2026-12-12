// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The registry: every suite the runner knows.
//!
//! To register a crate's vectors (README "Registering a suite"): add a
//! module here implementing [`Suite`], add one line to [`ALL`], add the
//! crate as a dependency of `tools/vectors`, and keep the vector files where
//! the crate owns them.

mod example;
mod format;
mod sigil;

use crate::Suite;
use crate::spec_manifest::Inventory;

pub use example::Sha2;
pub use format::Structures;
pub use sigil::Sigils;

/// Every registered suite, in the order they run and are reported.
pub static ALL: &[&dyn Suite] = &[&Sha2, &Sigils, &Inventory, &Structures];

#[cfg(test)]
mod tests {
    use super::ALL;
    use alloc::collections::BTreeSet;

    #[test]
    fn names_are_unique_and_well_formed() {
        let mut names = BTreeSet::new();
        for s in ALL {
            assert!(names.insert(s.name()), "duplicate suite {}", s.name());
            let (area, topic) = s.name().split_once('/').unwrap();
            assert!(!area.is_empty() && !topic.is_empty() && !topic.contains('/'));
            assert!(s.min_cases() > 0, "{} promises no cases", s.name());
            assert!(!s.inputs().is_empty());
            for i in s.inputs() {
                crate::check_path(i.trim_end_matches('/')).unwrap();
            }
        }
    }
}
