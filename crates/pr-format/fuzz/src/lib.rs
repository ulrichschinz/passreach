// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared fuzz oracles for pr-format.
//!
//! Every input goes to every decoder of one structure family and to the
//! profile validator. Oracles:
//!
//! * no panic, no abort, no runaway allocation (libFuzzer's `-malloc_limit_mb`);
//! * whenever a decoder accepts, `encode(decode(b)) == b` (the encoder's own
//!   self-check also proves `decode(encode(x)) == x`);
//! * whatever a typed decoder accepts, the profile validator accepts;
//! * the profile verdict agrees with the independent minicbor-based validator
//!   (`differential` target only).

#![forbid(unsafe_code)]

use pr_format::{RawCbor, Roundtrip, roundtrip, validate};

#[path = "../../tests/common/mini.rs"]
pub mod mini;

pub mod mutate;

mod families;
pub use families::{ACCOUNT, COMMON, ITEM, SESSION, VAULT, api, family_of};

/// Run the oracles for every structure in `names`.
pub fn check(names: &[&str], data: &[u8]) {
    let profile = validate(data);
    if let Ok(raw) = RawCbor::new(data) {
        assert_eq!(raw.as_bytes(), data);
    }
    for name in names {
        match roundtrip(name, data) {
            None => panic!("unknown structure {name}"),
            Some(Roundtrip::Rejected(_)) => {}
            Some(Roundtrip::Accepted(out)) => {
                let out =
                    out.unwrap_or_else(|e| panic!("{name}: accepted value does not encode: {e:?}"));
                assert_eq!(out, data, "{name}: encode(decode(b)) != b");
                assert!(
                    profile.is_ok(),
                    "{name}: typed decoder accepted what the profile rejects"
                );
            }
        }
    }
}

/// Profile verdict of pr-format and of the minicbor-based validator agree.
pub fn differential(data: &[u8]) {
    let ours = validate(data).is_ok();
    assert_eq!(
        ours,
        mini::valid(data),
        "pr-format vs minicbor profile verdict"
    );
}
