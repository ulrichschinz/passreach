// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The spec's text vectors for the safety number (`spec/protocol.md` §9.1,
//! SCR-16) and the normalised master password (§4.1, ADR 0743). Each text is
//! `<hex input>:<result>`; an invalid vector names a wrong result.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::{unhex, vector_file};
use pr_account::{Password, safety_number};
use pr_format::{SasInput, Wire};

fn check(structure: &str, count: usize, result: impl Fn(&[u8]) -> String) {
    let file = vector_file(structure);
    let cases = file["vectors"].as_array().unwrap();
    assert_eq!(cases.len(), count);
    for c in cases {
        let (input, want) = c["text"].as_str().unwrap().split_once(':').unwrap();
        assert_eq!(
            result(&unhex(input)) == want,
            c["valid"] == true,
            "{structure}/{}",
            c["id"]
        );
    }
}

#[test]
fn safety_number_spec_vectors() {
    check("SafetyNumber", 6, |input| {
        safety_number(&SasInput::decode(input).unwrap()).unwrap()
    });
}

#[test]
fn master_password_spec_vectors() {
    check("MasterPasswordNfkc", 11, |typed| {
        Password::new(core::str::from_utf8(typed).unwrap())
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
    });
}
