// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The spec's text vectors for the safety number (`spec/protocol.md` §9.1,
//! SCR-16), the normalised master password (§4.1, ADR 0743) and the vault
//! keys of an epoch (§4.3, §6.6, SCR-22). Each text is
//! `<hex input>:<result>`; an invalid vector names a wrong result.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::{unhex, vector_file};
use pr_account::{Password, safety_number, vault_key, vault_root, vault_root_hash};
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
fn vault_key_derivation_spec_vectors() {
    check("VaultKeyDerivation", 9, |input| {
        let urk = pr_crypto::SymmetricKey::from_slice(&input[..32]).unwrap();
        let account: [u8; 16] = input[32..48].try_into().unwrap();
        let epoch = u32::from_be_bytes(input[48..52].try_into().unwrap());
        let vault: [u8; 16] = input[52..].try_into().unwrap();
        let root = vault_root(&account, epoch, &urk).unwrap();
        let key = vault_key(&root, &vault).unwrap();
        let hash = vault_root_hash(&account, epoch, &root).unwrap();
        [&root.as_bytes()[..], key.as_bytes(), &hash]
            .concat()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()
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
