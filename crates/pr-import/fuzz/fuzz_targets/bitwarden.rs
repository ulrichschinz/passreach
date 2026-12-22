// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Bitwarden JSON, plain and password-protected. The first byte chooses:
//!
//! - `{` or white space: the input is the file;
//! - `P`: the rest is the plaintext of a correctly sealed export;
//! - `B`: as `P`, but the padding is whatever the plaintext ends with;
//! - `T`: the rest are edits (offset, value) of a sealed export;
//! - `C`: the rest is a plain file; every secret value in it is replaced by
//!   a marker, which must not turn up in the report or an error;
//! - `K`: the rest is the text of the data EncString;
//! - `A`: exactly three more bytes: the parameters of an export sealed with
//!   Argon2id. In every other mode, files that ask for an Argon2id the
//!   importer would run are skipped: the cheapest takes 16 MiB and two
//!   passes.
//!
//! Oracles: nothing panics; a sealed export imports exactly like its
//! plaintext, and not at all with another password; an edited one imports
//! only if the edit changed nothing that is authenticated; Argon2id
//! parameters out of range are refused.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::Cursor;
use pr_import::ImportError;
use pr_import::bitwarden::import;
use pr_import_fuzz::{
    CANARY, PASSWORD, argon_export, check_error, check_import, check_no_canary, enc_string,
    protected,
};
use serde_json::Value;

/// Whether the importer takes these Argon2id parameters (2 to 10
/// passes, 16 MiB to 1 GiB, 1 to 16 lanes).
fn argon_runs(passes: u64, mib: u64, lanes: u64) -> bool {
    (2..=10).contains(&passes) && (16..=1024).contains(&mib) && (1..=16).contains(&lanes)
}

/// Whether the key derivation the file asks for is cheap enough to run
/// here (or refused before it runs).
fn cheap(json: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(json) else {
        return true;
    };
    let rounds = v.get("kdfIterations").and_then(Value::as_u64).unwrap_or(0);
    match v.get("kdfType").and_then(Value::as_u64).unwrap_or(0) {
        0 => rounds <= 6_000 || rounds > 10_000_000,
        1 => !argon_runs(
            rounds,
            v.get("kdfMemory").and_then(Value::as_u64).unwrap_or(0),
            v.get("kdfParallelism").and_then(Value::as_u64).unwrap_or(0),
        ),
        _ => true,
    }
}

fn file(json: &[u8]) {
    if !cheap(json) {
        return;
    }
    for pw in [None, Some(PASSWORD)] {
        match import(json, pw) {
            Ok(i) => check_import(&i),
            Err(e) => {
                check_error(&e);
                assert!(pw.is_none() || e != ImportError::PasswordRequired);
            }
        }
    }
}

fn sealed(plain: &[u8]) {
    let export = protected(&enc_string(plain, false));
    let got = import(export.as_bytes(), Some(PASSWORD));
    let encrypted = serde_json::from_slice::<Value>(plain)
        .ok()
        .and_then(|v| v.get("encrypted").and_then(Value::as_bool));
    if encrypted != Some(true) {
        let direct = import(plain, None);
        assert_eq!(got.is_ok(), direct.is_ok());
        if let (Ok(a), Ok(b)) = (&got, &direct) {
            assert_eq!(a, b);
        }
    }
    if let Ok(i) = &got {
        check_import(i);
    }
    assert_ne!(got, Err(ImportError::WrongPasswordOrTampered));
}

const PLAIN: &[u8] =
    br#"{"encrypted":false,"items":[{"type":1,"name":"A","login":{"password":"tamper with me"}}]}"#;

fn tampered(edits: &[u8]) {
    static EXPORT: OnceLock<String> = OnceLock::new();
    let honest = EXPORT.get_or_init(|| protected(&enc_string(PLAIN, false)));
    let mut v: Value = serde_json::from_str(honest).unwrap();
    let mut c = Cursor(edits);
    let key = if c.byte() % 4 == 0 {
        "encKeyValidation_DO_NOT_EDIT"
    } else {
        "data"
    };
    let mut text = v[key].as_str().unwrap().as_bytes().to_vec();
    while !c.is_empty() {
        let at = usize::from(c.u16()) % text.len();
        text[at] = c.byte() & 0x7f;
    }
    v[key] = Value::String(String::from_utf8(text).unwrap());
    if let Ok(i) = import(v.to_string().as_bytes(), Some(PASSWORD)) {
        assert_eq!(i, import(PLAIN, None).unwrap());
        assert_eq!(v, serde_json::from_str::<Value>(honest).unwrap());
    }
}

/// An Argon2id export. The first byte chooses the lanes it is sealed with
/// and the password; the others change one parameter.
fn argon([how, which, value]: [u8; 3]) {
    static EXPORTS: [OnceLock<String>; 2] = [OnceLock::new(), OnceLock::new()];
    let lanes = usize::from(how & 1);
    let export = EXPORTS[lanes].get_or_init(|| argon_export(PLAIN, u32::from(how & 1) + 1));
    let mut v: Value = serde_json::from_str(export).unwrap();
    let key = ["kdfIterations", "kdfMemory", "kdfParallelism"][usize::from(which % 3)];
    let honest = v[key].clone();
    // Small values, and with the top bit the ones around the upper bounds.
    let new = u64::from(value & 0x7f) + if value & 0x80 == 0 { 0 } else { 960 };
    v[key] = new.into();
    let ask = |k: &str| v[k].as_u64().unwrap();
    let runs = argon_runs(
        ask("kdfIterations"),
        ask("kdfMemory"),
        ask("kdfParallelism"),
    );
    if runs && v[key] != honest {
        return;
    }
    let password = if how & 2 == 0 { PASSWORD } else { "another" };
    let got = import(v.to_string().as_bytes(), Some(password));
    if !runs {
        assert!(
            matches!(got, Err(ImportError::KdfParams(_))),
            "{key} = {new}"
        );
    } else if how & 2 == 0 {
        assert_eq!(got.unwrap(), import(PLAIN, None).unwrap());
    } else {
        assert_eq!(got, Err(ImportError::WrongPasswordOrTampered));
    }
}

/// Replaces every value Bitwarden treats as secret by [`CANARY`].
fn mark(v: &mut Value) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(mark),
        Value::Object(o) => {
            let hidden = o.get("type").and_then(Value::as_u64) == Some(1);
            for (k, v) in o.iter_mut() {
                let secret = matches!(
                    k.as_str(),
                    "password"
                        | "totp"
                        | "number"
                        | "code"
                        | "ssn"
                        | "passportNumber"
                        | "licenseNumber"
                        | "notes"
                ) || (k == "value" && hidden);
                if secret && v.is_string() {
                    *v = Value::String(CANARY.to_owned());
                } else {
                    mark(v);
                }
            }
        }
        _ => {}
    }
}

fn canary(plain: &[u8]) {
    let Ok(mut v) = serde_json::from_slice::<Value>(plain) else {
        return;
    };
    mark(&mut v);
    match import(v.to_string().as_bytes(), None) {
        Ok(i) => check_no_canary(&i),
        Err(e) => assert!(!format!("{e} {e:?}").contains(CANARY)),
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, rest)) = data.split_first() else {
        return;
    };
    match mode {
        b'P' => {
            sealed(rest);
            if rest.len() % 16 == 0 {
                let export = protected(&enc_string(rest, false));
                assert_eq!(
                    import(export.as_bytes(), Some("another password")),
                    Err(ImportError::WrongPasswordOrTampered)
                );
            }
        }
        b'B' => {
            if let Ok(i) = import(
                protected(&enc_string(rest, true)).as_bytes(),
                Some(PASSWORD),
            ) {
                check_import(&i);
            }
        }
        b'A' => {
            if let Ok(choice) = <[u8; 3]>::try_from(rest) {
                argon(choice);
            }
        }
        b'C' => canary(rest),
        b'T' => tampered(rest),
        b'K' => {
            if let Ok(text) = std::str::from_utf8(rest) {
                let r = import(protected(text).as_bytes(), Some(PASSWORD));
                // Nobody can write a valid MAC by chance, except by
                // repeating the harness's own strings.
                if let Ok(i) = r {
                    check_import(&i);
                }
            }
        }
        _ => file(data),
    }
});
