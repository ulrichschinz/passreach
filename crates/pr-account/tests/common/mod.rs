// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared test fixtures: spec-vector access, deterministic keys and a small
//! account builder that writes honest chains with real or placeholder
//! signatures.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "each test file uses a different part of the fixtures; a failed expectation is a test failure"
)]

use std::path::PathBuf;

use pr_account::{
    AccountSecretKey, ChainState, Composite, DeviceKeys, EntrySigner, NewAccount, NewAccountInput,
    Password, PlaceholderKey, PlaceholderSignatures, new_account,
};
use pr_crypto::{KdfParams, KemPrivateKey, SigningKey};
use pr_format::{DeviceCert, Id16};

pub const T0: u64 = 1_765_000_000;

/// The repository root (two levels above this crate).
pub fn repo() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

pub fn read_json(rel: &str) -> serde_json::Value {
    let text = std::fs::read_to_string(repo().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"));
    serde_json::from_str(&text).unwrap()
}

pub fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The vector file of `structure` from `spec/vectors/manifest.json`.
pub fn vector_file(structure: &str) -> serde_json::Value {
    let manifest = read_json("spec/vectors/manifest.json");
    let file = manifest["structures"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["structure"] == structure)
        .unwrap_or_else(|| panic!("no vector file for {structure}"))["file"]
        .as_str()
        .unwrap()
        .to_owned();
    read_json(&format!("spec/vectors/{file}"))
}

/// One spec vector by `Structure/id`.
pub fn spec_case(id: &str) -> serde_json::Value {
    let (structure, vid) = id.split_once('/').unwrap();
    vector_file(structure)["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["id"] == vid)
        .unwrap_or_else(|| panic!("no vector {id}"))
        .clone()
}

/// The CBOR bytes of one spec vector.
pub fn spec_vector(id: &str) -> Vec<u8> {
    unhex(spec_case(id)["cbor"].as_str().unwrap())
}

/// A KDF that is fast enough for tests and still inside the allowed range.
pub fn fast_kdf() -> KdfParams {
    KdfParams::new(KdfParams::MIN_M_KIB, KdfParams::MIN_T, 1).unwrap()
}

pub fn password() -> Password {
    Password::new("correct horse battery staple")
}

/// Device `n`'s id.
pub fn device_id(n: u8) -> Id16 {
    [0xd0 + n; 16]
}

/// A deterministic `DK_sig` from a fixed seed.
pub fn signing_key(n: u8) -> SigningKey {
    let mut seed = [0u8; 80];
    seed[..32].fill(0x40 + n);
    seed[32..].fill(0x20 + n);
    SigningKey::from_seed_bytes(&seed).unwrap()
}

/// A deterministic `DK_kem`.
pub fn kem_key(n: u8) -> KemPrivateKey {
    KemPrivateKey::from_seed(&[0x60 + n; 32]).unwrap()
}

/// Real device keys of device `n`.
pub fn device_keys(n: u8) -> DeviceKeys {
    DeviceKeys::from_parts(device_id(n), signing_key(n), kem_key(n))
}

/// The certificate of device `n`.
pub fn cert(n: u8) -> DeviceCert {
    device_keys(n).cert(&format!("device {n}"), "test").unwrap()
}

/// A new account with real keys; device 0 is the first device.
pub fn account() -> NewAccount {
    new_account(NewAccountInput {
        device: device_keys(0),
        device_name: "device 0".into(),
        platform: "test".into(),
        password: &password(),
        kdf: fast_kdf(),
        time: T0,
    })
    .unwrap()
}

/// Placeholder key `n` (for chains built with placeholder signatures).
pub fn placeholder(n: u8) -> PlaceholderKey {
    PlaceholderKey::new(&[n; 2689])
}

pub const REAL: Composite = Composite;
pub const MOCK: PlaceholderSignatures = PlaceholderSignatures;

/// Check that `state` verifies again from scratch with the same entries.
pub fn reverify(entries: &[pr_format::SignedChainEntry], genesis: &[u8; 32]) -> ChainState {
    ChainState::verify_full(entries, genesis, &REAL).unwrap()
}

/// A key envelope with any content, also one `seal_key_envelope` refuses to
/// make (the number of vault roots, SCR-22).
pub fn seal_any_key_envelope(
    account_id: &Id16,
    epoch: u32,
    urk: &pr_crypto::SymmetricKey,
    keys: &pr_format::IdentityKeys,
) -> pr_format::KeyEnvelope {
    let mut k = [0u8; 32];
    pr_crypto::hkdf(
        urk.as_bytes(),
        &[],
        pr_crypto::labels::IDENTITY,
        &[],
        &mut k,
    )
    .unwrap();
    let header = pr_format::KeyEnvelopeHeader {
        account_id: *account_id,
        epoch,
    };
    let s = pr_crypto::aead_seal(
        &pr_crypto::SymmetricKey::from_bytes(&k),
        &pr_format::Wire::encode(&header).unwrap(),
        &pr_format::Wire::encode(keys).unwrap(),
    )
    .unwrap();
    pr_format::KeyEnvelope {
        account_id: *account_id,
        epoch,
        sealed_identity: pr_format::Sealed {
            commit: s.commit,
            nonce: s.nonce,
            ct: s.ct,
        },
    }
}

pub fn ask_of(a: &NewAccount) -> &AccountSecretKey {
    &a.ask
}

pub fn _signer_is_object_safe(s: &dyn EntrySigner) -> &[u8] {
    s.public_key()
}
