//! Shared helpers for the integration tests.
#![allow(dead_code)]

use hkdf::Hkdf;
use serde_json::Value;
use sha2::Sha512;

pub const KEM_ID: u16 = 0x0051;
pub const KDF_ID: u16 = 0x0003;
pub const AEAD_ID: u16 = 0x0003;

pub fn vectors_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("vectors")
}

pub fn load(name: &str) -> Value {
    let text = std::fs::read_to_string(vectors_dir().join(name)).expect("vector file");
    serde_json::from_str(&text).expect("json")
}

pub fn h(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().expect("hex string")).expect("hex")
}

pub fn arr<const N: usize>(v: &Value) -> [u8; N] {
    h(v).try_into().expect("length")
}

/// RFC 9180 §5.1 `KeySchedule` for mode_base with HKDF-SHA-512, computed
/// with the `hkdf` crate directly (no `hpke` code involved).
/// Returns `(key, base_nonce, exporter_secret)`.
pub fn key_schedule_base(
    kem_id: u16,
    kdf_id: u16,
    aead_id: u16,
    shared_secret: &[u8],
    info: &[u8],
) -> ([u8; 32], [u8; 12], [u8; 64]) {
    let mut suite_id = b"HPKE".to_vec();
    for id in [kem_id, kdf_id, aead_id] {
        suite_id.extend_from_slice(&id.to_be_bytes());
    }
    let labeled_extract = |salt: &[u8], label: &[u8], ikm: &[u8]| -> (Vec<u8>, Hkdf<Sha512>) {
        let mut labeled = b"HPKE-v1".to_vec();
        labeled.extend_from_slice(&suite_id);
        labeled.extend_from_slice(label);
        labeled.extend_from_slice(ikm);
        let (prk, hk) = Hkdf::<Sha512>::extract(Some(salt), &labeled);
        (prk.to_vec(), hk)
    };
    let labeled_expand = |hk: &Hkdf<Sha512>, label: &[u8], info: &[u8], out: &mut [u8]| {
        let mut labeled = (out.len() as u16).to_be_bytes().to_vec();
        labeled.extend_from_slice(b"HPKE-v1");
        labeled.extend_from_slice(&suite_id);
        labeled.extend_from_slice(label);
        labeled.extend_from_slice(info);
        hk.expand(&labeled, out).expect("expand");
    };

    let (psk_id_hash, _) = labeled_extract(b"", b"psk_id_hash", b"");
    let (info_hash, _) = labeled_extract(b"", b"info_hash", info);
    let mut ctx = vec![0u8]; // mode_base
    ctx.extend_from_slice(&psk_id_hash);
    ctx.extend_from_slice(&info_hash);
    let (_, secret) = labeled_extract(shared_secret, b"secret", b"");

    let mut key = [0u8; 32];
    let mut base_nonce = [0u8; 12];
    let mut exporter_secret = [0u8; 64];
    labeled_expand(&secret, b"key", &ctx, &mut key);
    labeled_expand(&secret, b"base_nonce", &ctx, &mut base_nonce);
    labeled_expand(&secret, b"exp", &ctx, &mut exporter_secret);
    (key, base_nonce, exporter_secret)
}
