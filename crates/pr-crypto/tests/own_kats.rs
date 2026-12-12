// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach's own known-answer vectors: `vectors/passreach/{aead,seal-to,
//! sign,argon2id}-kat.json`.
//!
//! Every expected value is computed by an **oracle** that shares no code
//! with `pr-crypto`'s implementation of the construction (the `hkdf`/`hmac`
//! crates for the AEAD key schedule, `hpke`'s built-in MLKEM1024-P384 on
//! `ml-kem` for `seal_to`, `libcrux-ml-dsa` and an independent RFC 6979 for
//! signatures, `rust-argon2` for Argon2id). The test then checks that
//! `pr-crypto` reproduces each value and that the committed file equals the
//! regenerated one. `PR_CRYPTO_WRITE_KATS=1` rewrites the files instead of
//! comparing them. The files are consumed by the vector harness
//! (`crates/pr-crypto/kat`), natively and in WASM.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test: a failed check aborts the test (clippy.toml exempts only #[test] fns)"
)]

mod common;

use std::path::PathBuf;

use common::{
    aead_oracle, check_signature_with_oracles, det_arr, det_vec, high_s_twin, seal_to_oracle,
};
use hpke::{Deserializable, Serializable};
use pr_crypto::hazmat;
use pr_crypto::{
    Error, KdfParams, KemPrivateKey, SealInfo, SealLabel, SigningKey, SymmetricKey, aead_open,
    argon2id, labels, open_from,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};
use shake::Shake256;
use shake::digest::{ExtendableOutput, Update, XofReader};

fn path(name: &str) -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("vectors/passreach")
        .join(name)
}

/// Compares the committed file with `want`, or writes it.
fn write_or_check(name: &str, want: &Value) {
    let p = path(name);
    let text = serde_json::to_string_pretty(want).unwrap() + "\n";
    if std::env::var_os("PR_CRYPTO_WRITE_KATS").is_some() {
        std::fs::write(&p, text).unwrap();
        return;
    }
    let have: Value = serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap();
    assert!(
        &have == want,
        "{name} differs from the regenerated vectors; run with PR_CRYPTO_WRITE_KATS=1 and review the diff"
    );
}

fn hx(b: &[u8]) -> String {
    hex::encode(b)
}

// --- aead_seal -----------------------------------------------------------------------

fn aead_case(name: &str, key: [u8; 32], nonce: [u8; 24], aad: &[u8], pt: &[u8]) -> Value {
    // Oracle: hkdf crate for the key schedule, chacha20poly1305 for the cipher.
    let h_aad: [u8; 32] = Sha512::digest(aad)[..32].try_into().unwrap();
    let (prk, hk) = hkdf::Hkdf::<Sha512>::extract(None, &key);
    let mut k_enc = [0u8; 32];
    hk.expand_multi_info(
        &[b"passreach/v1/aead/enc", &[0u8], &nonce, &h_aad],
        &mut k_enc,
    )
    .unwrap();
    let (commit, ct) = aead_oracle(&key, &nonce, aad, pt);

    // pr-crypto must agree.
    let k = SymmetricKey::from_bytes(&key);
    let (h2, prk2, k2, c2) = hazmat::aead_intermediates(&key, &nonce, aad);
    assert_eq!(
        (h2, &prk2[..], k2, c2),
        (h_aad, &prk[..], k_enc, commit),
        "{name}"
    );
    let s = hazmat::aead_seal_with_nonce(&k, &nonce, aad, pt).unwrap();
    assert_eq!((s.commit, &s.ct), (commit, &ct), "{name}");
    assert_eq!(
        aead_open(&k, aad, &commit, &nonce, &ct).unwrap().expose(),
        pt,
        "{name}"
    );

    json!({
        "name": name,
        "key": hx(&key), "nonce": hx(&nonce), "aad": hx(aad), "plaintext": hx(pt),
        "h_aad": hx(&h_aad), "prk": hx(&prk), "k_enc": hx(&k_enc),
        "commit": hx(&commit), "ct": hx(&ct),
    })
}

fn aead_negative(
    name: &str,
    key: &[u8; 32],
    aad: &[u8],
    commit: &[u8],
    nonce: &[u8],
    ct: &[u8],
) -> Value {
    let k = SymmetricKey::from_bytes(key);
    assert_eq!(
        aead_open(&k, aad, commit, nonce, ct).unwrap_err(),
        Error::Decrypt,
        "{name}"
    );
    json!({
        "name": name, "expect": "Decrypt",
        "key": hx(key), "aad": hx(aad), "commit": hx(commit), "nonce": hx(nonce), "ct": hx(ct),
    })
}

/// A CBOR-shaped AAD `[0, "record-body", id16, uint]` (only its bytes matter here).
fn cbor_like_aad(i: u64) -> Vec<u8> {
    let mut a = vec![0x84, 0x00, 0x6b];
    a.extend_from_slice(b"record-body");
    a.push(0x50);
    a.extend_from_slice(&det_vec("aead/aad-id", i, 16));
    a.push(0x18);
    a.push(u8::try_from(i % 200 + 24).unwrap());
    a
}

#[test]
fn aead_kat() {
    let mut v = Vec::new();
    let cases: [(&str, usize, usize); 12] = [
        ("empty plaintext, empty aad", 0, 0),
        ("1-byte plaintext", 1, 0),
        ("31 bytes", 31, 3),
        ("a 32-byte key (sealed-key)", 32, 40),
        ("63 bytes", 63, 1),
        ("64 bytes (one ChaCha20 block)", 64, 17),
        ("65 bytes", 65, 64),
        ("255 bytes", 255, 128),
        ("512-byte padded item", 512, 40),
        ("1000 bytes", 1000, 255),
        ("4097 bytes", 4097, 1000),
        ("16 KiB + 1", 16 * 1024 + 1, 40),
    ];
    for (i, (name, pt_len, aad_len)) in cases.iter().enumerate() {
        let i = i as u64;
        let aad = if *aad_len == 40 {
            cbor_like_aad(i)
        } else {
            det_vec("aead/aad", i, *aad_len)
        };
        v.push(aead_case(
            name,
            det_arr("aead/key", i),
            det_arr("aead/nonce", i),
            &aad,
            &det_vec("aead/pt", i, *pt_len),
        ));
    }
    v.push(aead_case(
        "all-zero key and nonce",
        [0; 32],
        [0; 24],
        b"",
        b"zero",
    ));
    v.push(aead_case(
        "all-ones key and nonce",
        [0xff; 32],
        [0xff; 24],
        &[0xff; 33],
        &[0xff; 100],
    ));
    // AAD at the 64 KiB cap.
    v.push(aead_case(
        "aad at MAX_AAD_LEN",
        det_arr("aead/key", 100),
        det_arr("aead/nonce", 100),
        &det_vec("aead/aad", 100, pr_crypto::MAX_AAD_LEN),
        b"max aad",
    ));

    // Negative cases derived from one positive seal.
    let key = det_arr::<32>("aead/key", 3);
    let nonce = det_arr::<24>("aead/nonce", 3);
    let aad = cbor_like_aad(3);
    let (commit, ct) = aead_oracle(&key, &nonce, &aad, &det_vec("aead/pt", 3, 32));
    let flip = |b: &[u8], i: usize| {
        let mut b = b.to_vec();
        b[i] ^= 0x01;
        b
    };
    let mut other_aad = aad.clone();
    *other_aad.last_mut().unwrap() ^= 1;
    let mut other_key = key;
    other_key[31] ^= 0x80;
    let big_aad = vec![0u8; pr_crypto::MAX_AAD_LEN + 1];
    let neg = vec![
        aead_negative(
            "wrong key (last bit)",
            &other_key,
            &aad,
            &commit,
            &nonce,
            &ct,
        ),
        aead_negative("other aad", &key, &other_aad, &commit, &nonce, &ct),
        aead_negative("empty aad", &key, b"", &commit, &nonce, &ct),
        aead_negative(
            "commit byte 0 changed",
            &key,
            &aad,
            &flip(&commit, 0),
            &nonce,
            &ct,
        ),
        aead_negative(
            "commit byte 31 changed",
            &key,
            &aad,
            &flip(&commit, 31),
            &nonce,
            &ct,
        ),
        aead_negative(
            "nonce byte 0 changed",
            &key,
            &aad,
            &commit,
            &flip(&nonce, 0),
            &ct,
        ),
        aead_negative(
            "nonce byte 23 changed",
            &key,
            &aad,
            &commit,
            &flip(&nonce, 23),
            &ct,
        ),
        aead_negative(
            "ciphertext byte 0 changed",
            &key,
            &aad,
            &commit,
            &nonce,
            &flip(&ct, 0),
        ),
        aead_negative(
            "tag byte 0 changed",
            &key,
            &aad,
            &commit,
            &nonce,
            &flip(&ct, 32),
        ),
        aead_negative(
            "tag last byte changed",
            &key,
            &aad,
            &commit,
            &nonce,
            &flip(&ct, 47),
        ),
        aead_negative(
            "ct truncated by one",
            &key,
            &aad,
            &commit,
            &nonce,
            &ct[..47],
        ),
        aead_negative(
            "ct extended by one",
            &key,
            &aad,
            &commit,
            &nonce,
            &[&ct[..], &[0]].concat(),
        ),
        aead_negative(
            "ct shorter than a tag",
            &key,
            &aad,
            &commit,
            &nonce,
            &ct[..15],
        ),
        aead_negative("empty ct", &key, &aad, &commit, &nonce, b""),
        aead_negative("commit 31 bytes", &key, &aad, &commit[..31], &nonce, &ct),
        aead_negative(
            "commit 33 bytes",
            &key,
            &aad,
            &[&commit[..], &[0]].concat(),
            &nonce,
            &ct,
        ),
        aead_negative("nonce 23 bytes", &key, &aad, &commit, &nonce[..23], &ct),
        aead_negative(
            "nonce 12 bytes (IETF ChaCha20)",
            &key,
            &aad,
            &commit,
            &nonce[..12],
            &ct,
        ),
        aead_negative(
            "aad above MAX_AAD_LEN",
            &key,
            &big_aad,
            &commit,
            &nonce,
            &ct,
        ),
        aead_negative(
            "commit and nonce swapped in",
            &key,
            &aad,
            &nonce,
            &commit,
            &ct,
        ),
        aead_negative("all zero", &key, &aad, &[0; 32], &[0; 24], &[0; 48]),
    ];
    write_or_check(
        "aead-kat.json",
        &json!({
            "description": "PassReach aead_seal/aead_open (ADR 0305, spec/protocol.md §3.2). Expected values from the hkdf/hmac/chacha20poly1305 crates (crates/pr-crypto/tests/own_kats.rs). Negative vectors must fail with Decrypt.",
            "encoding": "lowercase hex",
            "vectors": v,
            "negative": neg,
        }),
    );
}

// --- seal_to -----------------------------------------------------------------------

/// `enc(SealInfo)`, encoded here by hand (independent of `SealInfo::encode`).
fn seal_info_cbor(label: &str, key_hash: &[u8; 32], scope: &[u8; 16], epoch: u32) -> Vec<u8> {
    let mut out = vec![0x86, 0x00, 0x69];
    out.extend_from_slice(b"seal-info");
    // Both seal labels are 23..=27 bytes: one-byte head below 24, else 0x78 n.
    match u8::try_from(label.len()).unwrap() {
        n @ 0..=23 => out.push(0x60 | n),
        n => out.extend_from_slice(&[0x78, n]),
    }
    out.extend_from_slice(label.as_bytes());
    out.extend_from_slice(&[0x58, 0x20]);
    out.extend_from_slice(key_hash);
    out.push(0x50);
    out.extend_from_slice(scope);
    match epoch {
        0..=23 => out.push(u8::try_from(epoch).unwrap()),
        24..=0xff => out.extend_from_slice(&[0x18, u8::try_from(epoch).unwrap()]),
        0x100..=0xffff => {
            out.push(0x19);
            out.extend_from_slice(&u16::try_from(epoch).unwrap().to_be_bytes());
        }
        _ => {
            out.push(0x1a);
            out.extend_from_slice(&epoch.to_be_bytes());
        }
    }
    out
}

fn seal_case(name: &str, i: u64, label: SealLabel, epoch: u32, pt: &[u8]) -> Value {
    type K = hpke::kem::MlKem1024P384;
    let seed = det_arr::<32>("seal/seed", i);
    let mut seed_pq = [0u8; 64];
    let mut seed_t = [0u8; 48];
    let mut x = Shake256::default();
    x.update(&seed);
    let mut r = x.finalize_xof();
    r.read(&mut seed_pq);
    r.read(&mut seed_t);
    // Oracle public key: hpke's built-in KEM from the same seed.
    let osk = <K as hpke::Kem>::PrivateKey::from_bytes(&seed).unwrap();
    let opk = <K as hpke::Kem>::sk_to_pk(&osk).to_bytes().to_vec();
    let key_hash: [u8; 32] = Sha512::digest(&opk)[..32].try_into().unwrap();
    let scope = det_arr::<16>("seal/scope", i);
    let info = seal_info_cbor(label.as_str(), &key_hash, &scope, epoch);
    let randomness = det_arr::<80>("seal/rnd", i);
    let (kem_ct, sealed) = seal_to_oracle(&opk, &info, pt, &randomness);
    let enc = <K as hpke::Kem>::EncappedKey::from_bytes(&kem_ct).unwrap();
    let ss = <K as hpke::Kem>::decap(&osk, None, &enc).unwrap();

    // pr-crypto must agree.
    let sk = KemPrivateKey::from_seed(&seed).unwrap();
    assert_eq!(&sk.public_key().as_bytes()[..], &opk[..], "{name}");
    let typed = SealInfo::new(label, sk.public_key(), scope, epoch);
    assert_eq!(typed.encode(), info, "{name}");
    let s = hazmat::seal_to_with_randomness(sk.public_key(), &info, pt, &randomness).unwrap();
    assert_eq!((&s.kem_ct[..], &s.sealed), (&kem_ct[..], &sealed), "{name}");
    assert_eq!(
        open_from(&sk, &typed, &kem_ct, &sealed).unwrap().expose(),
        pt,
        "{name}"
    );

    json!({
        "name": name,
        "seed": hx(&seed), "seed_pq": hx(&seed_pq), "seed_t": hx(&seed_t),
        "encapsulation_key": hx(&opk), "key_id": hx(&Sha512::digest(&opk)[..16]),
        "label": label.as_str(), "scope": hx(&scope), "epoch": epoch, "info": hx(&info),
        "randomness": hx(&randomness), "plaintext": hx(pt),
        "shared_secret": hx(&ss.0), "kem_ct": hx(&kem_ct), "sealed": hx(&sealed),
    })
}

#[test]
fn seal_to_kat() {
    let mut v = vec![
        seal_case(
            "rekey grant: URK ‖ ASK (64 bytes), epoch 1",
            0,
            SealLabel::Rekey,
            1,
            &det_vec("seal/pt", 0, 64),
        ),
        seal_case(
            "vault-key grant: 32-byte VK, epoch 0",
            1,
            SealLabel::VaultKey,
            0,
            &det_vec("seal/pt", 1, 32),
        ),
        seal_case("empty plaintext, epoch 23", 2, SealLabel::Rekey, 23, b""),
        seal_case(
            "epoch 24 (two-byte uint)",
            3,
            SealLabel::VaultKey,
            24,
            &det_vec("seal/pt", 3, 1),
        ),
        seal_case(
            "epoch 65535",
            4,
            SealLabel::Rekey,
            65_535,
            &det_vec("seal/pt", 4, 100),
        ),
        seal_case(
            "epoch u32::MAX",
            5,
            SealLabel::Rekey,
            u32::MAX,
            &det_vec("seal/pt", 5, 1000),
        ),
    ];
    v.push(seal_case(
        "longer plaintext (4 KiB)",
        6,
        SealLabel::VaultKey,
        7,
        &det_vec("seal/pt", 6, 4096),
    ));
    write_or_check(
        "seal-to-kat.json",
        &json!({
            "description": "PassReach seal_to (ADR 0303, spec/protocol.md §3.3): HPKE Base, KEM 0x0051 MLKEM1024-P384, KDF 0x0003, AEAD 0x0003, info = enc(SealInfo), aad empty. Expected values from hpke's built-in MLKEM1024-P384 on ml-kem (crates/pr-crypto/tests/own_kats.rs). randomness = m (32) ‖ seed_E (48).",
            "encoding": "lowercase hex",
            "vectors": v,
        }),
    );
}

// --- sign ----------------------------------------------------------------------------

fn sign_seeds(i: u64) -> [u8; 80] {
    let mut seeds = det_arr::<80>("sign/seeds", i);
    // The P-384 half must be a valid scalar; the top byte below 0xff keeps it below n.
    seeds[32] &= 0x7f;
    seeds
}

fn sign_case(name: &str, i: u64, label: &str, msg: &[u8]) -> (Value, Vec<u8>, Vec<u8>) {
    let seeds = sign_seeds(i);
    let rnd = det_arr::<80>("sign/rnd", i);
    let key = SigningKey::from_seed_bytes(&seeds).unwrap();
    // Oracle public key: libcrux-ml-dsa and p384 directly.
    let kp = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(seeds[..32].try_into().unwrap());
    let sk = p384::SecretKey::from_slice(&seeds[32..]).unwrap();
    let mut pk = kp.verification_key.as_ref().to_vec();
    pk.extend_from_slice(
        p384::elliptic_curve::sec1::ToSec1Point::to_sec1_point(&sk.public_key(), false).as_bytes(),
    );
    assert_eq!(&key.verifying_key().as_bytes()[..], &pk[..], "{name}");

    let sig = hazmat::sign_with_rnd(&key, label.as_bytes(), msg, &rnd).unwrap();
    check_signature_with_oracles(&seeds, label.as_bytes(), msg, &rnd, &sig).unwrap();
    let v = json!({
        "name": name,
        "seeds": hx(&seeds), "public_key": hx(&pk), "key_id": hx(&Sha512::digest(&pk)[..16]),
        "label": label, "msg": hx(msg), "rnd": hx(&rnd), "sig": hx(&sig),
    });
    (v, pk, sig)
}

fn sign_negative(name: &str, pk: &[u8], label: &str, msg: &[u8], sig: &[u8]) -> Value {
    let vk = pr_crypto::VerifyingKey::from_bytes(pk).unwrap();
    assert_eq!(
        hazmat::verify_label_bytes(&vk, label.as_bytes(), msg, sig),
        Err(Error::BadSignature),
        "{name}"
    );
    json!({
        "name": name, "expect": "BadSignature",
        "public_key": hx(pk), "label": label, "msg": hx(msg), "sig": hx(sig),
    })
}

#[test]
fn sign_kat() {
    let commit = labels::COMMIT.as_str();
    let chain = labels::CHAIN.as_str();
    let mut v = Vec::new();
    let (first, pk, sig) = sign_case(
        "commit, 200-byte message",
        0,
        commit,
        &det_vec("sign/msg", 0, 200),
    );
    v.push(first);
    v.push(sign_case("chain entry, empty message", 1, chain, b"").0);
    v.push(sign_case("auth, 1-byte message", 2, labels::AUTH.as_str(), b"\x00").0);
    v.push(
        sign_case(
            "server-response, 4 KiB message",
            3,
            labels::SERVER_RESPONSE.as_str(),
            &det_vec("sign/msg", 3, 4096),
        )
        .0,
    );
    v.push(
        sign_case(
            "release",
            4,
            labels::RELEASE.as_str(),
            &det_vec("sign/msg", 4, 33),
        )
        .0,
    );
    v.push(sign_case("one-character label", 5, "x", b"m").0);
    v.push(sign_case("255-character label", 6, &"~".repeat(255), b"m").0);

    let msg = det_vec("sign/msg", 0, 200);
    let flip = |b: &[u8], i: usize| {
        let mut b = b.to_vec();
        b[i] ^= 0x01;
        b
    };
    // The DER part starts at 4627: 0x30 len 0x02 len(r) r 0x02 len(s) s.
    let der = &sig[4627..];
    let r_len = usize::from(der[3]);
    let s_pos = 4627 + 4 + r_len;
    let mut non_canonical_len = sig[..4627].to_vec();
    non_canonical_len.extend_from_slice(&[0x30, 0x81, der[1]]);
    non_canonical_len.extend_from_slice(&der[2..]);
    let mut leading_zero_r = sig[..4627].to_vec();
    let r = &der[4..4 + r_len];
    let rest = &der[4 + r_len..];
    if r[0] & 0x80 == 0 {
        leading_zero_r.extend_from_slice(&[0x30, der[1] + 1, 0x02, der[3] + 1, 0x00]);
        leading_zero_r.extend_from_slice(r);
        leading_zero_r.extend_from_slice(rest);
    }
    let mut other_key_seeds = sign_seeds(9);
    other_key_seeds[0] ^= 1;
    let other = SigningKey::from_seed_bytes(&other_key_seeds).unwrap();
    let mut neg = vec![
        sign_negative(
            "high-S twin (r, n - s)",
            &pk,
            commit,
            &msg,
            &high_s_twin(&sig),
        ),
        sign_negative("other label", &pk, chain, &msg, &sig),
        sign_negative(
            "message extended by 0x00",
            &pk,
            commit,
            &[&msg[..], &[0]].concat(),
            &sig,
        ),
        sign_negative("message byte 0 changed", &pk, commit, &flip(&msg, 0), &sig),
        sign_negative("ML-DSA byte 0 changed", &pk, commit, &msg, &flip(&sig, 0)),
        sign_negative(
            "ML-DSA last byte changed",
            &pk,
            commit,
            &msg,
            &flip(&sig, 4626),
        ),
        sign_negative("DER tag changed", &pk, commit, &msg, &flip(&sig, 4627)),
        sign_negative(
            "r changed",
            &pk,
            commit,
            &msg,
            &flip(&sig, 4627 + 4 + r_len - 1),
        ),
        sign_negative("s changed", &pk, commit, &msg, &flip(&sig, sig.len() - 1)),
        sign_negative(
            "s length byte changed",
            &pk,
            commit,
            &msg,
            &flip(&sig, s_pos - 1),
        ),
        sign_negative(
            "trailing byte",
            &pk,
            commit,
            &msg,
            &[&sig[..], &[0]].concat(),
        ),
        sign_negative("truncated by one", &pk, commit, &msg, &sig[..sig.len() - 1]),
        sign_negative("ML-DSA part only", &pk, commit, &msg, &sig[..4627]),
        sign_negative(
            "non-canonical DER length (0x81 form)",
            &pk,
            commit,
            &msg,
            &non_canonical_len,
        ),
        sign_negative("empty signature", &pk, commit, &msg, b""),
        sign_negative(
            "other key",
            other.verifying_key().as_bytes(),
            commit,
            &msg,
            &sig,
        ),
        sign_negative(
            "label with a space",
            &pk,
            "passreach/v1/ commit",
            &msg,
            &sig,
        ),
        sign_negative("empty label", &pk, "", &msg, &sig),
    ];
    if leading_zero_r.len() > 4627 {
        neg.push(sign_negative(
            "r with a superfluous leading zero",
            &pk,
            commit,
            &msg,
            &leading_zero_r,
        ));
    }
    // ECDSA half of another valid signature over another message: both halves
    // must verify for the same message.
    let other_sig = hazmat::sign_with_rnd(
        &SigningKey::from_seed_bytes(&sign_seeds(0)).unwrap(),
        commit.as_bytes(),
        b"other",
        &det_arr("sign/rnd", 50),
    )
    .unwrap();
    let mut mixed = sig[..4627].to_vec();
    mixed.extend_from_slice(&other_sig[4627..]);
    neg.push(sign_negative(
        "ECDSA half from a signature over another message",
        &pk,
        commit,
        &msg,
        &mixed,
    ));
    let mut mixed = other_sig[..4627].to_vec();
    mixed.extend_from_slice(&sig[4627..]);
    neg.push(sign_negative(
        "ML-DSA half from a signature over another message",
        &pk,
        commit,
        &msg,
        &mixed,
    ));

    write_or_check(
        "sign-kat.json",
        &json!({
            "description": "PassReach sign/verify (ADR 0302, spec/protocol.md §3.4): RFC 10073 id-MLDSA87-ECDSA-P384-SHA512, M = label ‖ 0x00 ‖ msg, ctx \"passreach/v1\", hedged with rnd = ML-DSA rnd (32) ‖ RFC 6979 additional data (48), low-S. Each signature is checked against libcrux-ml-dsa and an independent RFC 6979 (crates/pr-crypto/tests/own_kats.rs). Negative vectors must fail with BadSignature.",
            "encoding": "lowercase hex",
            "vectors": v,
            "negative": neg,
        }),
    );
}

// --- Argon2id ------------------------------------------------------------------------

fn argon_case(name: &str, password: &[u8], salt: [u8; 32], params: KdfParams) -> Value {
    let cfg = argon2_oracle::Config {
        variant: argon2_oracle::Variant::Argon2id,
        version: argon2_oracle::Version::Version13,
        mem_cost: params.m_kib(),
        time_cost: params.t(),
        lanes: params.p(),
        secret: &[],
        ad: &[],
        hash_length: 32,
        thread_mode: argon2_oracle::ThreadMode::Sequential,
    };
    let want = argon2_oracle::hash_raw(password, &salt, &cfg).unwrap();
    let got = argon2id(password, &salt, &params).unwrap();
    assert_eq!(&got.as_bytes()[..], &want[..], "{name}");
    json!({
        "name": name, "password": hx(password), "salt": hx(&salt),
        "m_kib": params.m_kib(), "t": params.t(), "p": params.p(), "out": hx(&want),
    })
}

#[test]
fn argon2id_kat() {
    let v = vec![
        argon_case(
            "account default, ASCII password",
            b"correct horse battery staple",
            det_arr("argon/salt", 0),
            KdfParams::DEFAULT,
        ),
        argon_case(
            "account default, NFKC UTF-8 password",
            // Already in NFKC (composed umlauts, no compatibility characters).
            "Pässwörd → ✓ 🔑".as_bytes(),
            det_arr("argon/salt", 1),
            KdfParams::DEFAULT,
        ),
        argon_case(
            "account default, empty password",
            b"",
            det_arr("argon/salt", 2),
            KdfParams::DEFAULT,
        ),
        argon_case(
            "PIN unlock",
            b"493817",
            det_arr("argon/salt", 3),
            KdfParams::PIN,
        ),
        argon_case(
            "PIN unlock, other salt",
            b"493817",
            det_arr("argon/salt", 4),
            KdfParams::PIN,
        ),
        argon_case(
            "128 MiB, t = 4 (inside the schema range)",
            b"a longer passphrase with spaces",
            det_arr("argon/salt", 5),
            KdfParams::new(131_072, 4, 1).unwrap(),
        ),
    ];
    write_or_check(
        "argon2id-kat.json",
        &json!({
            "description": "Argon2id v1.3 at PassReach parameters (ADR 0304, spec/protocol.md §4.1), 32-byte salt and output. Expected values from rust-argon2 (crates/pr-crypto/tests/own_kats.rs).",
            "encoding": "lowercase hex",
            "vectors": v,
        }),
    );
}
