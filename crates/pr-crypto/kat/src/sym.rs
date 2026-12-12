// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! AEAD (the PassReach construction and its inner primitives), HMAC, HKDF.

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce, Tag, XChaCha20Poly1305, XNonce};
use pr_crypto::{Error, SymmetricKey, aead_open, hazmat, hmac_sha512};
use serde_json::Value;
use sha2::Digest;

use crate::files::load;
use crate::{Case, Ctx, arr, ensure, hx, num, same, st, wp_result};

/// One positive AEAD vector with intermediates (also used by `own::aead_kat`).
pub(crate) fn aead_vector_case(v: &Value, t: &mut sha2::Sha256) -> Case {
    let key = arr::<32>(v, "key")?;
    let nonce = arr::<24>(v, "nonce")?;
    let aad = hx(v, "aad")?;
    let pt = hx(v, "plaintext")?;
    let (h_aad, prk, k_enc, commit) = hazmat::aead_intermediates(&key, &nonce, &aad);
    same(&h_aad, &hx(v, "h_aad")?, "h_aad")?;
    same(&prk, &hx(v, "prk")?, "prk")?;
    same(&k_enc, &hx(v, "k_enc")?, "k_enc")?;
    same(&commit, &hx(v, "commit")?, "commit")?;
    let k = SymmetricKey::from_bytes(&key);
    let s = hazmat::aead_seal_with_nonce(&k, &nonce, &aad, &pt).map_err(|e| e.to_string())?;
    t.update(s.commit);
    t.update(&s.ct);
    same(&s.commit, &commit, "sealed commit")?;
    same(&s.ct, &hx(v, "ct")?, "ct")?;
    let opened = aead_open(&k, &aad, &s.commit, &s.nonce, &s.ct).map_err(|e| e.to_string())?;
    same(opened.expose(), &pt, "opened plaintext")
}

/// One negative AEAD vector: must give exactly `Error::Decrypt`.
pub(crate) fn aead_negative_case(v: &Value, t: &mut sha2::Sha256) -> Case {
    ensure(st(v, "expect")? == "Decrypt", "only Decrypt expected")?;
    let k = SymmetricKey::from_bytes(&arr::<32>(v, "key")?);
    let r = aead_open(
        &k,
        &hx(v, "aad")?,
        &hx(v, "commit")?,
        &hx(v, "nonce")?,
        &hx(v, "ct")?,
    );
    t.update([u8::from(r.is_ok())]);
    match r {
        Err(Error::Decrypt) => Ok(()),
        Err(e) => Err(format!("wrong error {e:?}")),
        Ok(_) => Err("opened".into()),
    }
}

/// Spike F-03e vectors: positive with intermediates, negative → Decrypt.
pub(crate) fn f03e_aead(c: &mut Ctx) {
    let file = match load("passreach/f03e-aead.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for v in file["vectors"].as_array().into_iter().flatten() {
        c.case(format!("positive {}", v["name"]), |t| {
            aead_vector_case(v, t)
        });
    }
    for v in file["negative"].as_array().into_iter().flatten() {
        c.case(format!("negative {}", v["name"]), |t| {
            aead_negative_case(v, t)
        });
    }
}

fn wp_aead<A: KeyInit + AeadInOut>(c: &mut Ctx, file: &str) {
    let file = match load(file) {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in file["testGroups"].as_array().into_iter().flatten() {
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let valid = wp_result(tc)? == Some(true);
                let (key, iv, aad, msg, ct, tag) = (
                    hx(tc, "key")?,
                    hx(tc, "iv")?,
                    hx(tc, "aad")?,
                    hx(tc, "msg")?,
                    hx(tc, "ct")?,
                    hx(tc, "tag")?,
                );
                let cipher = A::new_from_slice(&key).map_err(|_| "key size")?;
                let (Ok(nonce), Ok(tagr)) = (
                    <&chacha20poly1305::aead::Nonce<A>>::try_from(iv.as_slice()),
                    <&chacha20poly1305::aead::Tag<A>>::try_from(tag.as_slice()),
                ) else {
                    t.update([0u8]);
                    return ensure(!valid, "valid case with bad nonce or tag size");
                };
                let mut buf = ct.clone();
                let opened = cipher
                    .decrypt_inout_detached(nonce, &aad, buf.as_mut_slice().into(), tagr)
                    .is_ok();
                t.update([u8::from(opened)]);
                if !valid {
                    return ensure(!opened, "invalid case opened");
                }
                ensure(opened, "valid case did not open")?;
                same(&buf, &msg, "msg")?;
                let mut enc = msg.clone();
                let tag2 = cipher
                    .encrypt_inout_detached(nonce, &aad, enc.as_mut_slice().into())
                    .map_err(|_| "encrypt")?;
                same(&enc, &ct, "ct")?;
                same(&tag2, &tag, "tag")
            });
        }
    }
}

/// Wycheproof XChaCha20-Poly1305 (inner AEAD of `aead_seal`).
pub(crate) fn wp_xchacha(c: &mut Ctx) {
    let _: Option<(&XNonce, &Tag)> = None;
    wp_aead::<XChaCha20Poly1305>(c, "wycheproof/xchacha20_poly1305_test.json");
}

/// Wycheproof ChaCha20-Poly1305 (AEAD of `seal_to`).
pub(crate) fn wp_chacha(c: &mut Ctx) {
    let _: Option<&Nonce> = None;
    wp_aead::<ChaCha20Poly1305>(c, "wycheproof/chacha20_poly1305_test.json");
}

/// Wycheproof HMAC-SHA-512 through `pr_crypto::hmac_sha512`.
pub(crate) fn wp_hmac(c: &mut Ctx) {
    let file = match load("wycheproof/hmac_sha512_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in file["testGroups"].as_array().into_iter().flatten() {
        let tag_len = usize::try_from(num(g, "tagSize").unwrap_or(0) / 8).unwrap_or(0);
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let mac = hmac_sha512(&hx(tc, "key")?, &hx(tc, "msg")?);
                let got = mac.get(..tag_len).ok_or("tag size")?;
                t.update(got);
                let ok = got == hx(tc, "tag")?.as_slice();
                ensure(Some(ok) == wp_result(tc)?, "tag comparison")
            });
        }
    }
}

/// Wycheproof HKDF-SHA-512 through `pr_crypto::hazmat::hkdf_raw` (arbitrary info).
pub(crate) fn wp_hkdf(c: &mut Ctx) {
    let file = match load("wycheproof/hkdf_sha512_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in file["testGroups"].as_array().into_iter().flatten() {
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let size = usize::try_from(num(tc, "size")?).map_err(|_| "size")?;
                let mut out = vec![0u8; size];
                let r = hazmat::hkdf_raw(
                    &hx(tc, "ikm")?,
                    &hx(tc, "salt")?,
                    &[&hx(tc, "info")?],
                    &mut out,
                );
                t.update(&out);
                match (wp_result(tc)?, r) {
                    (Some(true), Ok(())) => same(&out, &hx(tc, "okm")?, "okm"),
                    (Some(false), Err(Error::InvalidInput)) => Ok(()),
                    (w, r) => Err(format!("expected {w:?}, got {r:?}")),
                }
            });
        }
    }
}
