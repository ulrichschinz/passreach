// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach's own known-answer vectors (written by
//! `crates/pr-crypto/tests/own_kats.rs`, cross-checked there against the
//! oracles) and the spec vectors that concern this crate (read-only).

use pr_crypto::{
    Error, KdfParams, KemPrivateKey, SealInfo, SealLabel, VerifyingKey, argon2id, open_from, pad,
    unpad,
};
use serde_json::Value;
use sha2::Digest;

use crate::files::load;
use crate::kem::seal_vector_case;
use crate::sig::sign_vector_case;
use crate::sym::{aead_negative_case, aead_vector_case};
use crate::{Case, Ctx, arr, ensure, hx, num, same, st};

/// `aead-kat.json`: positive vectors with intermediates, negative → Decrypt.
pub(crate) fn aead_kat(c: &mut Ctx) {
    let file = match load("passreach/aead-kat.json") {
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

fn seal_label(s: &str) -> Result<SealLabel, String> {
    match s {
        "passreach/v1/seal/rekey" => Ok(SealLabel::Rekey),
        "passreach/v1/seal/vault-key" => Ok(SealLabel::VaultKey),
        other => Err(format!("not a seal label: {other}")),
    }
}

/// A `seal_to` vector with a typed `SealInfo`: the encoding matches, the
/// typed API opens it, and the raw-bytes case passes.
fn typed_seal_case(v: &Value, t: &mut sha2::Sha256) -> Case {
    let sk = KemPrivateKey::from_seed(&arr::<32>(v, "seed")?).map_err(|e| e.to_string())?;
    same(&sk.public_key().key_id(), &hx(v, "key_id")?, "key_id")?;
    let epoch = u32::try_from(num(v, "epoch")?).map_err(|_| "epoch")?;
    let info = SealInfo::new(
        seal_label(st(v, "label")?)?,
        sk.public_key(),
        arr::<16>(v, "scope")?,
        epoch,
    );
    same(&info.encode(), &hx(v, "info")?, "enc(SealInfo)")?;
    seal_vector_case(v, t)?;
    let opened =
        open_from(&sk, &info, &hx(v, "kem_ct")?, &hx(v, "sealed")?).map_err(|e| e.to_string())?;
    same(opened.expose(), &hx(v, "plaintext")?, "typed open")?;
    let other = SealInfo::new(
        info.label(),
        sk.public_key(),
        *info.scope(),
        epoch.wrapping_add(1),
    );
    ensure(
        open_from(&sk, &other, &hx(v, "kem_ct")?, &hx(v, "sealed")?).is_err(),
        "opened under another SealInfo",
    )
}

/// `seal-to-kat.json`.
pub(crate) fn seal_to_kat(c: &mut Ctx) {
    let file = match load("passreach/seal-to-kat.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for v in file["vectors"].as_array().into_iter().flatten() {
        c.case(format!("{}", v["name"]), |t| typed_seal_case(v, t));
    }
}

/// `sign-kat.json`: positive vectors, and negative ones that must give
/// exactly `BadSignature`.
pub(crate) fn sign_kat(c: &mut Ctx) {
    let file = match load("passreach/sign-kat.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for v in file["vectors"].as_array().into_iter().flatten() {
        c.case(format!("{}", v["name"]), |t| sign_vector_case(v, t));
    }
    for v in file["negative"].as_array().into_iter().flatten() {
        c.case(format!("negative {}", v["name"]), |t| {
            ensure(
                st(v, "expect")? == "BadSignature",
                "only BadSignature expected",
            )?;
            let vk = VerifyingKey::from_bytes(&hx(v, "public_key")?).map_err(|e| e.to_string())?;
            let r = pr_crypto::hazmat::verify_label_bytes(
                &vk,
                st(v, "label")?.as_bytes(),
                &hx(v, "msg")?,
                &hx(v, "sig")?,
            );
            t.update([u8::from(r.is_ok())]);
            match r {
                Err(Error::BadSignature) => Ok(()),
                Err(e) => Err(format!("wrong error {e:?}")),
                Ok(()) => Err("accepted".into()),
            }
        });
    }
}

/// `argon2id-kat.json`: the production function at PassReach parameters.
pub(crate) fn argon2id_kat(c: &mut Ctx) {
    let file = match load("passreach/argon2id-kat.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for v in file["vectors"].as_array().into_iter().flatten() {
        c.case(format!("{}", v["name"]), |t| {
            let p32 = |k: &str| -> Result<u32, String> {
                u32::try_from(num(v, k)?).map_err(|_| k.to_owned())
            };
            let params =
                KdfParams::new(p32("m_kib")?, p32("t")?, p32("p")?).map_err(|e| e.to_string())?;
            let out = argon2id(&hx(v, "password")?, &arr::<32>(v, "salt")?, &params)
                .map_err(|e| e.to_string())?;
            t.update(out.as_bytes());
            same(out.as_bytes(), &hx(v, "out")?, "argon_out")
        });
    }
}

/// `spec/vectors/text/PaddedPlaintext.json` (protocol §3.7, read-only).
pub(crate) fn spec_padding(c: &mut Ctx) {
    let file = match load("spec/text/PaddedPlaintext.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for v in file["vectors"].as_array().into_iter().flatten() {
        c.case(format!("{}", v["id"]), |t| {
            let buf = hx(v, "hex")?;
            let r = unpad(&buf);
            t.update([u8::from(r.is_ok())]);
            match (v["valid"].as_bool(), r) {
                (Some(true), Ok(content)) => {
                    let again = pad(content.expose()).map_err(|e| e.to_string())?;
                    same(again.expose(), &buf, "pad(unpad(x))")
                }
                (Some(false), Err(_)) => Ok(()),
                (w, r) => Err(format!("expected valid={w:?}, unpad ok={}", r.is_ok())),
            }
        });
    }
}

/// `spec/vectors/common/SealInfo.json` (read-only): every valid vector is
/// decoded field by field and re-encoded by [`SealInfo::encode`].
pub(crate) fn spec_seal_info(c: &mut Ctx) {
    let file = match load("spec/common/SealInfo.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for v in file["vectors"].as_array().into_iter().flatten() {
        if v["valid"].as_bool() != Some(true) {
            continue;
        }
        c.case(format!("{}", v["id"]), |t| {
            let cbor = hx(v, "cbor")?;
            let info = parse_seal_info(&cbor).ok_or("not a SealInfo of the expected shape")?;
            let enc = info.encode();
            t.update(&enc);
            same(&enc, &cbor, "SealInfo::encode")
        });
    }
}

/// Minimal reader for the valid `SealInfo` shape:
/// `86 00 69 "seal-info" 7x label 58 20 hash32 50 scope16 epoch`.
fn parse_seal_info(b: &[u8]) -> Option<SealInfo> {
    let rest = b.strip_prefix(b"\x86\x00\x69seal-info")?;
    let (&head, rest) = rest.split_first()?;
    let n = usize::from(head.checked_sub(0x60)?);
    let label = core::str::from_utf8(rest.get(..n)?).ok()?;
    let rest = rest.get(n..)?.strip_prefix(&[0x58, 0x20])?;
    let (hash, rest) = rest.split_first_chunk::<32>()?;
    let (scope, rest) = rest.strip_prefix(&[0x50])?.split_first_chunk::<16>()?;
    let epoch = match rest {
        [x] if *x < 24 => u32::from(*x),
        [0x18, x] => u32::from(*x),
        [0x19, a, b] => u32::from(u16::from_be_bytes([*a, *b])),
        [0x1a, a, b, c, d] => u32::from_be_bytes([*a, *b, *c, *d]),
        _ => return None,
    };
    let label = match label {
        "passreach/v1/seal/rekey" => SealLabel::Rekey,
        "passreach/v1/seal/vault-key" => SealLabel::VaultKey,
        _ => return None,
    };
    Some(SealInfo::from_key_hash(label, *hash, *scope, epoch))
}
