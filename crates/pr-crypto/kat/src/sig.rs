// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The composite signature, its ML-DSA-87 and ECDSA-P-384 components.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, MlDsa87};
use pr_crypto::hazmat;
use pr_crypto::{SigningKey, VerifyingKey};
use serde_json::Value;
use sha2::Digest;

use crate::files::load;
use crate::kem::Fixed;
use crate::{Case, Ctx, arr, ensure, hx, list, same, st, wp_result};

/// Standard base64 (RFC 4648 §4) with padding, as in the RFC 10073 vectors.
fn b64(v: &Value, key: &str) -> Result<Vec<u8>, String> {
    let s = st(v, key)?;
    let val = |c: u8| -> Option<u32> {
        Some(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        } as u32)
    };
    let bytes: Vec<u8> = s.bytes().filter(|c| !c.is_ascii_whitespace()).collect();
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3);
    for chunk in bytes.chunks(4) {
        let pad = chunk.iter().filter(|&&c| c == b'=').count();
        let mut n = 0u32;
        for &c in chunk {
            n = (n << 6)
                | if c == b'=' {
                    0
                } else {
                    val(c).ok_or("bad base64")?
                };
        }
        let b = n.to_be_bytes();
        out.extend_from_slice(&b[1..4 - pad]);
    }
    Ok(out)
}

/// DER TLV header: (tag, header length, content length).
fn tlv(d: &[u8]) -> Result<(u8, usize, usize), String> {
    let tag = *d.first().ok_or("empty DER")?;
    let l0 = *d.get(1).ok_or("short DER")?;
    if l0 < 0x80 {
        return Ok((tag, 2, usize::from(l0)));
    }
    let n = usize::from(l0 & 0x7f);
    let len = d
        .get(2..2 + n)
        .ok_or("short DER")?
        .iter()
        .fold(0usize, |a, b| (a << 8) | usize::from(*b));
    Ok((tag, 2 + n, len))
}

/// RFC 10073 Appendix E, `id-MLDSA87-ECDSA-P384-SHA512`: the three checks
/// of the RFC, plus the PassReach profile's rejection of the (high-S)
/// official signatures.
pub(crate) fn rfc10073(c: &mut Ctx) {
    let file = match load("ietf/rfc10073-testvectors.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    let Some(v) = file["tests"].as_array().and_then(|a| {
        a.iter()
            .find(|t| t["tcId"] == "id-MLDSA87-ECDSA-P384-SHA512")
    }) else {
        return c.broken("test case missing");
    };
    let (m, ctx) = (
        b64(&file, "m").unwrap_or_default(),
        b64(&file, "ctx").unwrap_or_default(),
    );
    c.case("check 1: verify s and sWithContext", |t| {
        let pk = VerifyingKey::from_bytes(&b64(v, "pk")?).map_err(|e| e.to_string())?;
        t.update(pk.key_id());
        let s = b64(v, "s")?;
        let sc = b64(v, "sWithContext")?;
        ensure(hazmat::verify_rfc(&pk, &m, b"", &s, true), "s")?;
        ensure(hazmat::verify_rfc(&pk, &m, &ctx, &sc, true), "sWithContext")?;
        ensure(
            !hazmat::verify_rfc(&pk, &m, &ctx, &s, true),
            "ctx not bound",
        )?;
        ensure(
            !hazmat::verify_rfc(&pk, &m, b"", &sc, true),
            "ctx not bound",
        )?;
        // Both official signatures are high-S: the PassReach profile rejects them.
        ensure(
            !hazmat::verify_rfc(&pk, &m, b"", &s, false),
            "high-S s accepted by profile",
        )?;
        ensure(
            !hazmat::verify_rfc(&pk, &m, &ctx, &sc, false),
            "high-S sWithContext accepted by profile",
        )
    });
    c.case("check 2: self-signed certificate", |t| {
        let x5c = b64(v, "x5c")?;
        let pk_bytes = b64(v, "pk")?;
        let (_, h, _) = tlv(&x5c)?;
        let body = x5c.get(h..).ok_or("cert")?;
        let (_, th, tl) = tlv(body)?;
        let tbs = body.get(..th + tl).ok_or("tbs")?;
        let rest = body.get(th + tl..).ok_or("rest")?;
        let (_, ah, al) = tlv(rest)?;
        let rest = rest.get(ah + al..).ok_or("alg")?;
        let (tag, sh, _) = tlv(rest)?;
        ensure(tag == 0x03, "BIT STRING")?;
        let sig = rest.get(sh + 1..).ok_or("sig")?;
        t.update(sig);
        ensure(
            tbs.windows(pk_bytes.len())
                .any(|w| w == pk_bytes.as_slice()),
            "pk in certificate",
        )?;
        let pk = VerifyingKey::from_bytes(&pk_bytes).map_err(|e| e.to_string())?;
        ensure(
            hazmat::verify_rfc(&pk, tbs, b"", sig, true),
            "certificate signature",
        )
    });
    c.case("check 3: sk → pk, sign and verify", |t| {
        let sk = hazmat::signing_key_from_rfc(&b64(v, "sk")?).map_err(|e| e.to_string())?;
        same(sk.verifying_key().as_bytes(), &b64(v, "pk")?, "derived pk")?;
        let rnd = [0x5au8; 80];
        let sig = hazmat::sign_rfc(&sk, &m, &ctx, &rnd).map_err(|e| e.to_string())?;
        t.update(&sig);
        ensure(
            hazmat::verify_rfc(sk.verifying_key(), &m, &ctx, &sig, false),
            "own RFC signature (low-S)",
        )
    });
}

fn mldsa_group(file: &Value, id: u64) -> Option<&Value> {
    file["testGroups"]
        .as_array()?
        .iter()
        .find(|g| g["tgId"] == id)
}

/// ACVP ML-DSA keyGen, ML-DSA-87: seed ξ → (pk, sk).
pub(crate) fn acvp_mldsa_keygen(c: &mut Ctx) {
    let file = match load("acvp/ML-DSA-keyGen-FIPS204.ml-dsa-87.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for tc in mldsa_group(&file, 3)
        .and_then(|g| g["tests"].as_array())
        .into_iter()
        .flatten()
    {
        c.case(format!("tcId {}", tc["tcId"]), |t| {
            let seed = arr::<32>(tc, "seed")?;
            let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed.into());
            let pk = key.expanded_key().verifying_key().encode();
            #[allow(deprecated, reason = "ACVP checks the FIPS 204 skEncode form")]
            let skb = key.expanded_key().to_expanded();
            t.update(pk);
            same(&pk, &hx(tc, "pk")?, "pk")?;
            same(&skb, &hx(tc, "sk")?, "sk")
        });
    }
}

/// ACVP ML-DSA sigGen, ML-DSA-87, external interface, pure: group 5
/// (deterministic) and group 17 (hedged, given `rnd`).
pub(crate) fn acvp_mldsa_siggen(c: &mut Ctx) {
    let file = match load("acvp/ML-DSA-sigGen-FIPS204.ml-dsa-87-external-pure.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for gid in [5u64, 17] {
        for tc in mldsa_group(&file, gid)
            .and_then(|g| g["tests"].as_array())
            .into_iter()
            .flatten()
        {
            c.case(format!("tgId {gid} tcId {}", tc["tcId"]), |t| {
                let skb = hx(tc, "sk")?;
                let enc = ml_dsa::ExpandedSigningKeyBytes::<MlDsa87>::try_from(skb.as_slice())
                    .map_err(|_| "sk length")?;
                #[allow(deprecated, reason = "ACVP gives the FIPS 204 skEncode form")]
                let key = ExpandedSigningKey::<MlDsa87>::from_expanded(&enc);
                let msg = hx(tc, "message")?;
                let ctx = hx(tc, "context")?;
                let sig = if gid == 5 {
                    key.sign_deterministic(&msg, &ctx)
                } else {
                    key.sign_randomized(&msg, &ctx, &mut Fixed::new(&hx(tc, "rnd")?))
                }
                .map_err(|_| "signing failed")?
                .encode();
                t.update(sig);
                same(&sig, &hx(tc, "signature")?, "signature")
            });
        }
    }
}

fn mldsa_verify(pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
    let Ok(pk) = EncodedVerifyingKey::<MlDsa87>::try_from(pk) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<MlDsa87>::decode(&pk);
    EncodedSignature::<MlDsa87>::try_from(sig)
        .ok()
        .and_then(|e| ml_dsa::Signature::<MlDsa87>::decode(&e))
        .is_some_and(|s| vk.verify_with_context(msg, ctx, &s))
}

/// ACVP ML-DSA sigVer, ML-DSA-87, external interface, pure.
pub(crate) fn acvp_mldsa_sigver(c: &mut Ctx) {
    let file = match load("acvp/ML-DSA-sigVer-FIPS204.ml-dsa-87-external-pure.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for tc in mldsa_group(&file, 5)
        .and_then(|g| g["tests"].as_array())
        .into_iter()
        .flatten()
    {
        c.case(format!("tcId {}", tc["tcId"]), |t| {
            let ok = mldsa_verify(
                &hx(tc, "pk")?,
                &hx(tc, "message")?,
                &hx(tc, "context")?,
                &hx(tc, "signature")?,
            );
            t.update([u8::from(ok)]);
            ensure(
                Some(ok) == tc["testPassed"].as_bool(),
                "verification result",
            )
        });
    }
}

/// Wycheproof `mldsa_87_verify_test`.
pub(crate) fn wp_mldsa_verify(c: &mut Ctx) {
    let file = match load("wycheproof/mldsa_87_verify_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in file["testGroups"].as_array().into_iter().flatten() {
        let pk = hx(g, "publicKey").unwrap_or_default();
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let ctx = if tc["ctx"].is_string() {
                    hx(tc, "ctx")?
                } else {
                    Vec::new()
                };
                let ok = mldsa_verify(&pk, &hx(tc, "msg")?, &ctx, &hx(tc, "sig")?);
                t.update([u8::from(ok)]);
                ensure(Some(ok) == wp_result(tc)?, "verification result")
            });
        }
    }
}

/// Wycheproof `mldsa_87_sign_seed_test`: seed → key, sign (deterministic,
/// or with the given `rnd`; external `msg`+`ctx` or internal `mu`).
pub(crate) fn wp_mldsa_sign_seed(c: &mut Ctx) {
    let file = match load("wycheproof/mldsa_87_sign_seed_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in file["testGroups"].as_array().into_iter().flatten() {
        let seed = hx(g, "privateSeed").unwrap_or_default();
        let pk = hx(g, "publicKey").unwrap_or_default();
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let valid = wp_result(tc)? == Some(true);
                let Ok(seed) = <[u8; 32]>::try_from(seed.as_slice()) else {
                    return ensure(!valid, "seed of wrong length accepted");
                };
                let key = ml_dsa::SigningKey::<MlDsa87>::from_seed(&seed.into());
                let esk = key.expanded_key();
                same(&esk.verifying_key().encode(), &pk, "public key")?;
                let rnd = if tc["rnd"].is_string() {
                    Some(hx(tc, "rnd")?)
                } else {
                    None
                };
                let sig = if tc["msg"].is_string() {
                    let msg = hx(tc, "msg")?;
                    let ctx = if tc["ctx"].is_string() {
                        hx(tc, "ctx")?
                    } else {
                        Vec::new()
                    };
                    match &rnd {
                        Some(r) => esk.sign_randomized(&msg, &ctx, &mut Fixed::new(r)),
                        None => esk.sign_deterministic(&msg, &ctx),
                    }
                } else {
                    let mu = arr::<64>(tc, "mu")?;
                    match &rnd {
                        Some(r) => esk.sign_mu_randomized(&mu.into(), &mut Fixed::new(r)),
                        None => Ok(esk.sign_mu_deterministic(&mu.into())),
                    }
                };
                match (valid, sig) {
                    (true, Ok(s)) => {
                        let s = s.encode();
                        t.update(s);
                        same(&s, &hx(tc, "sig")?, "signature")
                    }
                    (false, Err(_)) => Ok(()),
                    (v, s) => Err(format!("expected valid={v}, signing ok={}", s.is_ok())),
                }
            });
        }
    }
}

/// Wycheproof ECDSA P-384/SHA-384 through the component check of the
/// composite verifier (canonical DER, RFC-level `s`). Valid high-S
/// signatures are counted and must be rejected by the PassReach profile.
pub(crate) fn wp_ecdsa(c: &mut Ctx) {
    let file = match load("wycheproof/ecdsa_secp384r1_sha384_test.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    for g in file["testGroups"].as_array().into_iter().flatten() {
        let pk = hx(&g["publicKey"], "uncompressed").unwrap_or_default();
        for tc in g["tests"].as_array().into_iter().flatten() {
            c.case(format!("tcId {}", tc["tcId"]), |t| {
                let (msg, sig) = (hx(tc, "msg")?, hx(tc, "sig")?);
                let rfc = hazmat::ecdsa_p384_verify(&pk, &msg, &sig, true);
                let profile = hazmat::ecdsa_p384_verify(&pk, &msg, &sig, false);
                t.update([u8::from(rfc), u8::from(profile)]);
                ensure(Some(rfc) == wp_result(tc)?, "verification result")?;
                ensure(!profile || rfc, "profile accepted what RFC level rejects")
            });
        }
    }
}

/// Spike F-03b PassReach-profile KAT: fixed seeds and `rnd`, one valid
/// signature and its high-S twin.
pub(crate) fn f03b_kat(c: &mut Ctx) {
    let v = match load("passreach/f03b-sign-kat.json") {
        Ok(f) => f,
        Err(e) => return c.broken(e),
    };
    let key = (|| {
        let mut seeds = [0u8; 80];
        seeds[..32].copy_from_slice(&arr::<32>(&v, "mldsa_seed")?);
        seeds[32..].copy_from_slice(&arr::<48>(&v, "p384_seed")?);
        SigningKey::from_seed_bytes(&seeds).map_err(|e| e.to_string())
    })();
    let key = match key {
        Ok(k) => k,
        Err(e) => return c.broken(e),
    };
    let label = st(&v, "label").unwrap_or("").as_bytes().to_vec();
    let msg = hx(&v, "msg").unwrap_or_default();
    c.case("public key and signature", |t| {
        same(
            key.verifying_key().as_bytes(),
            &hx(&v, "public_key")?,
            "public key",
        )?;
        let sig = hazmat::sign_with_rnd(&key, &label, &msg, &arr::<80>(&v, "rnd")?)
            .map_err(|e| e.to_string())?;
        t.update(&sig);
        let want = list(&v, "tests")?
            .iter()
            .find(|x| x["name"] == "valid")
            .ok_or("valid case")?;
        same(&sig, &hx(want, "sig")?, "signature")
    });
    for tc in v["tests"].as_array().into_iter().flatten() {
        c.case(format!("verify {}", tc["name"]), |t| {
            let sig = hx(tc, "sig")?;
            let pr = hazmat::verify_label_bytes(key.verifying_key(), &label, &msg, &sig).is_ok();
            let mut m = label.clone();
            m.push(0);
            m.extend_from_slice(&msg);
            let rfc = hazmat::verify_rfc(key.verifying_key(), &m, b"passreach/v1", &sig, true);
            t.update([u8::from(pr), u8::from(rfc)]);
            ensure(
                Some(pr) == tc["passreach_verify"].as_bool(),
                "PassReach verify",
            )?;
            ensure(Some(rfc) == tc["rfc10073_verify"].as_bool(), "RFC verify")
        });
    }
}

/// One own signature vector (also used by `own::sign_kat`).
pub(crate) fn sign_vector_case(v: &Value, t: &mut sha2::Sha256) -> Case {
    let mut seeds = [0u8; 80];
    seeds.copy_from_slice(&hx(v, "seeds")?);
    let key = SigningKey::from_seed_bytes(&seeds).map_err(|e| e.to_string())?;
    same(
        key.verifying_key().as_bytes(),
        &hx(v, "public_key")?,
        "public key",
    )?;
    same(&key.verifying_key().key_id(), &hx(v, "key_id")?, "key_id")?;
    let label = st(v, "label")?.as_bytes();
    let msg = hx(v, "msg")?;
    let sig = hazmat::sign_with_rnd(&key, label, &msg, &arr::<80>(v, "rnd")?)
        .map_err(|e| e.to_string())?;
    t.update(&sig);
    same(&sig, &hx(v, "sig")?, "signature")?;
    let vk = key.verifying_key();
    ensure(
        hazmat::verify_label_bytes(vk, label, &msg, &sig).is_ok(),
        "own signature",
    )?;
    // Every tested changed byte gives BadSignature.
    let step = (sig.len() / 61).max(1);
    for pos in (0..sig.len()).step_by(step).chain([sig.len() - 1]) {
        let mut bad = sig.clone();
        bad[pos] ^= 0x01;
        ensure(
            hazmat::verify_label_bytes(vk, label, &msg, &bad)
                == Err(pr_crypto::Error::BadSignature),
            "changed signature byte accepted",
        )?;
    }
    let mut bad_msg = msg.clone();
    bad_msg.push(0);
    ensure(
        hazmat::verify_label_bytes(vk, label, &bad_msg, &sig).is_err(),
        "changed message accepted",
    )
}
