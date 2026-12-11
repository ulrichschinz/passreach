//! Official RFC 10073 Appendix E test vectors for id-MLDSA87-ECDSA-P384-SHA512
//! (file `vectors/rfc10073-testvectors.json`, see `vectors/README.md`).
//!
//! The RFC lists three checks an implementation should perform; all three are
//! done here, plus the pure id-ML-DSA-87 vector for the component crates.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use f03b_composite_sig::{
    Error, LABEL, MLDSA_PK_LEN, MLDSA_SIG_LEN, PREFIX, PUBLIC_KEY_LEN, SIGNATURE_MAX_LEN, SPolicy,
    SigningKey, VerifyingKey, message_representative, prehash,
};
use getrandom::SysRng;
use serde_json::Value;

const TC: &str = "id-MLDSA87-ECDSA-P384-SHA512";

struct Vector {
    m: Vec<u8>,
    ctx: Vec<u8>,
    pk: Vec<u8>,
    x5c: Vec<u8>,
    sk: Vec<u8>,
    s: Vec<u8>,
    s_with_context: Vec<u8>,
}

fn b64(v: &Value, key: &str) -> Vec<u8> {
    B64.decode(v[key].as_str().unwrap()).unwrap()
}

fn load(tc_id: &str) -> Vector {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/vectors/rfc10073-testvectors.json"
    );
    let root: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    let t = root["tests"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["tcId"] == tc_id)
        .unwrap();
    Vector {
        m: b64(&root, "m"),
        ctx: b64(&root, "ctx"),
        pk: b64(t, "pk"),
        x5c: b64(t, "x5c"),
        sk: b64(t, "sk"),
        s: b64(t, "s"),
        s_with_context: b64(t, "sWithContext"),
    }
}

/// Minimal DER reader: returns (tag, header length, content length).
fn tlv(d: &[u8]) -> (u8, usize, usize) {
    let tag = d[0];
    if d[1] < 0x80 {
        (tag, 2, d[1] as usize)
    } else {
        let n = (d[1] & 0x7f) as usize;
        let len = d[2..2 + n]
            .iter()
            .fold(0usize, |a, b| (a << 8) | *b as usize);
        (tag, 2 + n, len)
    }
}

#[test]
fn inputs_are_as_the_rfc_describes() {
    let v = load(TC);
    assert_eq!(v.m, b"The quick brown fox jumps over the lazy dog.");
    assert_eq!(
        v.ctx,
        b"The lethargic, colorless dog sat beneath the energetic, stationary fox."
    );
    assert_eq!(v.pk.len(), PUBLIC_KEY_LEN);
    assert_eq!(v.sk.len(), 96);
    assert!(v.s.len() > MLDSA_SIG_LEN && v.s.len() <= SIGNATURE_MAX_LEN);
    assert!(v.s_with_context.len() > MLDSA_SIG_LEN && v.s_with_context.len() <= SIGNATURE_MAX_LEN);
}

/// RFC check 1: load `pk` and verify `s` over `m` (and `sWithContext` with `ctx`).
#[test]
fn rfc_check_1_verify_s_and_s_with_context() {
    let v = load(TC);
    let vk = VerifyingKey::from_bytes(&v.pk).unwrap();
    vk.verify_rfc(&[&v.m], b"", &v.s, SPolicy::Any).unwrap();
    vk.verify_rfc(&[&v.m], &v.ctx, &v.s_with_context, SPolicy::Any)
        .unwrap();

    // The message may be fed in pieces.
    vk.verify_rfc(&[&v.m[..7], &v.m[7..]], b"", &v.s, SPolicy::Any)
        .unwrap();

    // ctx is bound: swapping the two signatures must fail.
    assert_eq!(
        vk.verify_rfc(&[&v.m], &v.ctx, &v.s, SPolicy::Any),
        Err(Error::InvalidSignature)
    );
    assert_eq!(
        vk.verify_rfc(&[&v.m], b"", &v.s_with_context, SPolicy::Any),
        Err(Error::InvalidSignature)
    );
    // Message is bound.
    assert_eq!(
        vk.verify_rfc(&[&v.m, b"!"], b"", &v.s, SPolicy::Any),
        Err(Error::InvalidSignature)
    );

    // Informational: does the reference signer happen to emit low s?
    for (name, ctx, s) in [
        ("s", &b""[..], &v.s),
        ("sWithContext", &v.ctx[..], &v.s_with_context),
    ] {
        let low = vk.verify_rfc(&[&v.m], ctx, s, SPolicy::LowOnly).is_ok();
        println!(
            "official {name}: len {} bytes, ECDSA s is {}",
            s.len(),
            if low { "low" } else { "HIGH" }
        );
    }
}

/// RFC check 2: validate the self-signed certificate `x5c`.
/// `Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue BIT STRING }`;
/// the composite signature is computed over the DER of `tbsCertificate` with empty ctx.
#[test]
fn rfc_check_2_self_signed_certificate() {
    let v = load(TC);
    let (tag, h, len) = tlv(&v.x5c);
    assert_eq!(tag, 0x30);
    assert_eq!(h + len, v.x5c.len());
    let body = &v.x5c[h..];

    let (tag, th, tl) = tlv(body);
    assert_eq!(tag, 0x30);
    let tbs = &body[..th + tl];
    let rest = &body[th + tl..];

    let (tag, ah, al) = tlv(rest);
    assert_eq!(tag, 0x30);
    let alg = &rest[..ah + al];
    // AlgorithmIdentifier { OID 1.3.6.1.5.5.7.6.49 }, parameters absent.
    assert_eq!(
        alg,
        [
            0x30, 0x0a, 0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x06, 49
        ]
    );
    let rest = &rest[ah + al..];

    let (tag, sh, sl) = tlv(rest);
    assert_eq!(tag, 0x03);
    assert_eq!(sh + sl, rest.len());
    assert_eq!(rest[sh], 0, "BIT STRING must have no unused bits");
    let sig = &rest[sh + 1..];

    // The certificate carries exactly the vector's public key.
    assert!(tbs.windows(v.pk.len()).any(|w| w == v.pk.as_slice()));

    let vk = VerifyingKey::from_bytes(&v.pk).unwrap();
    vk.verify_rfc(&[tbs], b"", sig, SPolicy::Any).unwrap();

    let mut bad = tbs.to_vec();
    bad[20] ^= 1;
    assert_eq!(
        vk.verify_rfc(&[&bad], b"", sig, SPolicy::Any),
        Err(Error::InvalidSignature)
    );
}

/// RFC check 3: load `sk`, produce new signatures, verify them with `pk`.
#[test]
fn rfc_check_3_sign_with_sk_verify_with_pk() {
    let v = load(TC);
    let sk = SigningKey::from_rfc_private_key(&v.sk).unwrap();
    // Key generation from the seed reproduces the official public key exactly.
    assert_eq!(sk.verifying_key().as_bytes().as_slice(), v.pk.as_slice());

    let vk = VerifyingKey::from_bytes(&v.pk).unwrap();
    for ctx in [&b""[..], &v.ctx[..]] {
        let sig = sk.sign_rfc(&[&v.m], ctx, &mut SysRng).unwrap();
        vk.verify_rfc(&[&v.m], ctx, &sig, SPolicy::Any).unwrap();
        vk.verify_rfc(&[&v.m], ctx, &sig, SPolicy::LowOnly).unwrap();
    }

    // Same key through the PassReach seed interface.
    let sk2 = SigningKey::from_seeds(
        v.sk[..32].try_into().unwrap(),
        v.sk[39..87].try_into().unwrap(),
    )
    .unwrap();
    assert_eq!(sk2.verifying_key().as_bytes().as_slice(), v.pk.as_slice());
}

/// The component signatures inside the official composite signature verify with
/// the component crates directly, over M' — and with libcrux as a second
/// ML-DSA implementation.
#[test]
fn official_signature_components_verify_separately() {
    use p384::ecdsa::signature::Verifier;
    let v = load(TC);
    let m_prime = message_representative(b"", &prehash(&[&v.m])).unwrap();
    assert!(m_prime.starts_with(PREFIX));
    assert_eq!(&m_prime[32..65], LABEL);
    assert_eq!(m_prime.len(), 32 + 33 + 1 + 64);

    let (mldsa_pk, ec_pk) = v.pk.split_at(MLDSA_PK_LEN);
    let (mldsa_sig, ec_sig) = v.s.split_at(MLDSA_SIG_LEN);

    // RustCrypto ml-dsa
    let vk = ml_dsa::VerifyingKey::<ml_dsa::MlDsa87>::decode(&mldsa_pk.try_into().unwrap());
    let sig = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(mldsa_sig).unwrap();
    assert!(vk.verify_with_context(&m_prime, LABEL, &sig));
    // not valid as a stand-alone ML-DSA signature with empty context
    assert!(!vk.verify_with_context(&m_prime, b"", &sig));

    // libcrux-ml-dsa (oracle)
    let lvk = libcrux_ml_dsa::ml_dsa_87::MLDSA87VerificationKey::new(mldsa_pk.try_into().unwrap());
    let lsig = libcrux_ml_dsa::ml_dsa_87::MLDSA87Signature::new(mldsa_sig.try_into().unwrap());
    libcrux_ml_dsa::ml_dsa_87::verify(&lvk, &m_prime, LABEL, &lsig).unwrap();

    // ECDSA P-384 with SHA-384 over M'
    let evk = p384::ecdsa::VerifyingKey::from_sec1_bytes(ec_pk).unwrap();
    let esig = p384::ecdsa::Signature::from_der(ec_sig).unwrap();
    evk.verify(&m_prime, &esig).unwrap();
}

/// Appendix E also carries a pure id-ML-DSA-87 vector "for debugging".
#[test]
fn pure_ml_dsa_87_vector() {
    let v = load("id-ML-DSA-87");
    assert_eq!(v.pk.len(), 2592);
    assert_eq!(v.sk.len(), 32);
    assert_eq!(v.s.len(), 4627);

    let sk = ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa87>::from_seed(
        &<[u8; 32]>::try_from(&v.sk[..]).unwrap().into(),
    );
    let vk = sk.verifying_key();
    assert_eq!(vk.encode().as_slice(), v.pk.as_slice());
    for (ctx, s) in [(&b""[..], &v.s), (&v.ctx[..], &v.s_with_context)] {
        let sig = ml_dsa::Signature::<ml_dsa::MlDsa87>::try_from(&s[..]).unwrap();
        assert!(vk.verify_with_context(&v.m, ctx, &sig));
        let lvk =
            libcrux_ml_dsa::ml_dsa_87::MLDSA87VerificationKey::new(v.pk[..].try_into().unwrap());
        let lsig = libcrux_ml_dsa::ml_dsa_87::MLDSA87Signature::new(s[..].try_into().unwrap());
        libcrux_ml_dsa::ml_dsa_87::verify(&lvk, &v.m, ctx, &lsig).unwrap();
    }
    let kp = libcrux_ml_dsa::ml_dsa_87::generate_key_pair(v.sk[..].try_into().unwrap());
    assert_eq!(kp.verification_key.as_ref().as_slice(), v.pk.as_slice());
}
