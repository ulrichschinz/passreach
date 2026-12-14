// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! C-11: the passkey authenticator against a minimal test relying party that
//! checks what a WebAuthn RP checks (WebAuthn L3 §7.1 and §7.2): rpIdHash,
//! flags, counter, attested credential data, COSE key and the signature.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "test helpers: a failed expectation is a test failure"
)]

use pr_crypto::webauthn::{es256_verify, sha256};
use pr_format::{ItemBody, SecretString};
use pr_vault::passkey::{self, COSE_EDDSA, Confirmation, CreateRequest, PasskeyError};

const RP: &str = "example.com";
const USER: &[u8] = &[7u8; 16];

fn req<'a>(cdh: &'a [u8; 32], algs: &'a [i64], exclude: &'a [&'a [u8]]) -> CreateRequest<'a> {
    CreateRequest {
        rp_id: RP,
        user_handle: USER,
        user_name: "uli@example.com",
        display_name: Some("Uli"),
        client_data_hash: cdh,
        algorithms: algs,
        exclude_credentials: exclude,
    }
}

/// RP side of registration: returns (credential id, SEC1 public key).
fn rp_register(att: &[u8], expected_rp: &str) -> (Vec<u8>, Vec<u8>) {
    // CTAP2 canonical CBOR: shorter keys first, definite lengths. The
    // PassReach profile forbids text keys, so the exact bytes are checked.
    let prefix = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData";
    assert!(att.starts_with(prefix), "fmt none, empty attStmt");
    let rest = &att[prefix.len()..];
    let (len, hdr) = match rest[0] {
        0x58 => (usize::from(rest[1]), 2),
        0x59 => (usize::from(u16::from_be_bytes([rest[1], rest[2]])), 3),
        b => panic!("unexpected authData header {b:#x}"),
    };
    let ad = &rest[hdr..];
    assert_eq!(ad.len(), len, "nothing after authData");
    assert_eq!(&ad[..32], &sha256(expected_rp.as_bytes()), "rpIdHash");
    let flags = ad[32];
    assert_eq!(flags & 0x01, 0x01, "UP");
    assert_eq!(flags & 0x04, 0x04, "UV");
    assert_eq!(flags & 0x40, 0x40, "AT");
    assert_eq!(flags & 0x18, 0x18, "BE and BS");
    assert_eq!(flags & 0x80, 0, "no extensions");
    assert_eq!(&ad[33..37], &[0, 0, 0, 0], "signCount 0");
    assert_eq!(&ad[37..53], &[0u8; 16], "AAGUID");
    let id_len = usize::from(u16::from_be_bytes([ad[53], ad[54]]));
    let cred_id = ad[55..55 + id_len].to_vec();
    let cose = &ad[55 + id_len..];
    // COSE_Key {1: 2, 3: -7, -1: 1, -2: x, -3: y} in CTAP2 canonical order.
    assert_eq!(cose.len(), 77);
    assert_eq!(
        &cose[..10],
        &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]
    );
    assert_eq!(&cose[42..45], &[0x22, 0x58, 0x20]);
    let mut sec1 = vec![0x04];
    sec1.extend_from_slice(&cose[10..42]);
    sec1.extend_from_slice(&cose[45..77]);
    (cred_id, sec1)
}

#[test]
fn register_then_authenticate() {
    let cdh =
        sha256(br#"{"type":"webauthn.create","challenge":"AAAA","origin":"https://example.com"}"#);
    let created = passkey::create(
        &req(&cdh, &[-7, -257], &[]),
        &[],
        Confirmation::verified(),
        1_700_000_000,
    )
    .unwrap();
    assert_eq!(created.alg, -7);
    let (cred_id, sec1) = rp_register(&created.attestation_object, RP);
    assert_eq!(cred_id, created.credential_id);
    assert_eq!(cred_id.len(), passkey::CREDENTIAL_ID_LEN);
    assert_eq!(
        passkey::public_key_cose(&created.passkey).unwrap(),
        created.public_key_cose
    );

    // Stored in an item, survives the CBOR round trip of the body.
    let mut body = ItemBody::new("login".into(), SecretString::from("example.com"), 1, 1);
    passkey::store(&mut body, created.passkey);
    let bytes = pr_format::Wire::encode(&body).unwrap();
    let body: ItemBody = pr_format::Wire::decode(&bytes).unwrap();
    let stored = body.passkeys.as_deref().unwrap();

    // Discoverable request (empty allow list) finds it.
    let found = passkey::matching(stored, RP, &[]);
    assert_eq!(found.len(), 1);
    assert!(passkey::matching(stored, "other.example", &[]).is_empty());
    assert!(passkey::matching(stored, RP, &[&[1, 2, 3]]).is_empty());

    let cdh2 =
        sha256(br#"{"type":"webauthn.get","challenge":"BBBB","origin":"https://example.com"}"#);
    let a = passkey::get_assertion(found[0], RP, &cdh2, Confirmation::verified()).unwrap();
    assert_eq!(a.credential_id, cred_id);
    assert_eq!(a.user_handle, USER);
    assert_eq!(a.authenticator_data.len(), 37);
    assert_eq!(&a.authenticator_data[..32], &sha256(RP.as_bytes()));
    assert_eq!(a.authenticator_data[32], 0x1d, "UP UV BE BS");
    assert_eq!(&a.authenticator_data[33..], &[0, 0, 0, 0]);
    let mut msg = a.authenticator_data.clone();
    msg.extend_from_slice(&cdh2);
    es256_verify(&sec1, &msg, &a.signature).expect("RP verifies the assertion");
    // Another challenge must not verify.
    let mut wrong = a.authenticator_data.clone();
    wrong.extend_from_slice(&cdh);
    assert!(es256_verify(&sec1, &wrong, &a.signature).is_err());
}

#[test]
fn rp_mismatch_and_bad_inputs_fail_closed() {
    let cdh = [1u8; 32];
    let c = passkey::create(&req(&cdh, &[], &[]), &[], Confirmation::verified(), 1).unwrap();
    assert_eq!(
        passkey::get_assertion(&c.passkey, "evil.example", &cdh, Confirmation::verified())
            .unwrap_err(),
        PasskeyError::RpMismatch
    );
    assert_eq!(
        passkey::create(
            &req(&cdh, &[-257, -35], &[]),
            &[],
            Confirmation::verified(),
            1
        )
        .unwrap_err(),
        PasskeyError::NoSupportedAlgorithm
    );
    let mut r = req(&cdh, &[], &[]);
    r.rp_id = "Example.COM";
    assert_eq!(
        passkey::create(&r, &[], Confirmation::verified(), 1).unwrap_err(),
        PasskeyError::InvalidRpId
    );
    let mut r = req(&cdh, &[], &[]);
    let long = [0u8; 65];
    r.user_handle = &long;
    assert_eq!(
        passkey::create(&r, &[], Confirmation::verified(), 1).unwrap_err(),
        PasskeyError::InvalidUser
    );

    let mut broken = c.passkey.clone();
    broken.private_key = pr_format::SecretBytes::from_slice(&[0u8; 32]);
    assert_eq!(
        passkey::get_assertion(&broken, RP, &cdh, Confirmation::verified()).unwrap_err(),
        PasskeyError::BadStoredKey
    );
    let mut unknown_alg = c.passkey.clone();
    unknown_alg.alg = -257;
    assert_eq!(
        passkey::get_assertion(&unknown_alg, RP, &cdh, Confirmation::verified()).unwrap_err(),
        PasskeyError::BadStoredKey
    );
}

#[test]
fn exclude_list_and_store_semantics() {
    let cdh = [2u8; 32];
    let first = passkey::create(&req(&cdh, &[], &[]), &[], Confirmation::verified(), 1).unwrap();
    let id = first.credential_id.clone();
    let existing = vec![first.passkey.clone()];
    let ex: [&[u8]; 1] = [&id];
    assert_eq!(
        passkey::create(&req(&cdh, &[], &ex), &existing, Confirmation::verified(), 2).unwrap_err(),
        PasskeyError::Excluded
    );

    let mut body = ItemBody::new("login".into(), SecretString::from("x"), 1, 1);
    passkey::store(&mut body, first.passkey);
    // Same rpId and user handle: replaced, not added.
    let second = passkey::create(&req(&cdh, &[], &[]), &[], Confirmation::verified(), 3).unwrap();
    let id2 = second.credential_id.clone();
    passkey::store(&mut body, second.passkey);
    assert_eq!(body.passkeys.as_ref().unwrap().len(), 1);
    assert!(!passkey::remove(&mut body, &id));
    assert!(passkey::remove(&mut body, &id2));
    assert!(body.passkeys.is_none());
}

#[test]
fn signatures_are_hedged() {
    let cdh = [3u8; 32];
    let c = passkey::create(&req(&cdh, &[], &[]), &[], Confirmation::verified(), 1).unwrap();
    let a = passkey::get_assertion(&c.passkey, RP, &cdh, Confirmation::verified()).unwrap();
    let b = passkey::get_assertion(&c.passkey, RP, &cdh, Confirmation::verified()).unwrap();
    assert_ne!(a.signature, b.signature, "fresh randomness per signature");
}

#[test]
fn eddsa_register_then_authenticate() {
    let cdh = [4u8; 32];
    // RP prefers EdDSA, then ES256.
    let c = passkey::create(
        &req(&cdh, &[COSE_EDDSA, -7], &[]),
        &[],
        Confirmation::verified(),
        1,
    )
    .unwrap();
    assert_eq!(c.alg, COSE_EDDSA);
    assert_eq!(c.passkey.alg, -8);
    assert_eq!(c.passkey.private_key.len(), 32);
    // Attested credential data ends with the OKP COSE key.
    let cose = &c.public_key_cose;
    assert_eq!(cose.len(), 42);
    assert_eq!(
        &cose[..10],
        &[0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]
    );
    assert!(c.authenticator_data.ends_with(cose));
    assert!(c.attestation_object.ends_with(&c.authenticator_data));
    let public: [u8; 32] = cose[10..].try_into().unwrap();

    let a = passkey::get_assertion(&c.passkey, RP, &cdh, Confirmation::verified()).unwrap();
    let mut msg = a.authenticator_data.clone();
    msg.extend_from_slice(&cdh);
    let sig: [u8; 64] = a.signature.as_slice().try_into().unwrap();
    pr_crypto::webauthn::ed25519_verify(&public, &msg, &sig).expect("RP verifies EdDSA");
    // Pure Ed25519 is deterministic.
    let b = passkey::get_assertion(&c.passkey, RP, &cdh, Confirmation::verified()).unwrap();
    assert_eq!(a.signature, b.signature);
}

#[test]
fn presence_only_sets_up_without_uv() {
    let cdh = [5u8; 32];
    let c = passkey::create(&req(&cdh, &[], &[]), &[], Confirmation::presence(), 1).unwrap();
    assert_eq!(
        c.authenticator_data[32],
        0x01 | 0x08 | 0x10 | 0x40,
        "UP BE BS AT, no UV"
    );
    let a = passkey::get_assertion(&c.passkey, RP, &cdh, Confirmation::presence()).unwrap();
    assert_eq!(a.authenticator_data[32], 0x19, "UP BE BS, no UV");
}

#[test]
fn client_data_and_base64url() {
    let j = passkey::client_data_json(true, b"\xfb\xff", "https://example.com").unwrap();
    assert_eq!(
        std::str::from_utf8(&j).unwrap(),
        r#"{"type":"webauthn.create","challenge":"-_8","origin":"https://example.com","crossOrigin":false}"#
    );
    assert!(passkey::client_data_json(false, b"x", "https://a\"b").is_none());
    for v in [
        &b""[..],
        b"f",
        b"fo",
        b"foo",
        b"foob",
        &[0u8, 255, 7, 9, 200][..],
    ] {
        assert_eq!(
            passkey::base64url_decode(&passkey::base64url(v)).unwrap(),
            v
        );
    }
    assert_eq!(passkey::base64url(b"fo"), "Zm8");
    assert!(
        passkey::base64url_decode("Zm9").is_none(),
        "non-canonical trailing bits"
    );
    assert!(passkey::base64url_decode("Zg==").is_none(), "padding");
    assert!(passkey::base64url_decode("Z").is_none());
}
