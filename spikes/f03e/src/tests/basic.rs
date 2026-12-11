use super::bytes;
use crate::trace::inner_calls;
use crate::{open, seal, Error, Sealed, COMMIT_LEN, NONCE_LEN, TAG_LEN};

const KEY: [u8; 32] = [0x11; 32];
const NONCE: [u8; 24] = [0x22; 24];
const AAD: &[u8] = b"\x87\x00frecord-header-example-with-ids";

fn open_s(key: &[u8; 32], aad: &[u8], s: &Sealed) -> Result<Vec<u8>, Error> {
    open(key, aad, &s.commit, &s.nonce, &s.ct)
}

#[test]
fn round_trip_many_lengths() {
    let big = bytes::<70_000>("pt");
    for len in [
        0usize, 1, 15, 16, 17, 31, 32, 33, 63, 64, 65, 512, 16_384, 70_000,
    ] {
        for aad in [&b""[..], AAD, &big[..300]] {
            let s = seal(&KEY, &NONCE, aad, &big[..len]);
            assert_eq!(s.ct.len(), len + TAG_LEN);
            assert_eq!(s.nonce, NONCE);
            assert_eq!(open_s(&KEY, aad, &s).unwrap(), &big[..len]);
        }
    }
}

#[test]
fn every_modified_byte_gives_the_single_error() {
    let pt = bytes::<100>("tamper-pt");
    let s = seal(&KEY, &NONCE, AAD, &pt);
    assert_eq!(open_s(&KEY, AAD, &s).unwrap(), pt);
    let mut checked = 0;
    // every single-bit flip and the full-byte inversion at every position of every input
    for mask in [0x01u8, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0xff] {
        for i in 0..COMMIT_LEN {
            let mut t = s.clone();
            t.commit[i] ^= mask;
            assert_eq!(open_s(&KEY, AAD, &t), Err(Error::Decrypt), "commit[{i}]");
            checked += 1;
        }
        for i in 0..NONCE_LEN {
            let mut t = s.clone();
            t.nonce[i] ^= mask;
            assert_eq!(open_s(&KEY, AAD, &t), Err(Error::Decrypt), "nonce[{i}]");
            checked += 1;
        }
        for i in 0..s.ct.len() {
            let mut t = s.clone();
            t.ct[i] ^= mask;
            assert_eq!(open_s(&KEY, AAD, &t), Err(Error::Decrypt), "ct[{i}]");
            checked += 1;
        }
        for i in 0..AAD.len() {
            let mut a = AAD.to_vec();
            a[i] ^= mask;
            assert_eq!(open_s(&KEY, &a, &s), Err(Error::Decrypt), "aad[{i}]");
            checked += 1;
        }
        for i in 0..32 {
            let mut k = KEY;
            k[i] ^= mask;
            assert_eq!(open_s(&k, AAD, &s), Err(Error::Decrypt), "key[{i}]");
            checked += 1;
        }
    }
    assert_eq!(checked, 9 * (32 + 24 + 116 + AAD.len() + 32));
}

#[test]
fn malformed_lengths_give_the_single_error() {
    let s = seal(&KEY, &NONCE, AAD, b"hello");
    let e = Err(Error::Decrypt);
    assert_eq!(open(&KEY, AAD, &s.commit[..31], &s.nonce, &s.ct), e);
    assert_eq!(open(&KEY, AAD, &[], &s.nonce, &s.ct), e);
    assert_eq!(
        open(&KEY, AAD, &[&s.commit[..], &[0]].concat(), &s.nonce, &s.ct),
        e
    );
    assert_eq!(open(&KEY, AAD, &s.commit, &s.nonce[..23], &s.ct), e);
    assert_eq!(
        open(&KEY, AAD, &s.commit, &[&s.nonce[..], &[0]].concat(), &s.ct),
        e
    );
    assert_eq!(open(&KEY, AAD, &s.commit, &s.nonce, &[]), e);
    assert_eq!(open(&KEY, AAD, &s.commit, &s.nonce, &s.ct[..15]), e);
    for cut in 0..s.ct.len() {
        assert_eq!(
            open(&KEY, AAD, &s.commit, &s.nonce, &s.ct[..cut]),
            e,
            "truncated to {cut}"
        );
    }
    assert_eq!(
        open(&KEY, AAD, &s.commit, &s.nonce, &[&s.ct[..], &[0]].concat()),
        e
    );
    assert_eq!(open(&KEY, b"", &s.commit, &s.nonce, &s.ct), e);
    assert_eq!(
        open(&KEY, &[AAD, &[0]].concat(), &s.commit, &s.nonce, &s.ct),
        e
    );
    assert_eq!(
        open(&KEY, &AAD[..AAD.len() - 1], &s.commit, &s.nonce, &s.ct),
        e
    );
}

/// Wrong key: rejected by the commitment comparison; the inner AEAD (Poly1305 pass and
/// decryption) is never entered. The counter is thread-local, so parallel tests do not interfere.
#[test]
fn wrong_key_is_rejected_at_the_commitment_check_without_decrypting() {
    let s = seal(&KEY, &NONCE, AAD, &[7u8; 4096]);
    let mut wrong = KEY;
    wrong[31] ^= 1;

    let before = inner_calls();
    assert_eq!(open_s(&wrong, AAD, &s), Err(Error::Decrypt));
    assert_eq!(open_s(&[0u8; 32], AAD, &s), Err(Error::Decrypt));
    assert_eq!(
        inner_calls(),
        before,
        "inner AEAD must not run for a wrong key"
    );

    // wrong aad and wrong nonce change the commitment too: also rejected before the inner AEAD
    assert_eq!(open_s(&KEY, b"other", &s), Err(Error::Decrypt));
    let mut t = s.clone();
    t.nonce[0] ^= 1;
    assert_eq!(open_s(&KEY, AAD, &t), Err(Error::Decrypt));
    assert_eq!(inner_calls(), before);

    // control 1: the right key does enter the inner AEAD exactly once
    assert!(open_s(&KEY, AAD, &s).is_ok());
    assert_eq!(inner_calls(), before + 1);

    // control 2: right key and commitment, damaged ciphertext -> inner AEAD runs, same error value
    let mut t = s.clone();
    t.ct[0] ^= 1;
    assert_eq!(open_s(&KEY, AAD, &t), Err(Error::Decrypt));
    assert_eq!(inner_calls(), before + 2);
}

#[test]
fn commitment_depends_on_key_nonce_and_aad_but_not_on_the_message() {
    let base = seal(&KEY, &NONCE, AAD, b"m1");
    assert_eq!(
        base.commit,
        seal(&KEY, &NONCE, AAD, b"another message").commit
    );
    assert_ne!(base.commit, seal(&[0x12; 32], &NONCE, AAD, b"m1").commit);
    assert_ne!(base.commit, seal(&KEY, &[0x23; 24], AAD, b"m1").commit);
    assert_ne!(base.commit, seal(&KEY, &NONCE, b"x", b"m1").commit);
}

/// The per-message key differs for every nonce: equal plaintexts under one key and one aad
/// share no ciphertext bytes pattern (sanity check of the derivation, not a proof).
#[test]
fn fresh_nonce_gives_unrelated_ciphertext() {
    let a = seal(&KEY, &[1; 24], AAD, &[0u8; 64]);
    let b = seal(&KEY, &[2; 24], AAD, &[0u8; 64]);
    let equal = a.ct.iter().zip(&b.ct).filter(|(x, y)| x == y).count();
    assert!(equal < 8, "{equal} equal bytes out of 80");
}
