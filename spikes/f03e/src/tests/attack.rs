//! Attack demonstrations.
//!
//! 1. Plain XChaCha20-Poly1305 is not key-committing: one (nonce, ct, tag) that opens under two
//!    keys is found with a handful of field operations (the "invisible salamander" /
//!    building block of the partitioning oracle, here for k = 2 keys).
//! 2. The same attacker fails against the wrapper, and the test shows that it is the commitment
//!    comparison that stops him, not the inner AEAD and not the AAD binding of `commit`.
//! 3. The original §2 construction binds the AAD only through Poly1305: a key holder finds two
//!    different 32-byte AAD digests accepted for one ciphertext in microseconds. What is left is
//!    a 2^65 birthday search for AAD preimages. The recommended construction removes this.

use super::fp::{aead_mac_blocks, Fe, PolyKey};
use super::{bytes, raw_open};
use crate::trace::inner_calls;
use crate::{derive, h32, open, open_with_digest, seal, Error, LABEL_COMMIT, LABEL_ENC};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::XChaCha20;
use hkdf::Hkdf;
use sha2::Sha512;

/// What an attacker who knows the key computes: the one-time Poly1305 key (keystream block 0)
/// and the message keystream (from block 1).
fn poly_key_and_keystream(key: &[u8; 32], nonce: &[u8; 24], len: usize) -> (PolyKey, Vec<u8>) {
    let mut ks = vec![0u8; 64 + len];
    XChaCha20::new(key.into(), nonce.into()).apply_keystream(&mut ks);
    (
        PolyKey::from_bytes(ks[..32].try_into().unwrap()),
        ks[64..].to_vec(),
    )
}

/// Two-key Poly1305 collision for the RFC 8439 AEAD layout.
///
/// `ct` is a multiple of 16 bytes; its last two blocks are free variables x, y (overwritten).
/// With N MAC blocks, tag_i = ((A_i + x*r_i^3 + y*r_i^2) mod p + s_i) mod 2^128, where A_i is
/// the hash with x = y = 0. Pick a tag T, lift T - s_i to a field element h_i (2 spare bits
/// e_i), solve the 2x2 linear system for (x, y) and retry until both fit in 128 bits (~1/16).
/// Returns the common tag and the number of systems solved.
fn two_key_collision(
    k1: PolyKey,
    aad1: &[u8],
    k2: PolyKey,
    aad2: &[u8],
    ct: &mut [u8],
) -> ([u8; 16], u32) {
    assert!(ct.len() % 16 == 0 && ct.len() >= 32);
    let free = ct.len() - 32;
    ct[free..].fill(0);
    let a1 = k1.hash_blocks(&aead_mac_blocks(aad1, ct));
    let a2 = k2.hash_blocks(&aead_mac_blocks(aad2, ct));
    let (r1_2, r2_2) = (k1.r.mul(k1.r), k2.r.mul(k2.r));
    let (r1_3, r2_3) = (r1_2.mul(k1.r), r2_2.mul(k2.r));
    // x*r1^3 + y*r1^2 = d1 ; x*r2^3 + y*r2^2 = d2
    let det_inv = r1_3.mul(r2_2).sub(r2_3.mul(r1_2)).inv();
    let mut solved = 0;
    for t in 0u128.. {
        let tag = t
            .wrapping_mul(0x9e37_79b9_7f4a_7c15_f39c_c060_5ced_c835)
            .wrapping_add(0x5a17);
        for e in 0..16u64 {
            let lift = |s: u128, e: u64| {
                let lo = tag.wrapping_sub(s);
                let h = Fe::new(lo, e);
                (h.parts() == (lo, e)).then_some(h) // must be a canonical value < p
            };
            let (Some(h1), Some(h2)) = (lift(k1.s, e & 3), lift(k2.s, e >> 2)) else {
                continue;
            };
            let (d1, d2) = (h1.sub(a1), h2.sub(a2));
            let x = d1.mul(r2_2).sub(d2.mul(r1_2)).mul(det_inv);
            let y = r1_3.mul(d2).sub(r2_3.mul(d1)).mul(det_inv);
            solved += 1;
            if let ((x, 0), (y, 0)) = (x.parts(), y.parts()) {
                ct[free..free + 16].copy_from_slice(&x.to_le_bytes());
                ct[free + 16..].copy_from_slice(&y.to_le_bytes());
                return (tag.to_le_bytes(), solved);
            }
        }
    }
    unreachable!()
}

fn xor(a: &[u8], b: &[u8]) -> Vec<u8> {
    a.iter().zip(b).map(|(x, y)| x ^ y).collect()
}

#[test]
fn plain_xchacha20poly1305_admits_a_two_key_ciphertext() {
    let k1 = bytes::<32>("salamander key 1");
    let k2 = bytes::<32>("salamander key 2");
    let nonce = bytes::<24>("salamander nonce");
    let aad = b"same aad for both";

    let (pk1, ks1) = poly_key_and_keystream(&k1, &nonce, 96);
    let (pk2, ks2) = poly_key_and_keystream(&k2, &nonce, 96);

    // The attacker chooses what key 1 sees in block 0..2 and what key 2 sees in block 2..4;
    // the last two blocks are the free variables.
    let m1 = b"password = correct horse battery";
    let m2 = b"password = hunter2 hunter2 hunt.";
    let mut ct = vec![0u8; 96];
    ct[..32].copy_from_slice(&xor(m1, &ks1[..32]));
    ct[32..64].copy_from_slice(&xor(m2, &ks2[32..64]));
    let (tag, solved) = two_key_collision(pk1, aad, pk2, aad, &mut ct);
    let sealed = [&ct[..], &tag].concat();

    let p1 = raw_open(&k1, &nonce, aad, &sealed).expect("opens under key 1");
    let p2 = raw_open(&k2, &nonce, aad, &sealed).expect("the SAME bytes open under key 2");
    assert_ne!(k1, k2);
    assert_ne!(p1, p2);
    assert_eq!(&p1[..32], m1);
    assert_eq!(&p2[32..64], m2);
    assert!(
        solved < 2000,
        "expected about 16 linear systems, needed {solved}"
    );
    // a third, unrelated key does not open it (sanity)
    assert!(raw_open(&bytes::<32>("other"), &nonce, aad, &sealed).is_none());
}

#[test]
fn the_same_attack_fails_against_the_construction() {
    let k1 = bytes::<32>("salamander key 1");
    let k2 = bytes::<32>("salamander key 2");
    let nonce = bytes::<24>("salamander nonce");
    let aad = b"same aad for both";

    // The attacker knows both keys, so he knows everything the wrapper derives.
    let (d1, d2) = (derive(&k1, &nonce, aad), derive(&k2, &nonce, aad));
    assert_ne!(d1.commit, d2.commit);
    let (pk1, _) = poly_key_and_keystream(&d1.k_enc, &nonce, 96);
    let (pk2, _) = poly_key_and_keystream(&d2.k_enc, &nonce, 96);

    // He can still make the INNER AEAD accept one (nonce, ct, tag) under both derived keys,
    // each with its own aad' = h_aad ‖ commit_i. Binding `commit` into the AAD does not stop this.
    let mut ct = bytes::<96>("attacker ct").to_vec();
    let (tag, _) = two_key_collision(pk1, &d1.aad_prime, pk2, &d2.aad_prime, &mut ct);
    let sealed = [&ct[..], &tag].concat();
    assert!(raw_open(&d1.k_enc, &nonce, &d1.aad_prime, &sealed).is_some());
    assert!(raw_open(&d2.k_enc, &nonce, &d2.aad_prime, &sealed).is_some());

    // But a transmitted message carries ONE commit value. Whichever he sends, exactly one key opens,
    // and the other is rejected before the inner AEAD is entered.
    for (commit, good, bad) in [(d1.commit, k1, k2), (d2.commit, k2, k1)] {
        let before = inner_calls();
        assert!(open(&good, aad, &commit, &nonce, &sealed).is_ok());
        assert_eq!(inner_calls(), before + 1);
        assert_eq!(
            open(&bad, aad, &commit, &nonce, &sealed),
            Err(Error::Decrypt)
        );
        assert_eq!(
            inner_calls(),
            before + 1,
            "rejected at the commitment check"
        );
    }
    // Any other commit value opens under neither.
    let other = bytes::<32>("third commit");
    assert!(open(&k1, aad, &other, &nonce, &sealed).is_err());
    assert!(open(&k2, aad, &other, &nonce, &sealed).is_err());
}

/// Derivation of the ORIGINAL `08` §2 text: both values depend on the key only.
fn original_s2_derive(key: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    let hk = Hkdf::<Sha512>::new(None, key);
    let (mut k_enc, mut commit) = ([0u8; 32], [0u8; 32]);
    hk.expand(LABEL_ENC, &mut k_enc).unwrap();
    hk.expand(LABEL_COMMIT, &mut commit).unwrap();
    (k_enc, commit)
}

/// Original §2 `aead_open` with the AAD digest given directly (the attacker's view).
fn original_s2_open_with_digest(
    key: &[u8; 32],
    h_aad: &[u8; 32],
    commit: &[u8; 32],
    nonce: &[u8; 24],
    ct: &[u8],
) -> bool {
    let (k_enc, c) = original_s2_derive(key);
    c == *commit && raw_open(&k_enc, nonce, &[&h_aad[..], &commit[..]].concat(), ct).is_some()
}

/// Given a 32-byte AAD digest and the one-time Poly1305 key, returns a different digest with the
/// same Poly1305 contribution. The digest occupies MAC blocks 1 and 2, contribution
/// r^(N-1) * (c1*r + c2): any (c1 + d, c2 - d*r) with both halves below 2^128 gives the same tag.
fn swap_digest(h1: &[u8; 32], pk: PolyKey) -> [u8; 32] {
    let (lo, hi) = (
        u128::from_le_bytes(h1[..16].try_into().unwrap()),
        u128::from_le_bytes(h1[16..].try_into().unwrap()),
    );
    let h2 = (1u128..200)
        .find_map(|d| {
            let lo2 = lo.checked_add(d)?;
            let (hi2, top) = Fe::new(hi, 0).sub(Fe::new(d, 0).mul(pk.r)).parts();
            (top == 0).then(|| [lo2.to_le_bytes(), hi2.to_le_bytes()].concat())
        })
        .expect("about one in four d works");
    h2.try_into().unwrap()
}

#[test]
fn original_s2_does_not_bind_the_aad_digest_against_a_key_holder() {
    let key = bytes::<32>("vault key known to a malicious member");
    let nonce = bytes::<24>("n");
    let (k_enc, commit) = original_s2_derive(&key);
    let (pk, ks) = poly_key_and_keystream(&k_enc, &nonce, 48);

    // An honest sealing under digest h1 = H(aad1).
    let h1 = h32(b"[0,\"record\",vault,item A,rev 5,kind item,epoch 1]");
    let ct = xor(b"0123456789abcdef0123456789abcdef0123456789abcdef", &ks);
    let tag = pk.tag(&aead_mac_blocks(&[&h1[..], &commit[..]].concat(), &ct));
    let sealed = [&ct[..], &tag].concat();
    assert!(original_s2_open_with_digest(
        &key, &h1, &commit, &nonce, &sealed
    ));

    let h2 = swap_digest(&h1, pk);
    assert_ne!(h1, h2);
    assert!(
        original_s2_open_with_digest(&key, &h2, &commit, &nonce, &sealed),
        "original §2: same (commit, nonce, ct) accepted for a second AAD digest"
    );
    // => in the original, AAD binding against key holders is a collision search on the
    //    130-bit function g(aad) = lo(H(aad))*r + hi(H(aad)) mod p: about 2^65 hash calls.

    // Recommended construction, attacker in the best position: an honest sealing under aad1,
    // and a second digest chosen with the SAME Poly1305 trick against the inner key of that
    // message, so that the inner AEAD alone would accept it.
    let aad1 = b"[0,\"record\",vault,item A,rev 5,kind item,epoch 1]";
    let s = seal(
        &key,
        &nonce,
        aad1,
        b"0123456789abcdef0123456789abcdef0123456789abcdef",
    );
    let d = derive(&key, &nonce, aad1);
    let (pk, _) = poly_key_and_keystream(&d.k_enc, &nonce, 0);
    let h1 = h32(aad1);
    let h2 = swap_digest(&h1, pk);
    assert_ne!(h1, h2);
    assert!(
        raw_open(&d.k_enc, &nonce, &[&h2[..], &s.commit[..]].concat(), &s.ct).is_some(),
        "the inner AEAD by itself still accepts the swapped digest"
    );
    // Control: the digest entry point opens the honest message.
    assert!(open_with_digest(&key, &h1, &s.commit, &s.nonce, &s.ct).is_ok());
    // The real check: `open` of the recommended construction rejects the swapped digest, and it
    // does so at the commitment comparison (h2 gives another commit and another k_enc).
    let before = inner_calls();
    assert_eq!(
        open_with_digest(&key, &h2, &s.commit, &s.nonce, &s.ct),
        Err(Error::Decrypt)
    );
    assert_eq!(inner_calls(), before, "rejected before the inner AEAD");
}
