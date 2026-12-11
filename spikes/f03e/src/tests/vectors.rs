//! Known-answer vectors. `vectors.json` is the committed copy for later reuse by `pr-crypto`.
//! Regenerate with `F03E_WRITE_VECTORS=1 cargo test vectors`; `tools/verify_vectors.py` checks
//! the file with an independent pure-Python implementation, `tools/wasm_vectors.mjs` checks it
//! against the wasm32 build.
//!
//! `negative` entries are complete `open` inputs derived from one positive vector by a single
//! change; each must give `Error::Decrypt`. `rejected_at` says which check fails first
//! (`commit`: the commitment comparison, `tag`: the inner Poly1305 tag).

use super::{bytes, hex};
use crate::trace::inner_calls;
use crate::{h32, open, seal, Error, Sealed, LABEL_COMMIT, LABEL_ENC};
use hkdf::Hkdf;
use sha2::Sha512;

struct Case {
    name: &'static str,
    key: [u8; 32],
    nonce: [u8; 24],
    aad: Vec<u8>,
    plaintext: Vec<u8>,
}

fn cases() -> Vec<Case> {
    let seq = |n: usize| (0..n).map(|i| i as u8).collect::<Vec<u8>>();
    // deterministic CBOR of [0, "record", h'00..0f', h'10..1f', 5, 0, 1] as an example RecordHeader
    let mut header = vec![0x87, 0x00, 0x66];
    header.extend_from_slice(b"record");
    header.push(0x50);
    header.extend(0x00..0x10u8);
    header.push(0x50);
    header.extend(0x10..0x20u8);
    header.extend([0x05, 0x00, 0x01]);
    vec![
        Case {
            name: "empty plaintext, empty aad",
            key: [0; 32],
            nonce: [0; 24],
            aad: vec![],
            plaintext: vec![],
        },
        Case {
            name: "sequential key and nonce, short text",
            key: seq(32).try_into().unwrap(),
            nonce: (0x40..0x58u8).collect::<Vec<_>>().try_into().unwrap(),
            aad: b"passreach".to_vec(),
            plaintext: b"The quick brown fox jumps over the lazy dog".to_vec(),
        },
        Case {
            name: "wrapped item key: 32-byte plaintext, RecordHeader aad",
            key: bytes("vector vault key"),
            nonce: bytes("vector nonce 1"),
            aad: header.clone(),
            plaintext: bytes::<32>("vector item key").to_vec(),
        },
        Case {
            name: "item body: 512-byte padded plaintext, RecordHeader aad",
            key: bytes("vector item key"),
            nonce: bytes("vector nonce 2"),
            aad: header,
            plaintext: {
                let body = b"\xa2\x01\x01\x03hExample";
                let mut p = vec![0u8; 512];
                p[..4].copy_from_slice(&(body.len() as u32).to_be_bytes());
                p[4..4 + body.len()].copy_from_slice(body);
                p
            },
        },
        Case {
            name: "block boundary: 64-byte plaintext, 129-byte aad, all-ff key",
            key: [0xff; 32],
            nonce: [0xff; 24],
            aad: bytes::<129>("vector aad").to_vec(),
            plaintext: bytes::<64>("vector plaintext 64").to_vec(),
        },
        Case {
            name: "1000-byte plaintext, 1-byte aad",
            key: bytes("vector key 5"),
            nonce: bytes("vector nonce 5"),
            aad: vec![0x00],
            plaintext: bytes::<1000>("vector plaintext 1000").to_vec(),
        },
    ]
}

/// Base case for the negative vectors: the wrapped item key under a `RecordHeader` AAD.
const NEGATIVE_BASE: usize = 2;

struct Negative {
    name: &'static str,
    key: [u8; 32],
    aad: Vec<u8>,
    commit: Vec<u8>,
    nonce: Vec<u8>,
    ct: Vec<u8>,
    rejected_at: &'static str,
}

fn negatives(c: &Case, s: &Sealed) -> Vec<Negative> {
    let base = |name, rejected_at| Negative {
        name,
        key: c.key,
        aad: c.aad.clone(),
        commit: s.commit.to_vec(),
        nonce: s.nonce.to_vec(),
        ct: s.ct.clone(),
        rejected_at,
    };
    let mut flipped_commit = base("flipped commit: bit 0 of commit[0]", "commit");
    flipped_commit.commit[0] ^= 0x01;
    let mut wrong_aad = base("wrong aad: last byte (epoch 1 -> 0)", "commit");
    *wrong_aad.aad.last_mut().unwrap() ^= 0x01;
    let mut wrong_key = base("wrong key: bit 0 of key[0]", "commit");
    wrong_key.key[0] ^= 0x01;
    let mut truncated_ct = base("truncated ct: last byte of the tag removed", "tag");
    truncated_ct.ct.pop();
    let mut flipped_ct = base("flipped ct: bit 0 of ct[0]", "tag");
    flipped_ct.ct[0] ^= 0x01;
    vec![
        flipped_commit,
        wrong_aad,
        wrong_key,
        truncated_ct,
        flipped_ct,
    ]
}

fn render() -> String {
    let mut out = String::from("{\n");
    out += "  \"construction\": \"passreach aead v1 draft (spike F-03e): h_aad = SHA-512(aad)[0..32]; prk = HKDF-Extract-SHA-512(salt = empty, ikm = key); ctx = 0x00 || nonce || h_aad; k_enc = HKDF-Expand(prk, 'passreach/v1/aead/enc' || ctx, 32); commit = HKDF-Expand(prk, 'passreach/v1/aead/commit' || ctx, 32); ct = XChaCha20-Poly1305(k_enc, nonce, plaintext, aad = h_aad || commit), tag appended\",\n";
    out += "  \"encoding\": \"lowercase hex\",\n  \"vectors\": [\n";
    let cases = cases();
    for (i, c) in cases.iter().enumerate() {
        let s = seal(&c.key, &c.nonce, &c.aad, &c.plaintext);
        assert_eq!(
            open(&c.key, &c.aad, &s.commit, &s.nonce, &s.ct).unwrap(),
            c.plaintext
        );
        // intermediates, recomputed here step by step for implementers
        let h_aad = h32(&c.aad);
        let (prk, hk) = Hkdf::<Sha512>::extract(None, &c.key);
        let mut k_enc = [0u8; 32];
        hk.expand(&[LABEL_ENC, &[0u8], &c.nonce, &h_aad].concat(), &mut k_enc)
            .unwrap();
        let mut commit = [0u8; 32];
        hk.expand(
            &[LABEL_COMMIT, &[0u8], &c.nonce, &h_aad].concat(),
            &mut commit,
        )
        .unwrap();
        assert_eq!(commit, s.commit);
        let fields = [
            ("name", c.name.to_string()),
            ("key", hex(&c.key)),
            ("aad", hex(&c.aad)),
            ("nonce", hex(&c.nonce)),
            ("plaintext", hex(&c.plaintext)),
            ("h_aad", hex(&h_aad)),
            ("prk", hex(&prk)),
            ("k_enc", hex(&k_enc)),
            ("commit", hex(&s.commit)),
            ("ct", hex(&s.ct)),
        ];
        out += "    {\n";
        for (j, (k, v)) in fields.iter().enumerate() {
            out += &format!(
                "      \"{k}\": \"{v}\"{}\n",
                if j + 1 < fields.len() { "," } else { "" }
            );
        }
        out += if i + 1 < cases.len() {
            "    },\n"
        } else {
            "    }\n"
        };
    }
    out += "  ],\n  \"negative\": [\n";
    let c = &cases[NEGATIVE_BASE];
    let s = seal(&c.key, &c.nonce, &c.aad, &c.plaintext);
    let negs = negatives(c, &s);
    for (i, n) in negs.iter().enumerate() {
        let before = inner_calls();
        assert_eq!(
            open(&n.key, &n.aad, &n.commit, &n.nonce, &n.ct),
            Err(Error::Decrypt),
            "{}",
            n.name
        );
        let entered = inner_calls() - before;
        assert_eq!(entered, u64::from(n.rejected_at == "tag"), "{}", n.name);
        let fields = [
            ("name", n.name.to_string()),
            ("base", c.name.to_string()),
            ("key", hex(&n.key)),
            ("aad", hex(&n.aad)),
            ("commit", hex(&n.commit)),
            ("nonce", hex(&n.nonce)),
            ("ct", hex(&n.ct)),
            ("expect", "Decrypt".to_string()),
            ("rejected_at", n.rejected_at.to_string()),
        ];
        out += "    {\n";
        for (j, (k, v)) in fields.iter().enumerate() {
            out += &format!(
                "      \"{k}\": \"{v}\"{}\n",
                if j + 1 < fields.len() { "," } else { "" }
            );
        }
        out += if i + 1 < negs.len() {
            "    },\n"
        } else {
            "    }\n"
        };
    }
    out + "  ]\n}\n"
}

#[test]
fn vectors_match_committed_file() {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/vectors.json");
    let json = render();
    if std::env::var_os("F03E_WRITE_VECTORS").is_some() {
        std::fs::write(path, &json).unwrap();
    }
    let on_disk =
        std::fs::read_to_string(path).expect("vectors.json missing: run with F03E_WRITE_VECTORS=1");
    assert_eq!(on_disk, json, "vectors.json is stale");
}
