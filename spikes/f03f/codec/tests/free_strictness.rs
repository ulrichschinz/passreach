//! What do the candidate crates reject on their own?
//!
//! The same malformed `Record` vectors are fed to the idiomatic high-level API
//! of each crate (derive for minicbor, serde derive and `Value` for ciborium)
//! and to this spike's strict decoder. The printed matrix goes into RESULTS.md;
//! the assertions pin it, so a crate update that changes behaviour fails here.

mod common;
use common::*;
use f03f::own::Own;
use f03f::Codec;
use std::collections::BTreeMap;

// ---- minicbor-derive: arrays and integer-keyed maps are first-class

#[derive(Debug, PartialEq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
struct MSealed {
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    commit: [u8; 32],
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    nonce: [u8; 24],
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    ct: Vec<u8>,
}

#[derive(Debug, PartialEq, minicbor::Encode, minicbor::Decode)]
#[cbor(array)]
struct MRecord {
    #[n(0)]
    suite: u8,
    #[n(1)]
    struct_type: String,
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    vault_id: [u8; 16],
    #[n(3)]
    #[cbor(with = "minicbor::bytes")]
    item_id: [u8; 16],
    #[n(4)]
    revision: u64,
    #[n(5)]
    base_revision: Option<u64>,
    #[n(6)]
    kind: u8,
    #[n(7)]
    epoch: u32,
    #[n(8)]
    wrapped_item_key: MSealed,
    #[n(9)]
    sealed_body: MSealed,
}

// ---- serde + ciborium: tuple struct gives an array; integer-keyed maps and
// byte strings need hand-written glue (serde derive only knows text keys, and
// `[u8; N]` / `Vec<u8>` serialise as arrays of integers).

#[derive(Debug, PartialEq)]
struct Bs(Vec<u8>);

impl serde::Serialize for Bs {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for Bs {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Bs;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("bytes")
            }
            fn visit_bytes<E>(self, v: &[u8]) -> Result<Bs, E> {
                Ok(Bs(v.to_vec()))
            }
        }
        d.deserialize_bytes(V)
    }
}

#[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
struct SRecord(
    u8,
    String,
    Bs,
    Bs,
    u64,
    Option<u64>,
    u8,
    u32,
    BTreeMap<u64, Bs>,
    BTreeMap<u64, Bs>,
);

fn minicbor_derive(b: &[u8]) -> bool {
    minicbor::decode::<MRecord>(b).is_ok()
}

fn ciborium_serde(b: &[u8]) -> bool {
    ciborium::de::from_reader::<SRecord, _>(b).is_ok()
}

fn ciborium_value(b: &[u8]) -> bool {
    ciborium::de::from_reader::<ciborium::Value, _>(b).is_ok()
}

/// The recipe that makes a lenient derive decoder strict: generic deterministic
/// validation first, then decode, then re-encode and compare.
fn minicbor_derive_guarded(b: &[u8]) -> bool {
    Codec::<Own>::validate(b).is_ok()
        && minicbor::decode::<MRecord>(b)
            .is_ok_and(|r| minicbor::to_vec(&r).is_ok_and(|out| out == b))
}

fn ours(b: &[u8]) -> bool {
    Codec::<Own>::decode_record(b).is_ok()
}

fn probes() -> Vec<(&'static str, Vec<u8>)> {
    let ri = record_items();
    let sp = sealed_pairs(&[0xaa; 48]);
    let rec = |i: usize, x: Vec<u8>| arr(&with(&ri, i, x));
    let huge = |major: u8| [vec![(major << 5) | 27, 0x10], vec![0; 7]].concat();
    vec![
        ("non-shortest integer", rec(4, vec![0x19, 0x00, 0x07])),
        (
            "non-shortest length",
            rec(2, [vec![0x58, 0x10], vec![0x11; 16]].concat()),
        ),
        (
            "indefinite-length array",
            [vec![0x9f], ri.concat(), vec![0xff]].concat(),
        ),
        (
            "indefinite-length byte string",
            rec(2, [vec![0x5f], b(&[0x11; 16]), vec![0xff]].concat()),
        ),
        (
            "indefinite-length map",
            rec(8, [vec![0xbf], map(&sp)[1..].to_vec(), vec![0xff]].concat()),
        ),
        (
            "float where integer expected (7.0)",
            rec(4, vec![0xf9, 0x47, 0x00]),
        ),
        ("tag around a field (tag 1)", rec(4, tag(1, u(7)))),
        ("tag around the whole item (55799)", tag(55799, arr(&ri))),
        ("trailing bytes", [arr(&ri), vec![0x00]].concat()),
        (
            "extra array element",
            arr(&[ri.clone(), vec![u(0)]].concat()),
        ),
        ("missing last element", arr(&ri[..9])),
        (
            "unknown map key",
            rec(8, map(&[sp.clone(), vec![(u(4), u(0))]].concat())),
        ),
        (
            "map keys out of order",
            rec(8, map(&[sp[1].clone(), sp[0].clone(), sp[2].clone()])),
        ),
        (
            "duplicate map key",
            rec(
                8,
                map(&[sp[0].clone(), sp[0].clone(), sp[1].clone(), sp[2].clone()]),
            ),
        ),
        (
            "array claims 2^60 elements",
            [huge(4), ri.concat()].concat(),
        ),
        (
            "byte string claims 2^60 bytes",
            rec(2, [huge(2), vec![0x11; 16]].concat()),
        ),
        ("fixed-size byte string too short", rec(2, b(&[0x11; 15]))),
        (
            "invalid UTF-8 in text",
            rec(1, vec![0x66, b'r', b'e', 0xff, b'o', b'r', b'd']),
        ),
        ("undefined in place of null", rec(5, vec![0xf7])),
        ("null where integer required", rec(4, vec![NULL])),
        ("wrong struct_type string", rec(1, t("commit"))),
    ]
}

#[test]
fn strictness_matrix() {
    let valid = arr(&record_items());
    assert!(
        minicbor_derive(&valid),
        "minicbor derive must accept the valid vector"
    );
    assert!(
        ciborium_serde(&valid),
        "ciborium serde must accept the valid vector"
    );
    assert!(ciborium_value(&valid));
    assert!(minicbor_derive_guarded(&valid));
    assert!(ours(&valid));
    // The derive types produce exactly our bytes for the valid value.
    assert_eq!(
        minicbor::to_vec(minicbor::decode::<MRecord>(&valid).unwrap()).unwrap(),
        valid
    );
    let mut out = Vec::new();
    ciborium::ser::into_writer(
        &ciborium::de::from_reader::<SRecord, _>(&valid[..]).unwrap(),
        &mut out,
    )
    .unwrap();
    assert_eq!(out, valid);

    let probes = probes();
    let mark = |accepted: bool| if accepted { "ACCEPTS" } else { "rejects" };
    let mut free = [0usize; 3];
    println!("| malformed input | minicbor derive | ciborium serde derive | ciborium Value | minicbor derive + guard | this spike |");
    println!("|---|---|---|---|---|---|");
    for (name, bytes) in &probes {
        let r = [
            minicbor_derive(bytes),
            ciborium_serde(bytes),
            ciborium_value(bytes),
            minicbor_derive_guarded(bytes),
            ours(bytes),
        ];
        println!(
            "| {name} | {} | {} | {} | {} | {} |",
            mark(r[0]),
            mark(r[1]),
            mark(r[2]),
            mark(r[3]),
            mark(r[4])
        );
        for (i, slot) in free.iter_mut().enumerate() {
            *slot += usize::from(!r[i]);
        }
        assert!(!r[4], "spike decoder must reject: {name}");
        if *name != "wrong struct_type string" {
            // (a schema constant is the caller's job in the derive recipe)
            assert!(!r[3], "guarded derive must reject: {name}");
        }
    }
    println!(
        "rejected for free, of {}: minicbor derive {}, ciborium serde derive {}, ciborium Value {}",
        probes.len(),
        free[0],
        free[1],
        free[2]
    );
    // Pinned so that a behaviour change in a crate update is noticed.
    assert_eq!(free, EXPECTED_FREE, "crate behaviour changed");
}

/// Measured with minicbor 2.3.1 / minicbor-derive 0.19.5 and ciborium 0.2.2; see RESULTS.md.
const EXPECTED_FREE: [usize; 3] = [11, 7, 3];

/// ciborium's `Value` decoder bounds recursion itself (default limit 256).
#[test]
fn ciborium_value_recursion_is_bounded() {
    let deep = [vec![0x81; 100_000], vec![0x00]].concat();
    assert!(ciborium::de::from_reader::<ciborium::Value, _>(&deep[..]).is_err());
}
