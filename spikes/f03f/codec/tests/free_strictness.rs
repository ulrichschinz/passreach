//! What do the candidate crates reject on their own?
//!
//! The same malformed vectors are fed to the idiomatic high-level API of each
//! crate (derive for minicbor, serde derive and `Value` for ciborium) and to this
//! spike's strict decoder: array-level faults on a `Record`, map-level faults on
//! a minimal `ItemBody` (the spec's outer structures are arrays; its maps are
//! integer-keyed). The printed matrix goes into RESULTS.md;
//! the assertions pin it, so a crate update that changes behaviour fails here.

mod common;
use common::*;
use f03f::Codec;
use f03f::own::Own;
use std::collections::BTreeMap;

// ---- minicbor-derive: arrays and integer-keyed maps are first-class

#[derive(Debug, PartialEq, minicbor::Encode, minicbor::Decode)]
#[cbor(array)]
struct MSealed {
    #[n(0)]
    #[cbor(with = "minicbor::bytes")]
    commit: [u8; 32],
    #[n(1)]
    #[cbor(with = "minicbor::bytes")]
    nonce: [u8; 24],
    #[n(2)]
    #[cbor(with = "minicbor::bytes")]
    ct: Vec<u8>,
}

/// Minimal `ItemBody` (required keys only) as an integer-keyed map.
#[derive(Debug, PartialEq, minicbor::Encode, minicbor::Decode)]
#[cbor(map)]
struct MBody {
    #[n(1)]
    schema_version: u64,
    #[n(2)]
    item_type: String,
    #[n(3)]
    name: String,
    #[n(10)]
    created_at: u64,
    #[n(11)]
    modified_at: u64,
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
    (Bs, Bs, Bs),
    (Bs, Bs, Bs),
);

/// serde derive has no integer-keyed structs; the closest idiom is a map type.
type SBody = BTreeMap<u64, ciborium::Value>;

#[derive(Clone, Copy, PartialEq)]
enum On {
    Record,
    Body,
}

fn minicbor_derive(on: On, b: &[u8]) -> bool {
    match on {
        On::Record => minicbor::decode::<MRecord>(b).is_ok(),
        On::Body => minicbor::decode::<MBody>(b).is_ok(),
    }
}

fn ciborium_serde(on: On, b: &[u8]) -> bool {
    match on {
        On::Record => ciborium::de::from_reader::<SRecord, _>(b).is_ok(),
        On::Body => ciborium::de::from_reader::<SBody, _>(b).is_ok(),
    }
}

fn ciborium_value(b: &[u8]) -> bool {
    ciborium::de::from_reader::<ciborium::Value, _>(b).is_ok()
}

/// The recipe that makes a lenient derive decoder strict: generic deterministic
/// validation first, then decode, then re-encode and compare.
fn minicbor_derive_guarded(on: On, b: &[u8]) -> bool {
    Codec::<Own>::validate(b).is_ok()
        && match on {
            On::Record => minicbor::decode::<MRecord>(b)
                .is_ok_and(|r| minicbor::to_vec(&r).is_ok_and(|out| out == b)),
            On::Body => minicbor::decode::<MBody>(b)
                .is_ok_and(|r| minicbor::to_vec(&r).is_ok_and(|out| out == b)),
        }
}

fn ours(on: On, b: &[u8]) -> bool {
    match on {
        On::Record => Codec::<Own>::decode_record(b).is_ok(),
        On::Body => Codec::<Own>::decode_item_body(b).is_ok(),
    }
}

fn body_items() -> Vec<(Vec<u8>, Vec<u8>)> {
    vec![
        (u(1), u(1)),
        (u(2), t("login")),
        (u(3), t("x")),
        (u(10), u(1_700_000_000)),
        (u(11), u(1_700_000_001)),
    ]
}

fn probes() -> Vec<(&'static str, On, Vec<u8>)> {
    let ri = record_items();
    let bp = body_items();
    let rec = |i: usize, x: Vec<u8>| (On::Record, arr(&with(&ri, i, x)));
    let r = |x: Vec<u8>| (On::Record, x);
    let body = |x: Vec<(Vec<u8>, Vec<u8>)>| (On::Body, map(&x));
    let huge = |major: u8| [vec![(major << 5) | 27, 0x10], vec![0; 7]].concat();
    let v: Vec<(&'static str, (On, Vec<u8>))> = vec![
        ("non-shortest integer", rec(4, vec![0x19, 0x00, 0x07])),
        (
            "non-shortest length",
            rec(2, [vec![0x58, 0x10], vec![0x11; 16]].concat()),
        ),
        (
            "indefinite-length array",
            r([vec![0x9f], ri.concat(), vec![0xff]].concat()),
        ),
        (
            "indefinite-length byte string",
            rec(2, [vec![0x5f], b(&[0x11; 16]), vec![0xff]].concat()),
        ),
        (
            "indefinite-length map (body)",
            (
                On::Body,
                [vec![0xbf], map(&bp)[1..].to_vec(), vec![0xff]].concat(),
            ),
        ),
        (
            "float where integer expected (7.0)",
            rec(4, vec![0xf9, 0x47, 0x00]),
        ),
        ("tag around a field (tag 1)", rec(4, tag(1, u(7)))),
        ("tag around the whole item (55799)", r(tag(55799, arr(&ri)))),
        ("trailing bytes", r([arr(&ri), vec![0x00]].concat())),
        (
            "extra array element",
            r(arr(&[ri.clone(), vec![u(0)]].concat())),
        ),
        ("missing last element", r(arr(&ri[..9]))),
        (
            "map keys out of order (body)",
            body(vec![
                bp[1].clone(),
                bp[0].clone(),
                bp[2].clone(),
                bp[3].clone(),
                bp[4].clone(),
            ]),
        ),
        (
            "duplicate map key (body)",
            body([bp.clone(), vec![bp[4].clone()]].concat()),
        ),
        (
            "non-shortest map key (body)",
            body(with(&bp, 3, (vec![0x18, 0x0a], u(1_700_000_000)))),
        ),
        (
            "text map key (body)",
            body([vec![(t("a"), u(0))], bp.clone()].concat()),
        ),
        ("missing required key (body)", body(bp[..4].to_vec())),
        (
            "array claims 2^60 elements",
            r([huge(4), ri.concat()].concat()),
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
        ("revision 0 (spec: revision >= 1)", rec(4, u(0))),
        (
            "wrapped key ciphertext 47 bytes (spec: 48)",
            rec(8, sealed(&[0xaa; 47])),
        ),
    ];
    v.into_iter().map(|(n, (on, b))| (n, on, b)).collect()
}

#[test]
fn strictness_matrix() {
    let valid = arr(&record_items());
    let valid_body = map(&body_items());
    for (on, v) in [(On::Record, &valid), (On::Body, &valid_body)] {
        assert!(
            minicbor_derive(on, v),
            "minicbor derive must accept the valid vector"
        );
        assert!(
            ciborium_serde(on, v),
            "ciborium serde must accept the valid vector"
        );
        assert!(ciborium_value(v));
        assert!(minicbor_derive_guarded(on, v));
        assert!(ours(on, v));
    }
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
    println!(
        "| malformed input | minicbor derive | ciborium serde derive | ciborium Value | minicbor derive + guard | this spike |"
    );
    println!("|---|---|---|---|---|---|");
    for (name, on, bytes) in &probes {
        let on = *on;
        let r = [
            minicbor_derive(on, bytes),
            ciborium_serde(on, bytes),
            ciborium_value(bytes),
            minicbor_derive_guarded(on, bytes),
            ours(on, bytes),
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
        if !name.starts_with("wrong struct_type") && !name.contains("(spec:") {
            // (schema constants and value ranges are the caller's job in the derive recipe)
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
const EXPECTED_FREE: [usize; 3] = [13, 7, 3];

/// ciborium's `Value` decoder bounds recursion itself (default limit 256).
#[test]
fn ciborium_value_recursion_is_bounded() {
    let deep = [vec![0x81; 100_000], vec![0x00]].concat();
    assert!(ciborium::de::from_reader::<ciborium::Value, _>(&deep[..]).is_err());
}
