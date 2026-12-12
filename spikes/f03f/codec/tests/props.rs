//! Property tests: the two identities, for every backend, plus agreement between backends.
//!
//! 1. `decode(encode(x)) == x` for every value the encoder accepts.
//! 2. `encode(decode(b)) == b` for every byte string the decoder accepts
//!    (valid encodings, mutated encodings and random bytes).

mod common;
use common::{b, head, n, t, tag, u};
use f03f::cib::Cib;
use f03f::mini::Mini;
use f03f::own::Own;
use f03f::*;
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;

// ------------------------------------------------------------ generators

/// Arbitrary deterministic CBOR item, encoded by the test's own builder.
#[derive(Debug, Clone)]
enum V {
    U(u64),
    N(u64),
    B(Vec<u8>),
    T(String),
    Bool(bool),
    Null,
    A(Vec<V>),
    M(Vec<(K, V)>),
    Embedded(Box<V>),
}

#[derive(Debug, Clone)]
enum K {
    U(u64),
    B(Vec<u8>),
}

fn enc_k(k: &K) -> Vec<u8> {
    match k {
        K::U(v) => u(*v),
        K::B(v) => b(v),
    }
}

fn enc(v: &V) -> Vec<u8> {
    match v {
        V::U(x) => u(*x),
        V::N(x) => n(*x),
        V::B(x) => b(x),
        V::T(x) => t(x),
        V::Bool(x) => vec![if *x { 0xf5 } else { 0xf4 }],
        V::Null => vec![0xf6],
        V::A(xs) => [head(4, xs.len() as u64), xs.iter().flat_map(enc).collect()].concat(),
        V::M(ps) => {
            let mut e: Vec<(Vec<u8>, Vec<u8>)> =
                ps.iter().map(|(k, v)| (enc_k(k), enc(v))).collect();
            e.sort();
            e.dedup_by(|a, b| a.0 == b.0);
            let mut out = head(5, e.len() as u64);
            for (k, v) in e {
                out.extend(k);
                out.extend(v);
            }
            out
        }
        V::Embedded(x) => tag(24, b(&enc(x))),
    }
}

/// Integers clustered around the width boundaries.
fn int() -> impl Strategy<Value = u64> {
    prop_oneof![
        0u64..=30,
        250u64..=260,
        65530u64..=65540,
        0xffff_fff0u64..=0x1_0000_0010,
        (u64::MAX - 3)..=u64::MAX,
        any::<u64>(),
    ]
}

/// Map entries: all keys unsigned integers, or all 16-byte ids (profile rule 5).
fn entries<S: Strategy<Value = V> + Clone>(inner: S) -> impl Strategy<Value = Vec<(K, V)>> {
    prop_oneof![
        vec((int().prop_map(K::U), inner.clone()), 0..5),
        vec(
            (any::<[u8; 16]>().prop_map(|x| K::B(x.to_vec())), inner),
            0..5
        ),
    ]
}

fn leaf() -> impl Strategy<Value = V> {
    prop_oneof![
        int().prop_map(V::U),
        int().prop_map(V::N),
        vec(any::<u8>(), 0..40).prop_map(V::B),
        ".{0,12}".prop_map(V::T),
        any::<bool>().prop_map(V::Bool),
        Just(V::Null),
    ]
}

fn value() -> impl Strategy<Value = V> {
    leaf().prop_recursive(4, 24, 5, |inner| {
        prop_oneof![
            vec(inner.clone(), 0..5).prop_map(V::A),
            entries(inner.clone()).prop_map(V::M),
            inner.prop_map(|v| V::Embedded(Box::new(v))),
        ]
    })
}

fn raw(v: &V) -> RawCbor {
    Codec::<Own>::raw(&enc(v)).expect("generator emits deterministic CBOR")
}

/// Unknown entries: integer keys outside `1..=known_max` and other than 99
/// (open maps are `* uint => any`).
fn unknown(known_max: u64) -> impl Strategy<Value = Unknown> {
    let free = move |x: &u64| (*x == 0 || *x > known_max) && *x != 99;
    let k = prop_oneof![
        Just(K::U(0)),
        (known_max + 1..known_max + 40)
            .prop_filter("typed key", free)
            .prop_map(K::U),
        int().prop_filter("typed key", free).prop_map(K::U),
    ];
    btree_map(
        k.prop_map(|k| Codec::<Own>::raw(&enc_k(&k)).unwrap()),
        value().prop_map(|v| raw(&v)),
        0..4,
    )
}

fn opt<S: Strategy>(s: S) -> impl Strategy<Value = Option<S::Value>>
where
    S::Value: Clone,
{
    proptest::option::weighted(0.7, s)
}

fn text() -> impl Strategy<Value = String> {
    ".{0,24}"
}

fn kind() -> impl Strategy<Value = FieldKind> {
    prop_oneof![
        (0usize..KnownKind::ALL.len()).prop_map(|i| FieldKind::Known(KnownKind::ALL[i].0)),
        text()
            .prop_filter("known kind", |s| KnownKind::from_name(s).is_none())
            .prop_map(FieldKind::Unknown),
        // looks almost like a known kind
        Just(FieldKind::Unknown("Password".into())),
        Just(FieldKind::Unknown("linked ".into())),
    ]
}

fn field_value() -> impl Strategy<Value = FieldValue> {
    prop_oneof![
        text().prop_map(FieldValue::Text),
        any::<bool>().prop_map(FieldValue::Bool),
        value()
            .prop_filter("has typed form", |v| !matches!(v, V::T(_) | V::Bool(_)))
            .prop_map(|v| FieldValue::Other(raw(&v))),
    ]
}

fn field() -> impl Strategy<Value = Field> {
    (
        any::<[u8; 8]>(),
        kind(),
        text(),
        field_value(),
        any::<bool>(),
        opt(opt(text())),
        unknown(6),
    )
        .prop_map(
            |(field_id, kind, label, value, sensitive, section, unknown)| Field {
                field_id,
                kind,
                label,
                value,
                sensitive,
                section,
                unknown,
            },
        )
}

fn uri() -> impl Strategy<Value = Uri> {
    let m = prop_oneof![
        (0usize..MatchMode::ALL.len()).prop_map(|i| UriMatch::Known(MatchMode::ALL[i].0)),
        text()
            .prop_filter("known mode", |s| MatchMode::from_name(s).is_none())
            .prop_map(UriMatch::Unknown),
    ];
    (text(), opt(m), unknown(2)).prop_map(|(uri, match_mode, unknown)| Uri {
        uri,
        match_mode,
        unknown,
    })
}

fn item_body() -> impl Strategy<Value = ItemBody> {
    (
        (
            int(),
            text(),
            text(),
            opt(vec(field(), 0..4).prop_map(unique_ids)),
            opt(vec(uri(), 0..3)),
        ),
        (
            opt(vec(text(), 0..4)),
            opt(text()),
            opt(any::<bool>()),
            opt(any::<bool>()),
        ),
        (
            int(),
            int(),
            opt(opt(int())),
            opt(any::<bool>()),
            unknown(18),
        ),
    )
        .prop_map(|(a, b, c)| ItemBody {
            schema_version: a.0,
            item_type: a.1,
            name: a.2,
            fields: a.3,
            uris: a.4,
            tags: b.0,
            notes: b.1,
            favorite: b.2,
            reprompt: b.3,
            created_at: c.0,
            modified_at: c.1,
            trashed_at: c.2,
            archived: c.3,
            unknown: c.4,
        })
}

/// Field ids must be unique within an item (spec rule item-field-ids-unique).
fn unique_ids(mut fields: Vec<Field>) -> Vec<Field> {
    let mut seen = std::collections::BTreeSet::new();
    fields.retain(|f| seen.insert(f.field_id));
    fields
}

fn suite() -> impl Strategy<Value = Suite> {
    Just(Suite::Draft)
}

/// `ct_len`: a fixed length (sealed key) or one of the first padding steps (sealed body).
fn sealed(ct_len: impl Strategy<Value = usize>) -> impl Strategy<Value = Sealed> {
    (any::<[u8; 32]>(), any::<[u8; 24]>(), ct_len, any::<u8>()).prop_map(
        |(commit, nonce, len, x)| Sealed {
            commit,
            nonce,
            ct: vec![x; len],
        },
    )
}

fn body_len() -> impl Strategy<Value = usize> {
    prop_oneof![
        Just(528usize),
        Just(1040),
        Just(2064),
        Just(16400),
        Just(32784)
    ]
}

fn record() -> impl Strategy<Value = Record> {
    (
        (
            suite(),
            any::<Id>(),
            any::<Id>(),
            int().prop_map(|r| r.max(1)),
            proptest::option::of(int()),
        ),
        (
            prop_oneof![Just(RecordKind::Item), Just(RecordKind::Tombstone)],
            any::<u32>(),
            sealed(Just(48usize)),
            sealed(body_len()),
        ),
    )
        .prop_map(|(a, b)| {
            let mut sealed_body = b.3;
            if b.0 == RecordKind::Tombstone {
                sealed_body.ct.truncate(528);
            }
            Record {
                suite: a.0,
                vault_id: a.1,
                item_id: a.2,
                revision: a.3,
                // 1 <= base < revision, or null
                base_revision: a.4.map(|x| x % a.3).filter(|x| *x > 0),
                kind: b.0,
                epoch: b.1,
                wrapped_item_key: b.2,
                sealed_body,
            }
        })
}

fn commit() -> impl Strategy<Value = Commit> {
    // btree_map keys: ops sorted by item_id and unique
    let ops = btree_map(
        any::<Id>(),
        (int().prop_map(|r| r.max(1)), any::<Hash>()),
        0..30,
    )
    .prop_map(|m| {
        m.into_iter()
            .map(|(item_id, (revision, record_hash))| Op {
                item_id,
                revision,
                record_hash,
            })
            .collect::<Vec<_>>()
    });
    (
        (
            suite(),
            any::<Id>(),
            int(),
            any::<Hash>(),
            any::<u32>(),
            any::<Id>(),
            any::<Id>(),
            0u64..=9999,
        ),
        (
            ops,
            proptest::collection::btree_set(any::<Id>(), 0..30),
            any::<Hash>(),
            int(),
        ),
    )
        .prop_map(|(a, b)| {
            let mut parent_hash = a.3;
            if a.2 == 0 {
                parent_hash = [0; 32];
            } else if parent_hash == [0; 32] {
                parent_hash[0] = 1;
            }
            let purged =
                b.1.into_iter()
                    .filter(|p| !b.0.iter().any(|o| o.item_id == *p))
                    .collect();
            Commit {
                suite: a.0,
                vault_id: a.1,
                counter: a.2,
                parent_hash,
                epoch: a.4,
                author_account_id: a.5,
                author_device_id: a.6,
                author_chain_seq: a.7,
                ops: b.0,
                purged,
                state_root: b.2,
                time: b.3,
            }
        })
}

fn heads() -> impl Strategy<Value = VaultHeads> {
    btree_map(
        any::<Id>(),
        (int(), any::<Hash>()).prop_map(|(counter, commit_hash)| Head {
            counter,
            commit_hash,
        }),
        0..12,
    )
    .prop_map(VaultHeads)
}

/// One of: untouched, one byte changed, one byte inserted, one byte removed, truncated, bit flipped.
fn mutated(bytes: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
    let len = bytes.len().max(1);
    (0u8..7, 0..len, any::<u8>(), 0u8..8).prop_map(move |(how, at, x, bit)| {
        let mut v = bytes.clone();
        if v.is_empty() {
            return vec![x];
        }
        match how {
            0 => {}
            1 => v[at] = x,
            2 => v.insert(at, x),
            3 => {
                v.remove(at);
            }
            4 => v.truncate(at),
            5 => v[at] ^= 1 << bit,
            _ => v[at] = v[at].wrapping_add(1),
        }
        v
    })
}

// ------------------------------------------------------------ checks

/// Identity 2 for one byte string, on all four structures and all three backends,
/// plus agreement between the backends.
fn check_bytes(bytes: &[u8]) -> Result<(), TestCaseError> {
    macro_rules! structure {
        ($dec:ident, $enc:ident) => {{
            let a = Codec::<Own>::$dec(bytes);
            let m = Codec::<Mini>::$dec(bytes);
            let c = Codec::<Cib>::$dec(bytes);
            prop_assert_eq!(
                a.is_ok(),
                m.is_ok(),
                "own {:?} / minicbor {:?}",
                a.as_ref().err(),
                m.as_ref().err()
            );
            prop_assert_eq!(
                a.is_ok(),
                c.is_ok(),
                "own {:?} / ciborium {:?}",
                a.as_ref().err(),
                c.as_ref().err()
            );
            if let (Ok(a), Ok(m), Ok(c)) = (a, m, c) {
                prop_assert_eq!(&a, &m);
                prop_assert_eq!(&a, &c);
                prop_assert_eq!(&Codec::<Own>::$enc(&a).unwrap()[..], bytes);
                prop_assert_eq!(&Codec::<Mini>::$enc(&a).unwrap()[..], bytes);
                prop_assert_eq!(&Codec::<Cib>::$enc(&a).unwrap()[..], bytes);
            }
        }};
    }
    structure!(decode_record, encode_record);
    structure!(decode_commit, encode_commit);
    structure!(decode_vault_heads, encode_vault_heads);
    structure!(decode_item_body, encode_item_body);
    let v = Codec::<Own>::validate(bytes).is_ok();
    prop_assert_eq!(v, Codec::<Mini>::validate(bytes).is_ok());
    prop_assert_eq!(v, Codec::<Cib>::validate(bytes).is_ok());
    Ok(())
}

/// Identity 1 for one value on all backends; returns the encoding.
macro_rules! value_roundtrip {
    ($x:expr, $dec:ident, $enc:ident) => {{
        let bytes = Codec::<Own>::$enc(&$x).unwrap();
        prop_assert_eq!(&Codec::<Mini>::$enc(&$x).unwrap(), &bytes);
        prop_assert_eq!(&Codec::<Cib>::$enc(&$x).unwrap(), &bytes);
        prop_assert_eq!(&Codec::<Own>::$dec(&bytes).unwrap(), &$x);
        prop_assert_eq!(&Codec::<Mini>::$dec(&bytes).unwrap(), &$x);
        prop_assert_eq!(&Codec::<Cib>::$dec(&bytes).unwrap(), &$x);
        bytes
    }};
}

fn cases(n: u32) -> ProptestConfig {
    ProptestConfig {
        cases: n,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cases(1500))]

    #[test]
    fn record_value_roundtrip(x in record()) {
        value_roundtrip!(x, decode_record, encode_record);
    }

    #[test]
    fn commit_value_roundtrip(x in commit()) {
        value_roundtrip!(x, decode_commit, encode_commit);
    }

    #[test]
    fn heads_value_roundtrip(x in heads()) {
        value_roundtrip!(x, decode_vault_heads, encode_vault_heads);
    }

    #[test]
    fn item_body_value_roundtrip(x in item_body()) {
        value_roundtrip!(x, decode_item_body, encode_item_body);
    }

    /// Any deterministic item survives as an unknown body entry, byte for byte.
    #[test]
    fn arbitrary_unknown_value_survives(v in value(), k in 19u64..100_000, name in text()) {
        prop_assume!(k != 99);
        let raw_value = enc(&v);
        let required = |name: &str| vec![(u(1), u(1)), (u(2), t("login")), (u(3), t(name)), (u(10), u(0)), (u(11), u(0))];
        let bytes = common::map(&[required("n"), vec![(u(k), raw_value.clone())]].concat());
        for (dec, encode) in [
            (Codec::<Own>::decode_item_body as fn(&[u8]) -> _, Codec::<Own>::encode_item_body as fn(&ItemBody) -> _),
            (Codec::<Mini>::decode_item_body, Codec::<Mini>::encode_item_body),
            (Codec::<Cib>::decode_item_body, Codec::<Cib>::encode_item_body),
        ] {
            let mut body = dec(&bytes).unwrap();
            prop_assert_eq!(encode(&body).unwrap(), bytes.clone());
            body.name = name.clone();
            let out = encode(&body).unwrap();
            prop_assert_eq!(out, common::map(&[required(&name), vec![(u(k), raw_value.clone())]].concat()));
        }
    }
}

proptest! {
    #![proptest_config(cases(4000))]

    #[test]
    fn mutated_record_bytes(bytes in record().prop_flat_map(|x| mutated(Codec::<Own>::encode_record(&x).unwrap()))) {
        check_bytes(&bytes)?;
    }

    #[test]
    fn mutated_commit_bytes(bytes in commit().prop_flat_map(|x| mutated(Codec::<Own>::encode_commit(&x).unwrap()))) {
        check_bytes(&bytes)?;
    }

    #[test]
    fn mutated_heads_bytes(bytes in heads().prop_flat_map(|x| mutated(Codec::<Own>::encode_vault_heads(&x).unwrap()))) {
        check_bytes(&bytes)?;
    }

    #[test]
    fn mutated_item_body_bytes(bytes in item_body().prop_flat_map(|x| mutated(Codec::<Own>::encode_item_body(&x).unwrap()))) {
        check_bytes(&bytes)?;
    }

    #[test]
    fn mutated_arbitrary_cbor(bytes in value().prop_flat_map(|v| mutated(enc(&v)))) {
        check_bytes(&bytes)?;
    }

    #[test]
    fn random_bytes(bytes in vec(any::<u8>(), 0..64)) {
        check_bytes(&bytes)?;
    }

    /// Short inputs made only of bytes that start CBOR items: reaches deeper than uniform noise.
    #[test]
    fn random_cbor_like_bytes(bytes in vec(prop_oneof![
        Just(0xa1u8), Just(0xa2), Just(0x81), Just(0x82), Just(0x01), Just(0x03), Just(0x04), Just(0x18),
        Just(0x41), Just(0x48), Just(0x50), Just(0x61), Just(0xd8), Just(0xf6), Just(0xf5), Just(0x20), any::<u8>()
    ], 0..24)) {
        check_bytes(&bytes)?;
    }
}
