//! Round trips, rejection table, unknown-key preservation — for all backends.

mod common;
use common::*;
use f03f::{Backend, Codec, Error, *};

fn roundtrips<B: Backend>() {
    let bytes = arr(&record_items());
    let r = Codec::<B>::decode_record(&bytes).unwrap();
    assert_eq!(r, record_value());
    assert_eq!(Codec::<B>::encode_record(&r).unwrap(), bytes);

    // base_revision = null, tombstone, suite 1
    let items = with(
        &with(&with(&record_items(), 5, vec![NULL]), 6, u(1)),
        0,
        u(1),
    );
    let bytes = arr(&items);
    let r = Codec::<B>::decode_record(&bytes).unwrap();
    assert_eq!(
        (r.base_revision, r.kind, r.suite),
        (None, RecordKind::Tombstone, Suite::Pr1)
    );
    assert_eq!(Codec::<B>::encode_record(&r).unwrap(), bytes);

    for ops in [0usize, 1, 23, 24, 255, 256, 500] {
        let bytes = arr(&commit_items(ops));
        let c = Codec::<B>::decode_commit(&bytes).unwrap();
        assert_eq!(c, commit_value(ops));
        assert_eq!(Codec::<B>::encode_commit(&c).unwrap(), bytes);
    }

    let bytes = map(&heads_pairs());
    let h = Codec::<B>::decode_vault_heads(&bytes).unwrap();
    assert_eq!(h.0.len(), 2);
    assert_eq!(h.0[&[0x02; 16]].counter, 300);
    assert_eq!(Codec::<B>::encode_vault_heads(&h).unwrap(), bytes);
    assert_eq!(
        Codec::<B>::decode_vault_heads(&[0xa0]).unwrap(),
        VaultHeads::default()
    );

    let bytes = map(&body_pairs());
    let body = Codec::<B>::decode_item_body(&bytes).unwrap();
    assert_eq!(body.name.as_deref(), Some("Beispiel"));
    assert_eq!(body.trashed_at, Some(None));
    let f = &body.fields.as_ref().unwrap()[0];
    assert_eq!(f.kind, Some(FieldKind::Known(KnownKind::Password)));
    assert_eq!(f.value, Some(FieldValue::Text("hunter2".into())));
    assert_eq!(f.section, Some(None));
    assert_eq!(
        body.uris.as_ref().unwrap()[0].match_mode,
        Some(UriMatch::Known(MatchMode::Domain))
    );
    assert!(body.unknown.is_empty());
    assert_eq!(Codec::<B>::encode_item_body(&body).unwrap(), bytes);
    // empty body
    assert_eq!(
        Codec::<B>::decode_item_body(&[0xa0]).unwrap(),
        ItemBody::default()
    );
    assert_eq!(
        Codec::<B>::encode_item_body(&ItemBody::default()).unwrap(),
        [0xa0]
    );
}

#[test]
fn round_trips() {
    for_backends!(roundtrips);
}

#[derive(Clone, Copy, Debug)]
enum S {
    Record,
    Commit,
    Heads,
    Body,
}

fn decode<B: Backend>(s: S, bytes: &[u8]) -> Result<(), Error> {
    match s {
        S::Record => Codec::<B>::decode_record(bytes).map(drop),
        S::Commit => Codec::<B>::decode_commit(bytes).map(drop),
        S::Heads => Codec::<B>::decode_vault_heads(bytes).map(drop),
        S::Body => Codec::<B>::decode_item_body(bytes).map(drop),
    }
}

/// Array head + items, where the head is given verbatim.
fn raw_arr(head: &[u8], items: &[Vec<u8>]) -> Vec<u8> {
    [head.to_vec(), items.concat()].concat()
}

fn rec(i: usize, x: Vec<u8>) -> Vec<u8> {
    arr(&with(&record_items(), i, x))
}

fn rec_sealed(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    rec(8, map(&pairs))
}

fn com(i: usize, x: Vec<u8>) -> Vec<u8> {
    arr(&with(&commit_items(2), i, x))
}

/// Body with one extra unknown entry `20: value`.
fn body_unknown(value: Vec<u8>) -> Vec<u8> {
    let mut p = body_pairs();
    p.push((u(20), value));
    map(&p)
}

const HUGE: [u8; 8] = [0x10, 0, 0, 0, 0, 0, 0, 0]; // 2^60

fn huge(major: u8) -> Vec<u8> {
    [vec![(major << 5) | 27], HUGE.to_vec()].concat()
}

/// Every case is a single-fault vector: valid bytes with exactly one rule broken.
fn rejection_table() -> Vec<(&'static str, S, Vec<u8>, Error)> {
    use Error::*;
    let ri = record_items();
    let sp = sealed_pairs(&[0xaa; 48]);
    let mut v: Vec<(&'static str, S, Vec<u8>, Error)> = vec![
        // --- framing
        ("empty input", S::Record, vec![], Truncated),
        (
            "trailing byte",
            S::Record,
            [arr(&ri), vec![0x00]].concat(),
            TrailingBytes,
        ),
        (
            "last byte cut",
            S::Record,
            {
                let mut x = arr(&ri);
                x.pop();
                x
            },
            Truncated,
        ),
        (
            "cut inside an integer head",
            S::Heads,
            [vec![0xa1], b(&[1; 16]), vec![0x82, 0x19, 0x01]].concat(),
            Truncated,
        ),
        // --- shortest form
        (
            "array head 1 byte too long",
            S::Record,
            raw_arr(&[0x98, 0x0a], &ri),
            NonShortest,
        ),
        (
            "suite as 0x18 0x00",
            S::Record,
            rec(0, vec![0x18, 0x00]),
            NonShortest,
        ),
        (
            "revision 2-byte form of 7",
            S::Record,
            rec(4, vec![0x19, 0x00, 0x07]),
            NonShortest,
        ),
        (
            "revision 4-byte form of 256",
            S::Record,
            rec(4, vec![0x1a, 0, 0, 1, 0]),
            NonShortest,
        ),
        (
            "revision 8-byte form of 2^16",
            S::Record,
            rec(4, vec![0x1b, 0, 0, 0, 0, 0, 1, 0, 0]),
            NonShortest,
        ),
        (
            "bstr length 0x58 0x10",
            S::Record,
            rec(2, [vec![0x58, 0x10], vec![0x11; 16]].concat()),
            NonShortest,
        ),
        (
            "text length 0x78 0x06",
            S::Record,
            rec(1, [vec![0x78, 0x06], b"record".to_vec()].concat()),
            NonShortest,
        ),
        (
            "map head 0xb8 0x03",
            S::Record,
            rec(8, [vec![0xb8, 0x03], map(&sp)[1..].to_vec()].concat()),
            NonShortest,
        ),
        (
            "map key 0x18 0x01",
            S::Record,
            rec_sealed(with(&sp, 0, (vec![0x18, 0x01], b(&[0xc0; 32])))),
            NonShortest,
        ),
        // --- indefinite lengths
        (
            "indefinite array",
            S::Record,
            [raw_arr(&[0x9f], &ri), vec![0xff]].concat(),
            IndefiniteLength,
        ),
        (
            "indefinite bstr",
            S::Record,
            rec(2, [vec![0x5f], b(&[0x11; 16]), vec![0xff]].concat()),
            IndefiniteLength,
        ),
        (
            "indefinite text",
            S::Record,
            rec(1, [vec![0x7f], t("record"), vec![0xff]].concat()),
            IndefiniteLength,
        ),
        (
            "indefinite map",
            S::Record,
            rec(8, [vec![0xbf], map(&sp)[1..].to_vec(), vec![0xff]].concat()),
            IndefiniteLength,
        ),
        // --- floats, tags, simple values, reserved bytes
        (
            "half float",
            S::Record,
            rec(4, vec![0xf9, 0x3c, 0x00]),
            Float,
        ),
        (
            "single float",
            S::Record,
            rec(4, vec![0xfa, 0x3f, 0x80, 0, 0]),
            Float,
        ),
        (
            "double float",
            S::Record,
            rec(4, vec![0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0]),
            Float,
        ),
        (
            "tag 2 bignum",
            S::Record,
            rec(4, tag(2, b(&[7]))),
            ForbiddenTag,
        ),
        (
            "tag 0 date",
            S::Record,
            rec(1, tag(0, t("record"))),
            ForbiddenTag,
        ),
        (
            "tag 55799 self-described",
            S::Record,
            tag(55799, arr(&ri)),
            ForbiddenTag,
        ),
        (
            "tag 24 where bstr is expected",
            S::Record,
            rec(2, tag(24, b(&[0x11; 16]))),
            WrongType,
        ),
        ("undefined", S::Record, rec(5, vec![0xf7]), SimpleValue),
        (
            "simple(32)",
            S::Record,
            rec(5, vec![0xf8, 0x20]),
            SimpleValue,
        ),
        ("simple(0)", S::Record, rec(5, vec![0xe0]), SimpleValue),
        ("reserved info 28", S::Record, rec(4, vec![0x1c]), Malformed),
        ("stray break", S::Record, rec(4, vec![0xff]), Malformed),
        // --- closed schema: array
        ("9 elements", S::Record, arr(&ri[..9]), WrongLength),
        (
            "11 elements",
            S::Record,
            arr(&[ri.clone(), vec![u(0)]].concat()),
            WrongLength,
        ),
        (
            "map instead of array",
            S::Record,
            map(&[(u(0), t("record"))]),
            WrongType,
        ),
        ("unknown suite", S::Record, rec(0, u(2)), UnsupportedSuite),
        (
            "struct_type of another structure",
            S::Record,
            rec(1, t("commit")),
            WrongStructType,
        ),
        (
            "struct_type as bstr",
            S::Record,
            rec(1, b(b"record")),
            WrongType,
        ),
        (
            "struct_type invalid UTF-8",
            S::Record,
            rec(1, vec![0x66, b'r', b'e', 0xff, b'o', b'r', b'd']),
            InvalidUtf8,
        ),
        (
            "vault_id 15 bytes",
            S::Record,
            rec(2, b(&[0x11; 15])),
            WrongLength,
        ),
        (
            "vault_id 17 bytes",
            S::Record,
            rec(2, b(&[0x11; 17])),
            WrongLength,
        ),
        ("revision negative", S::Record, rec(4, n(0)), WrongType),
        (
            "base_revision false",
            S::Record,
            rec(5, vec![0xf4]),
            WrongType,
        ),
        ("kind 2", S::Record, rec(6, u(2)), InvalidValue),
        ("epoch 2^32", S::Record, rec(7, u(1 << 32)), IntRange),
        // --- closed schema: integer-keyed map
        (
            "unknown key 4",
            S::Record,
            rec_sealed([sp.clone(), vec![(u(4), u(0))]].concat()),
            UnknownKey,
        ),
        (
            "unknown key 0",
            S::Record,
            rec_sealed([vec![(u(0), u(0))], sp.clone()].concat()),
            UnknownKey,
        ),
        (
            "keys 2,1,3",
            S::Record,
            rec_sealed(vec![sp[1].clone(), sp[0].clone(), sp[2].clone()]),
            KeyOrder,
        ),
        (
            "keys 1,3,2",
            S::Record,
            rec_sealed(vec![sp[0].clone(), sp[2].clone(), sp[1].clone()]),
            KeyOrder,
        ),
        (
            "duplicate key 1",
            S::Record,
            rec_sealed(vec![
                sp[0].clone(),
                sp[0].clone(),
                sp[1].clone(),
                sp[2].clone(),
            ]),
            DuplicateKey,
        ),
        (
            "duplicate last key",
            S::Record,
            rec_sealed(vec![
                sp[0].clone(),
                sp[1].clone(),
                sp[2].clone(),
                sp[2].clone(),
            ]),
            DuplicateKey,
        ),
        (
            "missing key 3",
            S::Record,
            rec_sealed(sp[..2].to_vec()),
            MissingKey,
        ),
        (
            "text key",
            S::Record,
            rec_sealed([sp.clone(), vec![(t("x"), u(0))]].concat()),
            KeyType,
        ),
        (
            "negative key",
            S::Record,
            rec_sealed([sp.clone(), vec![(n(0), u(0))]].concat()),
            KeyType,
        ),
        (
            "bstr key in int-keyed map",
            S::Record,
            rec_sealed([sp.clone(), vec![(b(&[1]), u(0))]].concat()),
            KeyType,
        ),
        (
            "nonce 23 bytes",
            S::Record,
            rec_sealed(with(&sp, 1, (u(2), b(&[0x4e; 23])))),
            WrongLength,
        ),
        (
            "sealed is an array",
            S::Record,
            rec(8, arr(&[b(&[0xc0; 32]), b(&[0x4e; 24]), b(&[1])])),
            WrongType,
        ),
        // --- length claims
        (
            "array claims 2^60",
            S::Record,
            raw_arr(&huge(4), &ri),
            LengthExceeded,
        ),
        (
            "bstr claims 2^60",
            S::Record,
            rec(2, [huge(2), vec![0x11; 16]].concat()),
            Truncated,
        ),
        (
            "text claims 2^60",
            S::Record,
            rec(1, [huge(3), b"record".to_vec()].concat()),
            Truncated,
        ),
        (
            "sealed map claims 2^60",
            S::Record,
            rec(8, [huge(5), map(&sp)[1..].to_vec()].concat()),
            LengthExceeded,
        ),
        (
            "array claims 2^64-1",
            S::Record,
            raw_arr(&[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], &ri),
            LengthExceeded,
        ),
        // --- commit
        (
            "commit trailing byte",
            S::Commit,
            [arr(&commit_items(2)), vec![0xf6]].concat(),
            TrailingBytes,
        ),
        (
            "commit with record struct_type",
            S::Commit,
            com(1, t("record")),
            WrongStructType,
        ),
        (
            "501 ops",
            S::Commit,
            arr(&commit_items(501)),
            LengthExceeded,
        ),
        (
            "ops claims 2^60",
            S::Commit,
            com(9, [huge(4), arr(&op_items(1))].concat()),
            LengthExceeded,
        ),
        (
            "op with 2 elements",
            S::Commit,
            com(9, arr(&[arr(&op_items(1)[..2])])),
            WrongLength,
        ),
        (
            "op with 4 elements",
            S::Commit,
            com(9, arr(&[arr(&[op_items(1), vec![u(0)]].concat())])),
            WrongLength,
        ),
        (
            "op hash 31 bytes",
            S::Commit,
            com(9, arr(&[arr(&[b(&[1; 16]), u(1), b(&[2; 31])])])),
            WrongLength,
        ),
        (
            "ops indefinite",
            S::Commit,
            com(9, [vec![0x9f], arr(&op_items(1)), vec![0xff]].concat()),
            IndefiniteLength,
        ),
        (
            "501 purged",
            S::Commit,
            com(10, arr(&vec![b(&[0x66; 16]); 501])),
            LengthExceeded,
        ),
        (
            "purged id as text",
            S::Commit,
            com(10, arr(&[t("0123456789abcdef")])),
            WrongType,
        ),
        ("time as text", S::Commit, com(12, t("now")), WrongType),
        (
            "time as float",
            S::Commit,
            com(12, vec![0xfb, 0x41, 0xda, 0xc6, 0xd7, 0xd0, 0, 0, 0]),
            Float,
        ),
        (
            "counter non-shortest",
            S::Commit,
            com(3, vec![0x18, 0x17]),
            NonShortest,
        ),
        (
            "commit 12 elements",
            S::Commit,
            arr(&commit_items(2)[..12]),
            WrongLength,
        ),
        // --- vault_heads (16-byte-ID keys)
        (
            "heads keys descending",
            S::Heads,
            map(&[heads_pairs()[1].clone(), heads_pairs()[0].clone()]),
            KeyOrder,
        ),
        (
            "heads duplicate key",
            S::Heads,
            map(&[heads_pairs()[0].clone(), heads_pairs()[0].clone()]),
            DuplicateKey,
        ),
        (
            "heads key 15 bytes",
            S::Heads,
            map(&[(b(&[1; 15]), head_value(1))]),
            WrongLength,
        ),
        (
            "heads integer key",
            S::Heads,
            map(&[(u(1), head_value(1))]),
            KeyType,
        ),
        (
            "heads text key",
            S::Heads,
            map(&[(t("0123456789abcdef"), head_value(1))]),
            KeyType,
        ),
        (
            "heads claims 2^60",
            S::Heads,
            [huge(5), map(&heads_pairs())[1..].to_vec()].concat(),
            LengthExceeded,
        ),
        (
            "heads indefinite",
            S::Heads,
            [vec![0xbf], map(&heads_pairs())[1..].to_vec(), vec![0xff]].concat(),
            IndefiniteLength,
        ),
        (
            "head value 3 elements",
            S::Heads,
            map(&[(b(&[1; 16]), arr(&[u(1), b(&[9; 32]), u(0)]))]),
            WrongLength,
        ),
        (
            "heads trailing",
            S::Heads,
            [map(&heads_pairs()), vec![0xa0]].concat(),
            TrailingBytes,
        ),
        (
            "heads odd pair count",
            S::Heads,
            [
                vec![0xa2],
                heads_pairs()[0].0.clone(),
                heads_pairs()[0].1.clone(),
                heads_pairs()[1].0.clone(),
            ]
            .concat(),
            Truncated,
        ),
        // --- item body: open schema, but still deterministic
        ("body is an array", S::Body, arr(&[u(1)]), WrongType),
        (
            "body trailing",
            S::Body,
            [map(&body_pairs()), vec![0x00]].concat(),
            TrailingBytes,
        ),
        (
            "body keys 3 before 1",
            S::Body,
            map(&[(u(3), t("a")), (u(1), u(1))]),
            KeyOrder,
        ),
        (
            "body duplicate known key",
            S::Body,
            map(&[(u(3), t("a")), (u(3), t("b"))]),
            DuplicateKey,
        ),
        (
            "body duplicate unknown key",
            S::Body,
            map(&[(u(50), u(1)), (u(50), u(2))]),
            DuplicateKey,
        ),
        (
            "body unknown key before known",
            S::Body,
            map(&[(u(50), u(1)), (u(3), t("a"))]),
            KeyOrder,
        ),
        (
            "body text key",
            S::Body,
            map(&[(t("name"), t("a"))]),
            KeyType,
        ),
        (
            "body name is uint",
            S::Body,
            map(&[(u(3), u(5))]),
            WrongType,
        ),
        (
            "body schema_version 2^32",
            S::Body,
            map(&[(u(1), u(1 << 32))]),
            IntRange,
        ),
        (
            "field without field_id",
            S::Body,
            map(&[(u(4), arr(&[map(&field_pairs()[1..])]))]),
            MissingKey,
        ),
        (
            "field_id 7 bytes",
            S::Body,
            map(&[(u(4), arr(&[map(&[(u(1), b(&[1; 7]))])]))]),
            WrongLength,
        ),
        (
            "uri without uri",
            S::Body,
            map(&[(u(5), arr(&[map(&[(u(2), u(1))])]))]),
            MissingKey,
        ),
        (
            "fields claims 2^60",
            S::Body,
            map(&[(u(4), huge(4))]),
            LengthExceeded,
        ),
        (
            "unknown value float",
            S::Body,
            body_unknown(vec![0xf9, 0x00, 0x00]),
            Float,
        ),
        (
            "unknown value tag 1",
            S::Body,
            body_unknown(tag(1, u(0))),
            ForbiddenTag,
        ),
        (
            "unknown value undefined",
            S::Body,
            body_unknown(vec![0xf7]),
            SimpleValue,
        ),
        (
            "unknown value indefinite array",
            S::Body,
            body_unknown(vec![0x9f, 0x01, 0xff]),
            IndefiniteLength,
        ),
        (
            "unknown value non-shortest",
            S::Body,
            body_unknown(arr(&[vec![0x18, 0x05]])),
            NonShortest,
        ),
        (
            "unknown nested map unsorted",
            S::Body,
            body_unknown(map(&[(u(2), u(0)), (u(1), u(0))])),
            KeyOrder,
        ),
        (
            "unknown nested map duplicate",
            S::Body,
            body_unknown(map(&[(b(&[1]), u(0)), (b(&[1]), u(0))])),
            DuplicateKey,
        ),
        (
            "unknown nested map text key",
            S::Body,
            body_unknown(map(&[(t("k"), u(0))])),
            KeyType,
        ),
        (
            "unknown nested map in RFC 7049 length-first order",
            S::Body,
            body_unknown(map(&[(b(&[1]), u(0)), (u(256), u(0))])),
            KeyOrder,
        ),
        (
            "unknown value nested 40 deep",
            S::Body,
            body_unknown([vec![0x81; 40], vec![0x00]].concat()),
            DepthExceeded,
        ),
        (
            "tag 24 around non-bstr",
            S::Body,
            body_unknown(tag(24, u(1))),
            WrongType,
        ),
        (
            "tag 24 content non-canonical",
            S::Body,
            body_unknown(tag(24, b(&[0x18, 0x01]))),
            NonShortest,
        ),
        (
            "tag 24 content trailing",
            S::Body,
            body_unknown(tag(24, b(&[0x01, 0x02]))),
            TrailingBytes,
        ),
        (
            "tag 24 content empty",
            S::Body,
            body_unknown(tag(24, b(&[]))),
            Truncated,
        ),
        (
            "tag 24 content holds float",
            S::Body,
            body_unknown(tag(24, b(&[0xf9, 0, 0]))),
            Float,
        ),
        (
            "field unknown kind non-canonical",
            S::Body,
            map(&[(
                u(4),
                arr(&[map(&[(u(1), b(&[1; 8])), (u(2), vec![0x19, 0, 1])])]),
            )]),
            NonShortest,
        ),
        (
            "body larger than 256 KiB",
            S::Body,
            map(&[(u(7), t(&"x".repeat(256 * 1024)))]),
            TooLarge,
        ),
    ];
    // depth: exactly at the limit is fine, one more is not (checked in `depth_limit`)
    v.push((
        "record larger than limit",
        S::Record,
        rec(9, map(&sealed_pairs(&vec![0; 330 * 1024]))),
        TooLarge,
    ));
    v
}

fn rejections<B: Backend>() {
    let table = rejection_table();
    assert!(table.len() >= 40);
    let mut bad = Vec::new();
    for (name, s, bytes, want) in &table {
        let got = decode::<B>(*s, bytes);
        if got != Err(*want) {
            bad.push(format!("{}: {name}: want {want:?}, got {got:?}", B::NAME));
        }
    }
    assert!(
        bad.is_empty(),
        "{} of {} cases wrong:\n{}",
        bad.len(),
        table.len(),
        bad.join("\n")
    );
    println!(
        "{}: {} rejection cases, all with the expected typed error",
        B::NAME,
        table.len()
    );
}

#[test]
fn rejection_vectors() {
    for_backends!(rejections);
}

/// The valid vectors the table is derived from must be accepted, otherwise the table proves nothing.
#[test]
fn rejection_table_bases_are_valid() {
    fn check<B: Backend>() {
        decode::<B>(S::Record, &arr(&record_items())).unwrap();
        decode::<B>(S::Record, &rec_sealed(sealed_pairs(&[0xaa; 48]))).unwrap();
        decode::<B>(S::Commit, &arr(&commit_items(2))).unwrap();
        decode::<B>(S::Commit, &arr(&commit_items(500))).unwrap();
        decode::<B>(S::Heads, &map(&heads_pairs())).unwrap();
        decode::<B>(S::Body, &map(&body_pairs())).unwrap();
        decode::<B>(S::Body, &body_unknown(tag(24, b(&[0x01])))).unwrap();
        decode::<B>(S::Body, &map(&[(u(7), t(&"x".repeat(256 * 1024 - 8)))])).unwrap();
    }
    for_backends!(check);
}

fn depth<B: Backend>() {
    // Unknown value sits at depth 2; 30 nested arrays put the innermost scalar at depth 32.
    let ok = body_unknown([vec![0x81; 30], vec![0x00]].concat());
    Codec::<B>::decode_item_body(&ok).unwrap();
    let bad = body_unknown([vec![0x81; 31], vec![0x00]].concat());
    assert_eq!(
        Codec::<B>::decode_item_body(&bad),
        Err(Error::DepthExceeded)
    );
    // Tag 24 counts as a level, also across the embedding.
    let mut inner = vec![0x00];
    for _ in 0..40 {
        inner = tag(24, b(&inner));
    }
    assert_eq!(
        Codec::<B>::decode_item_body(&body_unknown(inner)),
        Err(Error::DepthExceeded)
    );
    // No stack overflow on absurd nesting.
    let deep = [vec![0x81; 200_000], vec![0x00]].concat();
    assert_eq!(Codec::<B>::validate(&deep), Err(Error::DepthExceeded));
    assert_eq!(
        Codec::<B>::decode_item_body(&body_unknown(deep[..100_000].to_vec())),
        Err(Error::DepthExceeded)
    );
    // A raw value that is fine on its own but too deep where it is placed is refused by the encoder.
    let raw = Codec::<B>::raw(&[vec![0x81; 31], vec![0x00]].concat()).unwrap();
    let mut body = ItemBody::default();
    body.unknown.insert(Codec::<B>::raw(&u(20)).unwrap(), raw);
    assert_eq!(
        Codec::<B>::encode_item_body(&body),
        Err(Error::DepthExceeded)
    );
}

#[test]
fn depth_limit() {
    for_backends!(depth);
}

/// Body with unknown entries of every shape, in canonical key order.
fn future_body() -> Vec<(Vec<u8>, Vec<u8>)> {
    let nested = map(&[
        (
            u(1),
            arr(&[
                u(1),
                n(5),
                map(&[(u(0), arr(&[])), (b(&[9; 16]), t("tief"))]),
            ]),
        ),
        (u(1000), b(&[0xde, 0xad])),
        (b(&[7; 16]), vec![NULL]),
    ]);
    let embedded = tag(
        24,
        b(&map(&[
            (u(1), t("eingebettet")),
            (u(2), arr(&[u(u64::MAX)])),
        ])),
    );
    let future_field = map(&[
        (u(1), b(&[0xf2; 8])),
        (u(2), t("biometric")), // unknown kind
        (u(3), t("Finger")),
        (u(4), map(&[(u(1), b(&[1, 2, 3]))])), // value of an unknown shape
        (u(7), arr(&[u(1), u(2)])),            // unknown field key
        (b(&[0xee; 4]), n(0)),                 // unknown bstr key
    ]);
    let linked = map(&[(u(1), b(&[0xf3; 8])), (u(2), arr(&[u(18), b(&[0xf2; 8])]))]);
    let future_uri = map(&[
        (u(1), t("https://example.org")),
        (u(2), u(9)),
        (u(3), t("neu")),
    ]);
    vec![
        (u(0), t("vor allen bekannten Schlüsseln")),
        (u(1), u(7)),
        (u(3), t("Zukunft")),
        (u(4), arr(&[map(&field_pairs()), future_field, linked])),
        (u(5), arr(&[future_uri])),
        (
            u(14),
            arr(&[map(&[(u(1), t("alt")), (u(2), u(1_600_000_000))])]),
        ), // password_history, not typed here
        (u(18), arr(&[])),
        (u(23), vec![0xf5]),
        (u(24), u(23)),
        (u(99), arr(&[map(&[(u(1), u(3)), (u(2), t("Konflikt"))])])),
        (u(255), nested),
        (u(256), u(u64::MAX)),
        (u(65536), n(u64::MAX)), // -2^64
        (u(1 << 32), embedded),
        (u(u64::MAX), b(&[0; 300])),
        (b(&[]), u(0)),
        (b(&[0xab; 16]), t("ID-Schlüssel")),
        (b(&[0xab; 24]), arr(&[vec![0xf4], vec![NULL]])),
    ]
}

fn preservation<B: Backend>() {
    let pairs = future_body();
    let bytes = map(&pairs);
    let mut body = Codec::<B>::decode_item_body(&bytes).unwrap();

    // 1. untouched: byte-identical
    assert_eq!(Codec::<B>::encode_item_body(&body).unwrap(), bytes);

    // typed view of the known part
    assert_eq!(body.schema_version, Some(7));
    assert_eq!(body.unknown.len(), 14);
    let fields = body.fields.as_ref().unwrap();
    assert!(matches!(fields[1].kind, Some(FieldKind::Unknown(_))));
    assert!(matches!(fields[1].value, Some(FieldValue::Other(_))));
    assert_eq!(fields[1].unknown.len(), 2);
    assert_eq!(fields[2].kind, Some(FieldKind::Linked([0xf2; 8])));
    let uri = &body.uris.as_ref().unwrap()[0];
    assert!(matches!(uri.match_mode, Some(UriMatch::Unknown(_))));
    assert_eq!(uri.unknown.len(), 1);

    // 2. modify known keys, add and remove typed data
    body.name = Some("Geändert".into());
    body.tags = Some(vec!["neu".into()]);
    body.schema_version = None;
    body.fields.as_mut().unwrap()[1].label = Some("Daumen".into());
    body.uris.as_mut().unwrap()[0].uri = "https://example.net".into();
    let out = Codec::<B>::encode_item_body(&body).unwrap();

    // Expected bytes, built by hand: same pairs with exactly the edits applied.
    let mut want = pairs.clone();
    want.retain(|(k, _)| *k != u(1));
    let pos = |w: &[(Vec<u8>, Vec<u8>)], k: u64| w.iter().position(|(x, _)| *x == u(k)).unwrap();
    let i = pos(&want, 3);
    want[i].1 = t("Geändert");
    let future_field = map(&[
        (u(1), b(&[0xf2; 8])),
        (u(2), t("biometric")),
        (u(3), t("Daumen")),
        (u(4), map(&[(u(1), b(&[1, 2, 3]))])),
        (u(7), arr(&[u(1), u(2)])),
        (b(&[0xee; 4]), n(0)),
    ]);
    let linked = map(&[(u(1), b(&[0xf3; 8])), (u(2), arr(&[u(18), b(&[0xf2; 8])]))]);
    let i = pos(&want, 4);
    want[i].1 = arr(&[map(&field_pairs()), future_field, linked]);
    let i = pos(&want, 5);
    want[i].1 = arr(&[map(&[
        (u(1), t("https://example.net")),
        (u(2), u(9)),
        (u(3), t("neu")),
    ])]);
    want.insert(i + 1, (u(6), arr(&[t("neu")])));
    assert_eq!(out, map(&want));

    // 3. every unknown entry is still there, byte for byte
    let again = Codec::<B>::decode_item_body(&out).unwrap();
    assert_eq!(again, body);
    for (k, v) in &pairs {
        if let Some(found) = again
            .unknown
            .iter()
            .find(|(key, _)| key.as_bytes() == &k[..])
        {
            assert_eq!(found.1.as_bytes(), &v[..]);
        }
    }
    assert_eq!(again.unknown.len(), 14);
}

#[test]
fn unknown_inner_entries_survive() {
    for_backends!(preservation);
}

fn encoder_guards<B: Backend>() {
    let raw = |x: &[u8]| Codec::<B>::raw(x).unwrap();
    // unknown entry shadowing a typed key
    let mut body = ItemBody::default();
    body.unknown.insert(raw(&u(3)), raw(&t("x")));
    assert_eq!(
        Codec::<B>::encode_item_body(&body),
        Err(Error::DuplicateKey)
    );
    // unknown key of a forbidden type
    let mut body = ItemBody::default();
    body.unknown.insert(raw(&t("k")), raw(&u(1)));
    assert_eq!(Codec::<B>::encode_item_body(&body), Err(Error::KeyType));
    // "unknown" slot holding a value that has a typed form
    let field = |kind, value| Field {
        field_id: [0; 8],
        kind,
        label: None,
        value,
        sensitive: None,
        section: None,
        unknown: Unknown::new(),
    };
    for f in [
        field(Some(FieldKind::Unknown(raw(&u(3)))), None),
        field(
            Some(FieldKind::Unknown(raw(&arr(&[u(18), b(&[0; 8])])))),
            None,
        ),
        field(None, Some(FieldValue::Other(raw(&t("x"))))),
        field(None, Some(FieldValue::Other(raw(&[0xf5])))),
    ] {
        let body = ItemBody {
            fields: Some(vec![f]),
            ..ItemBody::default()
        };
        assert_eq!(
            Codec::<B>::encode_item_body(&body),
            Err(Error::InvalidValue)
        );
    }
    let uri = Uri {
        uri: "x".into(),
        match_mode: Some(UriMatch::Unknown(raw(&u(5)))),
        unknown: Unknown::new(),
    };
    let body = ItemBody {
        uris: Some(vec![uri]),
        ..ItemBody::default()
    };
    assert_eq!(
        Codec::<B>::encode_item_body(&body),
        Err(Error::InvalidValue)
    );
    // limits on the way out
    let mut c = commit_value(1);
    c.ops = vec![c.ops[0].clone(); 501];
    assert_eq!(Codec::<B>::encode_commit(&c), Err(Error::LengthExceeded));
    // raw() refuses what the decoder refuses
    assert_eq!(Codec::<B>::raw(&[0x18, 0x01]), Err(Error::NonShortest));
    assert_eq!(Codec::<B>::raw(&[0x01, 0x01]), Err(Error::TrailingBytes));
    assert_eq!(Codec::<B>::raw(&[0xf9, 0, 0]), Err(Error::Float));
}

#[test]
fn encoder_refuses_ambiguous_values() {
    for_backends!(encoder_guards);
}

/// All three backends give the same bytes and the same verdict on every table entry.
#[test]
fn backends_agree_on_table() {
    for (name, s, bytes, _) in rejection_table() {
        let a = decode::<f03f::own::Own>(s, &bytes);
        assert_eq!(a, decode::<f03f::mini::Mini>(s, &bytes), "{name}");
        assert_eq!(a, decode::<f03f::cib::Cib>(s, &bytes), "{name}");
    }
}
