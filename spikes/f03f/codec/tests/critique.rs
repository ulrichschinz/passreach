//! Critique tests, written by the F-03f reviewer (critique round, `/private/tmp/f03f-critique`)
//! and adopted here. Printed observations were turned into assertions against the spec
//! (`spec/protocol.md` §2.1, `spec/cddl/`); the TSV-based `spec_vectors` test became
//! `tests/spec_vectors.rs`.
mod common;
use common::*;
use f03f::own::Own;
use f03f::*;

type C = Codec<Own>;

fn record_with(i: usize, x: Vec<u8>) -> Vec<u8> {
    arr(&with(&record_items(), i, x))
}

/// Body with the required keys plus `pairs` (sorted by encoding).
fn body(pairs: Vec<(Vec<u8>, Vec<u8>)>) -> Vec<u8> {
    let mut p = vec![
        (u(1), u(1)),
        (u(2), t("login")),
        (u(3), t("n")),
        (u(10), u(0)),
        (u(11), u(0)),
    ];
    p.retain(|(k, _)| !pairs.iter().any(|(x, _)| x == k));
    p.extend(pairs);
    p.sort();
    map(&p)
}

fn expect_err(name: &str, r: Result<(), Error>) -> bool {
    match r {
        Err(e) => {
            println!("ok   {name}: {e:?}");
            true
        }
        Ok(()) => {
            println!("ACCEPTED {name}");
            false
        }
    }
}

fn v(b: &[u8]) -> Result<(), Error> {
    C::validate(b)
}

#[test]
fn break_decoder() {
    let mut all = true;
    // Non-shortest at every width boundary for majors 0,1,2,3,4,5,6
    for major in [0u8, 1, 2, 3, 4, 5, 6] {
        let m = major << 5;
        let cases: Vec<(String, Vec<u8>)> = vec![
            ("23 in 1B".into(), vec![m | 24, 23]),
            ("0 in 1B".into(), vec![m | 24, 0]),
            ("255 in 2B".into(), vec![m | 25, 0, 255]),
            ("24 in 2B".into(), vec![m | 25, 0, 24]),
            (
                "65535 in 4B".into(),
                [vec![m | 26], 65535u32.to_be_bytes().to_vec()].concat(),
            ),
            (
                "2^32-1 in 8B".into(),
                [vec![m | 27], (u32::MAX as u64).to_be_bytes().to_vec()].concat(),
            ),
            (
                "0 in 8B".into(),
                [vec![m | 27], 0u64.to_be_bytes().to_vec()].concat(),
            ),
        ];
        for (n, mut c) in cases {
            // give strings a body / containers content so only the head is wrong
            let arg = match c[0] & 0x1f {
                24 => c[1] as u64,
                25 => u16::from_be_bytes([c[1], c[2]]) as u64,
                26 => u32::from_be_bytes([c[1], c[2], c[3], c[4]]) as u64,
                _ => u64::from_be_bytes(c[1..9].try_into().unwrap()),
            };
            if major >= 2 && major != 6 && arg < 70000 {
                let per = if major == 5 { 2 } else { 1 };
                c.extend(std::iter::repeat_n(0u8, (arg * per) as usize));
            }
            if major == 6 {
                if arg == 24 {
                    c.extend(b(&u(1)));
                } else {
                    c.push(0);
                }
            }
            all &= expect_err(&format!("major {major} {n}"), v(&c));
        }
        // shortest at boundaries must be accepted (sanity), for uint/nint
        if major <= 1 {
            for x in [
                23u64,
                24,
                255,
                256,
                65535,
                65536,
                u32::MAX as u64,
                1 << 32,
                u64::MAX,
            ] {
                assert_eq!(v(&head(major, x)), Ok(()), "shortest {major} {x}");
            }
        }
    }
    // negative int limits
    assert_eq!(
        v(&[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
        Ok(())
    );
    all &= expect_err("nint -1 in 1B", v(&[0x38, 0x00]));
    all &= expect_err("nint -24 in 1B", v(&[0x38, 0x17]));
    all &= expect_err(
        "nint 2^64 non shortest 8B for -2^32",
        v(&[0x3b, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff]),
    );

    // ---- keys
    let k16 = |x: u8| b(&[x; 16]);
    let hv = head_value(1);
    all &= expect_err(
        "heads dup",
        C::decode_vault_heads(&map(&[(k16(1), hv.clone()), (k16(1), hv.clone())])).map(|_| ()),
    );
    all &= expect_err(
        "heads desc",
        C::decode_vault_heads(&map(&[(k16(2), hv.clone()), (k16(1), hv.clone())])).map(|_| ()),
    );
    let mut a = [0u8; 16];
    a[15] = 1;
    let mut bb = [0u8; 16];
    bb[0] = 1;
    // bytewise: a < bb
    assert!(C::decode_vault_heads(&map(&[(b(&a), hv.clone()), (b(&bb), hv.clone())])).is_ok());
    all &= expect_err(
        "heads order last-byte vs first-byte",
        C::decode_vault_heads(&map(&[(b(&bb), hv.clone()), (b(&a), hv.clone())])).map(|_| ()),
    );
    all &= expect_err(
        "heads 15-byte key",
        C::decode_vault_heads(&map(&[(b(&[1; 15]), hv.clone())])).map(|_| ()),
    );
    all &= expect_err(
        "heads 17-byte key",
        C::decode_vault_heads(&map(&[(b(&[1; 17]), hv.clone())])).map(|_| ()),
    );
    all &= expect_err(
        "heads uint key",
        C::decode_vault_heads(&map(&[(u(1), hv.clone())])).map(|_| ()),
    );
    // generic: different-length keys: 1-byte encoding 0x17 vs 2-byte 0x18 0x18 : 23 < 24 ok, order 24 then 23 must fail
    all &= expect_err(
        "generic 24 before 23",
        v(&map(&[(u(24), u(0)), (u(23), u(0))])),
    );
    all &= expect_err(
        "generic 256 before 255",
        v(&map(&[(u(256), u(0)), (u(255), u(0))])),
    );
    all &= expect_err(
        "generic dup 1000",
        v(&map(&[(u(1000), u(0)), (u(1000), u(0))])),
    );
    // Byte-string keys other than 16-byte ids are outside the profile (spec rule 5).
    all &= expect_err(
        "bytes keys [2] then [1,1]",
        v(&map(&[(b(&[2]), u(0)), (b(&[1, 1]), u(0))])),
    );
    all &= expect_err(
        "bytes keys [1,1] then [2]",
        v(&map(&[(b(&[1, 1]), u(0)), (b(&[2]), u(0))])),
    );
    // mixed keys / non-16 bstr keys inside unknown (spec profile rejects)
    assert_eq!(
        v(&map(&[(u(1), u(0)), (b(&[1; 16]), u(0))])),
        Err(Error::KeyType),
        "mixed keys"
    );
    assert_eq!(
        v(&map(&[(b(&[1]), u(0))])),
        Err(Error::KeyType),
        "1-byte bstr key"
    );
    assert_eq!(v(&map(&[(n(0), u(0))])), Err(Error::KeyType), "nint key");
    assert_eq!(v(&map(&[(t("a"), u(0))])), Err(Error::KeyType), "text key");
    assert_eq!(
        v(&map(&[(b(&[1; 16]), u(0)), (b(&[2; 16]), u(0))])),
        Ok(()),
        "id-keyed map"
    );
    // open maps are `* uint => any`: even a 16-byte id key is refused in an ItemBody
    assert_eq!(
        C::decode_item_body(&body(vec![(b(&[9; 16]), u(1))])).map(|_| ()),
        Err(Error::KeyType)
    );

    // ---- tag 24
    all &= expect_err("tag24 non-canonical inner", v(&tag(24, b(&[0x18, 0x01]))));
    all &= expect_err("tag24 inner trailing", v(&tag(24, b(&[0x01, 0x01]))));
    all &= expect_err(
        "tag24 nested non-canonical",
        v(&tag(24, b(&tag(24, b(&[0x19, 0x00, 0x01]))))),
    );
    all &= expect_err(
        "tag24 nested inner float",
        v(&tag(24, b(&tag(24, b(&[0xf9, 0, 0]))))),
    );
    all &= expect_err("tag24 around text", v(&tag(24, t("a"))));
    all &= expect_err("tag24 empty bstr", v(&tag(24, b(&[]))));
    all &= expect_err("tag24 non-shortest tag", v(&[0xd9, 0x00, 0x18, 0x41, 0x01]));
    all &= expect_err("tag24 at end", v(&[0xd8, 0x18]));
    all &= expect_err("tag 23 small", v(&[0xd7, 0x01]));
    all &= expect_err("tag 55799", v(&[0xd9, 0xd9, 0xf7, 0x01]));
    assert_eq!(v(&tag(24, b(&tag(24, b(&u(1)))))), Ok(()));
    // tag24 as map key
    all &= expect_err("tag24 as key", v(&map(&[(tag(24, b(&u(1))), u(0))])));

    // ---- simple values
    for (nm, by) in [
        ("undefined", vec![0xf7]),
        ("simple 0", vec![0xe0]),
        ("simple 19", vec![0xf3]),
        ("simple(1B) 20", vec![0xf8, 20]),
        ("simple(1B) 32", vec![0xf8, 32]),
        ("simple(1B) 255", vec![0xf8, 255]),
        ("break", vec![0xff]),
        ("break in array", vec![0x81, 0xff]),
        ("half 0", vec![0xf9, 0, 0]),
        ("half nan", vec![0xf9, 0x7e, 0]),
        ("single", vec![0xfa, 0x3f, 0x80, 0, 0]),
        ("double", vec![0xfb, 0x3f, 0xf0, 0, 0, 0, 0, 0, 0]),
        ("truncated half", vec![0xf9, 0]),
        ("reserved 0x1c", vec![0x1c]),
        ("reserved 0x3d", vec![0x3d]),
        ("reserved 0x5e", vec![0x5e]),
        ("reserved 0xdc", vec![0xdc]),
        ("reserved 0xfc", vec![0xfc]),
        ("indef uint", vec![0x1f]),
        ("indef bytes", vec![0x5f, 0x41, 0, 0xff]),
        ("indef text", vec![0x7f, 0xff]),
        ("indef arr", vec![0x9f, 0xff]),
        ("indef map", vec![0xbf, 0xff]),
        ("indef tag", vec![0xdf]),
        ("empty", vec![]),
        ("trailing", vec![0x01, 0x00]),
        ("trailing after map", vec![0xa0, 0xa0]),
        ("invalid utf8 ff", vec![0x61, 0xff]),
        ("utf8 surrogate", vec![0x63, 0xed, 0xa0, 0x80]),
        ("utf8 overlong", vec![0x62, 0xc0, 0x80]),
        ("utf8 truncated", vec![0x62, 0xc3, 0x28]),
        ("utf8 >10ffff", vec![0x64, 0xf4, 0x90, 0x80, 0x80]),
    ] {
        all &= expect_err(nm, v(&by));
    }
    // floats in typed positions
    let mut r = record_items();
    r[4] = vec![0xf9, 0x3c, 0x00];
    all &= expect_err(
        "record revision half float",
        C::decode_record(&arr(&r)).map(|_| ()),
    );

    // ---- depth
    let deep = |d: usize| {
        let mut x = u(0);
        for _ in 0..d {
            x = arr(&[x]);
        }
        x
    };
    // spec rule 8: top level is depth 1, so d arrays put the uint at depth d + 1
    assert_eq!(v(&deep(31)), Ok(()));
    assert_eq!(v(&deep(32)), Err(Error::DepthExceeded));
    assert_eq!(v(&deep(33)), Err(Error::DepthExceeded));
    let mut x = u(0);
    for _ in 0..16 {
        x = tag(24, b(&x));
    }
    assert_eq!(v(&x), Ok(()), "16 nested tag24");
    let mut x = u(0);
    for _ in 0..40 {
        x = tag(24, b(&x));
    }
    all &= expect_err("40 nested tag24", v(&x));
    let big = vec![0x81u8; 1_000_000];
    all &= expect_err("1e6 deep arrays", v(&big));

    // ---- huge lengths
    for (nm, by) in [
        (
            "bstr 2^64-1",
            vec![0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        ("tstr 2^63", vec![0x7b, 0x80, 0, 0, 0, 0, 0, 0, 0]),
        (
            "arr 2^64-1",
            vec![0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        (
            "map 2^64-1",
            vec![0xbb, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
        ),
        ("map 2^63", vec![0xbb, 0x80, 0, 0, 0, 0, 0, 0, 0]),
    ] {
        all &= expect_err(nm, v(&by));
        all &= expect_err(&format!("{nm} body"), C::decode_item_body(&by).map(|_| ()));
    }
    // item body: field array claim of remaining bytes made of 0xa0? fields need key 1 → each fails
    // ---- trailing bytes on typed decoders
    let mut rb = arr(&record_items());
    rb.push(0);
    all &= expect_err("record trailing", C::decode_record(&rb).map(|_| ()));

    // ---- record schema vs spec (were the critique's M1 and M5 observations)
    assert_eq!(
        C::decode_record(&record_with(4, u(0))).map(|_| ()),
        Err(Error::IntRange)
    );
    assert_eq!(
        C::decode_record(&record_with(5, u(7))).map(|_| ()),
        Err(Error::Rule)
    );
    assert_eq!(
        C::decode_record(&record_with(0, u(1))).map(|_| ()),
        Err(Error::UnsupportedSuite)
    );
    assert_eq!(
        C::decode_record(&record_with(
            8,
            arr(&[b(&[0xc0; 32]), b(&[0x4e; 24]), b(&[0xaa; 48])])
        ))
        .map(|_| ()),
        Ok(())
    );
    assert_eq!(
        C::decode_record(&record_with(8, sealed(&[1; 5]))).map(|_| ()),
        Err(Error::WrongLength)
    );
    assert_eq!(
        C::decode_record(&record_with(
            8,
            map(&[
                (u(1), b(&[0xc0; 32])),
                (u(2), b(&[0x4e; 24])),
                (u(3), b(&[0xaa; 48]))
            ])
        ))
        .map(|_| ()),
        Err(Error::WrongType),
        "sealed as a map"
    );

    assert!(all, "some hostile input was accepted");
}

#[test]
fn preservation() {
    // unknown values: nested maps, arrays, big ints, bytes, tag 24, nint
    let unk: Vec<(Vec<u8>, Vec<u8>)> = vec![
        (
            u(14),
            arr(&[map(&[(u(1), t("old")), (u(2), u(1700000000))])]),
        ),
        (
            u(19),
            map(&[
                (u(0), arr(&[u(u64::MAX), n(u64::MAX), b(&[]), t("")])),
                (u(500), tag(24, b(&map(&[(u(1), vec![NULL])])))),
            ]),
        ),
        (u(77), tag(24, b(&tag(24, b(&arr(&[u(1), u(2)])))))),
        (
            u(99),
            arr(&[map(&[
                (u(1), b(&[7; 8])),
                (u(2), u(0xffff_ffff + 1)),
                (u(3), b(&[1; 16])),
                (u(4), u(0)),
            ])]),
        ),
        (u(1000), map(&[(b(&[1; 16]), u(0)), (b(&[2; 16]), u(1))])),
        (u(u64::MAX), 0xf4u8.to_le_bytes().to_vec()),
    ];
    let input = body(unk.clone());
    let dec = C::decode_item_body(&input).unwrap();
    let re = C::encode_item_body(&dec).unwrap();
    println!("preserve identical (no modify): {}", re == input);
    assert_eq!(re, input);
    let mut m = dec.clone();
    m.name = "changed".into();
    m.notes = Some("note".into()); // key 7: must be inserted before 14
    let re2 = C::encode_item_body(&m).unwrap();
    let dec2 = C::decode_item_body(&re2).unwrap();
    assert_eq!(dec2.unknown, dec.unknown);
    for (k, val) in &unk {
        let mut kv = k.clone();
        kv.extend(val);
        assert!(
            re2.windows(kv.len()).any(|w| w == &kv[..]),
            "unknown entry not byte-identical"
        );
    }
    println!("preserve after modify ok, {} bytes", re2.len());

    // Field kinds are text (spec 30-item.cddl): known names map to typed variants,
    // any other text is preserved, any non-text kind is refused.
    let field = |kind: Vec<u8>| {
        map(&[
            (u(1), b(&[5; 8])),
            (u(2), kind),
            (u(3), t("l")),
            (u(4), t("v")),
            (u(5), vec![0xf4]),
        ])
    };
    for (kind, want) in [
        (t("password"), Some(FieldKind::Known(KnownKind::Password))),
        (t("linked"), Some(FieldKind::Known(KnownKind::Linked))),
        (t("Password"), Some(FieldKind::Unknown("Password".into()))),
        (t("biometric"), Some(FieldKind::Unknown("biometric".into()))),
        (u(18), None),
        (u(1 << 40), None),
        (arr(&[u(18), b(&[1; 8])]), None),
    ] {
        let bd = body(vec![(u(4), arr(&[field(kind.clone())]))]);
        let d = C::decode_item_body(&bd);
        match want {
            Some(k) => {
                let d = d.unwrap();
                assert_eq!(d.fields.as_ref().unwrap()[0].kind, k);
                assert_eq!(C::encode_item_body(&d).unwrap(), bd);
            }
            None => assert_eq!(d.map(|_| ()), Err(Error::WrongType), "kind {kind:02x?}"),
        }
    }
    // a 2nd input that decodes to equal value? try trashed_at absent vs null
    let a = C::decode_item_body(&body(vec![(u(12), vec![NULL])])).unwrap();
    let bb = C::decode_item_body(&body(vec![])).unwrap();
    assert_ne!(a, bb);
}

#[test]
fn encoder_cannot_emit_noncanonical() {
    // Unknown via Codec::raw with keys that shadow known ones / wrong types
    let mut bd = ItemBody::default();
    bd.unknown
        .insert(C::raw(&u(3)).unwrap(), C::raw(&t("x")).unwrap());
    assert_eq!(
        C::encode_item_body(&bd),
        Err(Error::DuplicateKey),
        "shadow key 3"
    );
    for key in [t("k"), n(0), b(&[1; 16])] {
        let mut bd = ItemBody::default();
        bd.unknown
            .insert(C::raw(&key).unwrap(), C::raw(&u(0)).unwrap());
        assert_eq!(
            C::encode_item_body(&bd),
            Err(Error::KeyType),
            "key {key:02x?}"
        );
    }
    let mut bd = ItemBody::default();
    bd.unknown
        .insert(C::raw(&u(0)).unwrap(), C::raw(&u(0)).unwrap());
    assert!(
        C::encode_item_body(&bd).is_ok(),
        "key 0 is a free unknown key"
    );
    // Commit rules are enforced on the way out (were accepted before the fix round)
    let mut c = commit_value(2);
    c.ops.swap(0, 1);
    assert_eq!(C::encode_commit(&c), Err(Error::Rule), "unsorted ops");
    let mut c = commit_value(1);
    c.ops.push(c.ops[0].clone());
    assert_eq!(C::encode_commit(&c), Err(Error::Rule), "duplicate ops");
}

#[test]
fn tag_depth() {
    // spec rule 8: k nested tag-24 items put the innermost uint at depth k + 1
    for k in [16usize, 17, 20, 30, 31, 32] {
        let mut x = u(0);
        for _ in 0..k {
            x = tag(24, b(&x));
        }
        let want = if k < 32 {
            Ok(())
        } else {
            Err(Error::DepthExceeded)
        };
        assert_eq!(v(&x), want, "{k} nested tag24");
    }
    // mixed: depth with arrays inside tag24
    let mut x = u(0);
    for _ in 0..15 {
        x = arr(&[x]);
    }
    let x = tag(24, b(&x));
    let mut y = x;
    for _ in 0..16 {
        y = arr(&[y]);
    }
    // 16 arrays (depth 1..16), tag 24 at 17, 15 arrays (18..32), uint at 33
    assert_eq!(v(&y), Err(Error::DepthExceeded));
}
