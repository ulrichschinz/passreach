// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Break tests for the structures the spike did not have: chain entries and
//! their per-type constraints, signed objects, envelopes, item elements,
//! account-vault bodies and API bodies; plus the public helper API
//! (`Embedded`, `Secret`, `RawCbor`, errors, registry).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test code: a failed expectation is a test failure"
)]

mod common;

use common::{arr, b, map, n, t, tag, u, with};
use pr_format::*;
use std::collections::BTreeMap;

const NULL: u8 = 0xf6;

fn sig(len: usize) -> Vec<u8> {
    b(&vec![0x5a; len])
}

fn cert(device: [u8; 16]) -> Vec<u8> {
    map(&[
        (u(1), b(&device)),
        (u(2), b(&[1; 2689])),
        (u(3), b(&[2; 1665])),
        (u(4), t("Laptop")),
        (u(5), t("macos")),
    ])
}

fn genesis_payload(device: [u8; 16]) -> Vec<u8> {
    map(&[
        (u(1), b(&[3; 2689])),
        (u(2), b(&[4; 1665])),
        (u(3), cert(device)),
        (u(4), b(&[5; 32])),
        (u(5), b(&[6; 32])),
        (u(6), b(&[7; 16])),
        (u(7), b(&[8; 16])),
        (u(8), b(&[9; 32])),
    ])
}

/// The nine elements of a chain entry.
fn entry_items(
    seq: u64,
    prev: [u8; 32],
    ty: &str,
    payload: Vec<u8>,
    signer: Vec<u8>,
) -> Vec<Vec<u8>> {
    vec![
        u(0),
        t("chain"),
        b(&[9; 16]),
        u(seq),
        b(&prev),
        t(ty),
        payload,
        u(1_800_000_000),
        signer,
    ]
}

fn genesis_items() -> Vec<Vec<u8>> {
    entry_items(0, [0; 32], "genesis", genesis_payload([8; 16]), b(&[8; 16]))
}

/// An account made before SCR-22 (genesis payload with keys 1–6) is told
/// apart from anything else that does not decode, and only that.
#[test]
fn an_account_from_before_scr22_is_recognised() {
    let entry = |payload: Vec<u8>| arr(&entry_items(0, [0; 32], "genesis", payload, b(&[8; 16])));
    let payload = |keys: &[u64]| {
        let all = [
            (1, b(&[3; 2689])),
            (2, b(&[4; 1665])),
            (3, cert([8; 16])),
            (4, b(&[5; 32])),
            (5, b(&[6; 32])),
            (6, b(&[7; 16])),
            (7, b(&[8; 16])),
            (8, b(&[9; 32])),
        ];
        let kept = all.into_iter().filter(|(k, _)| keys.contains(k));
        map(&kept.map(|(k, v)| (u(k), v)).collect::<Vec<_>>())
    };
    let old = entry(payload(&[1, 2, 3, 4, 5, 6]));
    let chain = |e: &[u8]| arr(&[signed(e.to_vec(), 2)]);
    let bootstrap = |e: &[u8]| map(&[(u(1), chain(e)), (u(2), b(&[1; 32]))]);
    assert_eq!(genesis_before_scr22(&bootstrap(&old)), Some(&old[..]));
    for keys in [
        &[1, 2, 3, 4, 5][..],
        &[1, 2, 3, 4, 5, 6, 7],
        &[1, 2, 3, 4, 5, 6, 7, 8],
    ] {
        let e = entry(payload(keys));
        assert_eq!(genesis_before_scr22(&bootstrap(&e)), None, "{keys:?}");
    }
    let whole = bootstrap(&old);
    for n in 0..whole.len() {
        assert_eq!(genesis_before_scr22(&whole[..n]), None, "cut at {n}");
    }
}

fn rotate_payload() -> Vec<u8> {
    map(&[
        (u(1), b(&[3; 2689])),
        (u(2), b(&[4; 1665])),
        (u(3), b(&[5; 32])),
        (u(4), b(&[6; 32])),
        (u(5), u(2)),
        (u(6), b(&[7; 32])),
    ])
}

fn device_add_items() -> Vec<Vec<u8>> {
    entry_items(1, [1; 32], "device_add", cert([0x10; 16]), b(&[8; 16]))
}

fn signed(entry: Vec<u8>, sigs: usize) -> Vec<u8> {
    arr(&[tag(24, b(&entry)), arr(&vec![sig(4700); sigs])])
}

fn rejects<T: Wire + std::fmt::Debug>(bytes: &[u8], want: DecodeError) {
    assert_eq!(T::decode(bytes).map(drop), Err(want), "{}", T::NAME);
}

fn roundtrips<T: Wire + std::fmt::Debug + PartialEq>(bytes: &[u8]) -> T {
    let v = T::decode(bytes).unwrap_or_else(|e| panic!("{}: {e:?}", T::NAME));
    assert_eq!(v.encode().unwrap(), bytes, "{}", T::NAME);
    v
}

#[test]
fn chain_entries_by_type() {
    let g = arr(&genesis_items());
    let e: ChainEntry = roundtrips(&g);
    assert_eq!(e.payload.type_name(), "genesis");
    assert_eq!(e.payload.signature_count(), 2);
    let cg: ChainGenesis = roundtrips(&g);
    assert_eq!(cg.entry(), &e);
    assert_eq!(cg.clone().into_entry(), e);
    rejects::<ChainDeviceAdd>(&g, DecodeError::InvalidValue);
    assert!(ChainDeviceAdd::new(e.clone()).is_none());

    // genesis: seq must be 0, prev_hash zero, signer = first device
    let mut items = genesis_items();
    items[3] = u(1);
    rejects::<ChainEntry>(&arr(&items), DecodeError::InvalidValue);
    let mut items = genesis_items();
    items[4] = b(&[1; 32]);
    rejects::<ChainEntry>(&arr(&items), DecodeError::Rule(Rule::ChainPrevHash));
    let mut items = genesis_items();
    items[8] = b(&[0x77; 16]);
    rejects::<ChainEntry>(&arr(&items), DecodeError::Rule(Rule::ChainGenesisSigner));

    // other types: seq 1..9999, prev_hash non-zero, signer required
    let d = arr(&device_add_items());
    let e: ChainDeviceAdd = roundtrips(&d);
    assert_eq!(e.entry().signer, Some([8; 16]));
    for (i, x, want) in [
        (3, u(0), DecodeError::IntRange),
        (3, u(10_000), DecodeError::IntRange),
        (4, b(&[0; 32]), DecodeError::Rule(Rule::ChainPrevHash)),
        (8, vec![NULL], DecodeError::WrongType),
        (5, t("device_remove"), DecodeError::InvalidValue),
        (5, u(1), DecodeError::WrongType),
        (1, t("chains"), DecodeError::WrongStructType),
        (0, u(1), DecodeError::UnsupportedSuite),
    ] {
        rejects::<ChainEntry>(&arr(&with(&device_add_items(), i, x)), want);
    }
    rejects::<ChainEntry>(&arr(&device_add_items()[..8]), DecodeError::WrongLength);

    // device_add_recovery: signer must be null
    let rec = entry_items(
        2,
        [1; 32],
        "device_add_recovery",
        cert([0x11; 16]),
        vec![NULL],
    );
    let r: ChainDeviceAddRecovery = roundtrips(&arr(&rec));
    assert_eq!(r.entry().signer, None);
    rejects::<ChainEntry>(&arr(&with(&rec, 8, b(&[8; 16]))), DecodeError::WrongType);

    // every remaining type with its payload
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "device_revoke",
            map(&[
                (u(1), b(&[0x10; 16])),
                (u(2), map(&[(b(&[1; 16]), arr(&[u(3), b(&[2; 32])]))])),
            ]),
        ),
        (
            "device_rename",
            map(&[(u(1), b(&[8; 16])), (u(2), t("Work laptop"))]),
        ),
        ("pw_envelope_hash", map(&[(u(1), b(&[1; 32]))])),
        ("security_state", map(&[(u(1), u(0)), (u(2), u(0))])),
        ("identity_rotate", rotate_payload()),
        ("recovery_set", map(&[(u(1), b(&[1; 32]))])),
        ("recovery_revoke", map(&[])),
        (
            "rotation_begin",
            map(&[
                (u(1), u(2)),
                (u(2), arr(&[b(&[1; 16]), b(&[2; 16])])),
                (u(3), map(&[])),
            ]),
        ),
        ("rotation_end", map(&[(u(1), u(2))])),
    ];
    for (ty, payload) in cases {
        let bytes = arr(&entry_items(5, [1; 32], ty, payload, b(&[8; 16])));
        let e: ChainEntry = roundtrips(&bytes);
        assert_eq!(e.payload.type_name(), ty);
        let count = e.payload.signature_count();
        let se: SignedChainEntry = roundtrips(&signed(bytes.clone(), count));
        assert_eq!(se.hash_input(), &bytes[..]);
        assert_eq!(se.entry(), &e);
        // one signature too many or too few
        rejects::<SignedChainEntry>(&signed(bytes.clone(), count + 1), DecodeError::WrongLength);
        rejects::<SignedChainEntry>(&signed(bytes, count - 1), DecodeError::WrongLength);
    }
    for (name, bytes) in [
        (
            "ChainDeviceRevoke",
            entry_items(
                5,
                [1; 32],
                "device_revoke",
                map(&[(u(1), b(&[0x10; 16])), (u(2), map(&[]))]),
                b(&[8; 16]),
            ),
        ),
        (
            "ChainDeviceRename",
            entry_items(
                5,
                [1; 32],
                "device_rename",
                map(&[(u(1), b(&[8; 16])), (u(2), t("Work laptop"))]),
                b(&[8; 16]),
            ),
        ),
        (
            "ChainPwEnvelopeHash",
            entry_items(
                5,
                [1; 32],
                "pw_envelope_hash",
                map(&[(u(1), b(&[1; 32]))]),
                b(&[8; 16]),
            ),
        ),
        (
            "ChainSecurityState",
            entry_items(
                5,
                [1; 32],
                "security_state",
                map(&[(u(1), u(1)), (u(2), u(0))]),
                b(&[8; 16]),
            ),
        ),
        (
            "ChainIdentityRotate",
            entry_items(5, [1; 32], "identity_rotate", rotate_payload(), b(&[8; 16])),
        ),
        (
            "ChainRecoverySet",
            entry_items(
                5,
                [1; 32],
                "recovery_set",
                map(&[(u(1), b(&[1; 32]))]),
                b(&[8; 16]),
            ),
        ),
        (
            "ChainRecoveryRevoke",
            entry_items(5, [1; 32], "recovery_revoke", map(&[]), b(&[8; 16])),
        ),
        (
            "ChainRotationBegin",
            entry_items(
                5,
                [1; 32],
                "rotation_begin",
                map(&[(u(1), u(2)), (u(2), arr(&[b(&[1; 16])])), (u(3), map(&[]))]),
                b(&[8; 16]),
            ),
        ),
        (
            "ChainRotationEnd",
            entry_items(
                5,
                [1; 32],
                "rotation_end",
                map(&[(u(1), u(2))]),
                b(&[8; 16]),
            ),
        ),
    ] {
        let bytes = arr(&bytes);
        assert_eq!(
            roundtrip(name, &bytes),
            Some(Roundtrip::Accepted(Ok(bytes.clone()))),
            "{name}"
        );
        // and every other variant refuses it
        for other in ["ChainGenesis", "ChainDeviceAdd", "ChainDeviceAddRecovery"] {
            assert_eq!(
                roundtrip(other, &bytes),
                Some(Roundtrip::Rejected(DecodeError::InvalidValue)),
                "{other}"
            );
        }
    }
    // device_rename: only of the signer itself, name 1 to 64 bytes (SCR-10)
    let rename = |id: [u8; 16], name: &str| {
        arr(&entry_items(
            5,
            [1; 32],
            "device_rename",
            map(&[(u(1), b(&id)), (u(2), t(name))]),
            b(&[8; 16]),
        ))
    };
    rejects::<ChainEntry>(
        &rename([9; 16], "Work laptop"),
        DecodeError::Rule(Rule::ChainRenameSelf),
    );
    rejects::<ChainEntry>(&rename([8; 16], ""), DecodeError::WrongLength);
    rejects::<ChainEntry>(&rename([8; 16], &"x".repeat(65)), DecodeError::WrongLength);
    let _: ChainEntry = roundtrips(&rename([8; 16], &"x".repeat(64)));
    for bad in [
        "a\nb",
        "\u{1b}[2K",
        "a\u{7f}",
        "a\u{9b}",
        "a\u{2029}",
        "\u{202e}a",
    ] {
        rejects::<ChainEntry>(
            &rename([8; 16], bad),
            DecodeError::Rule(Rule::DeviceNameText),
        );
    }
    // recovery_revoke with a non-empty payload; rotation_begin unsorted
    let bad = arr(&entry_items(
        5,
        [1; 32],
        "recovery_revoke",
        map(&[(u(1), u(0))]),
        b(&[8; 16]),
    ));
    rejects::<ChainEntry>(&bad, DecodeError::UnknownKey);
    let bad = arr(&entry_items(
        5,
        [1; 32],
        "recovery_revoke",
        map(&[(b(&[1; 16]), u(0))]),
        b(&[8; 16]),
    ));
    rejects::<ChainEntry>(&bad, DecodeError::WrongKeyType);
    let bad = arr(&entry_items(
        5,
        [1; 32],
        "rotation_begin",
        map(&[
            (u(1), u(2)),
            (u(2), arr(&[b(&[2; 16]), b(&[1; 16])])),
            (u(3), map(&[])),
        ]),
        b(&[8; 16]),
    ));
    rejects::<ChainEntry>(&bad, DecodeError::Rule(Rule::RotationDevicesSortedUnique));
    let bad = arr(&entry_items(
        5,
        [1; 32],
        "rotation_begin",
        map(&[(u(1), u(2)), (u(2), arr(&[])), (u(3), map(&[]))]),
        b(&[8; 16]),
    ));
    rejects::<ChainEntry>(&bad, DecodeError::CountRange);
}

#[test]
fn signed_objects_keep_their_bytes() {
    let g = arr(&genesis_items());
    let se: SignedChainEntry = roundtrips(&signed(g.clone(), 2));
    assert_eq!(se.content.raw(), &g[..]);
    // signature length bounds (ADR 0107)
    for (len, ok) in [(4634, false), (4635, true), (4730, true), (4731, false)] {
        let bytes = arr(&[tag(24, b(&g)), arr(&[sig(len), sig(4700)])]);
        assert_eq!(SignedChainEntry::decode(&bytes).is_ok(), ok, "{len}");
    }
    // the content must be embedded (tag 24), not a plain byte string or array
    rejects::<SignedChainEntry>(
        &arr(&[b(&g), arr(&[sig(4700), sig(4700)])]),
        DecodeError::WrongType,
    );
    rejects::<SignedChainEntry>(
        &arr(&[g.clone(), arr(&[sig(4700), sig(4700)])]),
        DecodeError::WrongType,
    );
    // Embedded: built from a value, the bytes are the canonical encoding
    let e = ChainEntry::decode(&g).unwrap();
    let emb = Embedded::new(e.clone()).unwrap();
    assert_eq!(emb.raw(), &g[..]);
    assert_eq!(emb.hash_input(), &g[..]);
    assert_eq!(emb.value(), &e);
    assert_eq!(Embedded::<ChainEntry>::from_content(&g).unwrap(), emb);
    assert_eq!(emb.into_value(), e);
    assert_eq!(
        Embedded::<ChainEntry>::from_content(&g[..g.len() - 1]).map(drop),
        Err(DecodeError::Truncated)
    );
    // a value that cannot be encoded cannot be embedded
    let mut bad = e;
    bad.seq = 3;
    assert_eq!(
        Embedded::new(bad).map(drop),
        Err(EncodeError::Invalid(DecodeError::InvalidValue))
    );
    // Signed<T> (one signature)
    let commit = arr(&common::commit_items(1));
    let sc: SignedCommit = roundtrips(&arr(&[tag(24, b(&commit)), sig(4700)]));
    assert_eq!(sc.hash_input(), &commit[..]);
    rejects::<SignedCommit>(
        &arr(&[tag(24, b(&commit)), sig(4700), sig(4700)]),
        DecodeError::WrongLength,
    );
    rejects::<SignedCommit>(
        &arr(&[tag(24, b(&commit)), arr(&[sig(4700)])]),
        DecodeError::WrongType,
    );
    // trailing bytes inside the embedded commit are a profile error
    rejects::<SignedCommit>(
        &arr(&[tag(24, b(&[commit.clone(), vec![0]].concat())), sig(4700)]),
        DecodeError::TrailingBytes,
    );
    // embedded content that is not a byte string
    rejects::<SignedCommit>(
        &arr(&[tag(24, commit), sig(4700)]),
        DecodeError::EmbeddedNotBytes,
    );
}

#[test]
fn envelopes_and_kdf() {
    let kdf = |m: u64, t_: u64, p: u64| arr(&[t("argon2id-v13"), u(m), u(t_), u(p)]);
    let k: KdfParams = roundtrips(&kdf(65_536, 3, 1));
    assert_eq!((k.m_kib, k.t), (65_536, 3));
    roundtrips::<KdfParams>(&kdf(262_144, 16, 1));
    rejects::<KdfParams>(&kdf(65_535, 3, 1), DecodeError::IntRange);
    rejects::<KdfParams>(&kdf(262_145, 3, 1), DecodeError::IntRange);
    rejects::<KdfParams>(&kdf(65_536, 2, 1), DecodeError::IntRange);
    rejects::<KdfParams>(&kdf(65_536, 17, 1), DecodeError::IntRange);
    rejects::<KdfParams>(&kdf(65_536, 3, 2), DecodeError::InvalidValue);
    rejects::<KdfParams>(
        &arr(&[t("argon2id-v12"), u(65_536), u(3), u(1)]),
        DecodeError::InvalidValue,
    );
    rejects::<KdfParams>(&arr(&[u(0), u(65_536), u(3), u(1)]), DecodeError::WrongType);

    let sealed_key = arr(&[b(&[1; 32]), b(&[2; 24]), b(&[3; 48])]);
    let header = |v: u64| {
        vec![
            u(0),
            t("pw-envelope"),
            b(&[9; 16]),
            kdf(65_536, 3, 1),
            b(&[1; 32]),
            u(5),
            u(v),
        ]
    };
    let pw = arr(&[header(1), vec![sealed_key.clone()]].concat());
    let env: PwEnvelope = roundtrips(&pw);
    assert_eq!(env.sealed_urk.ct.len(), 48);
    let hdr: PwEnvelopeHeader = roundtrips(&arr(&header(1)));
    assert_eq!(hdr.envelope_version, 1);
    rejects::<PwEnvelope>(
        &arr(&[header(0), vec![sealed_key.clone()]].concat()),
        DecodeError::IntRange,
    );
    // header and envelope share the struct type but never each other's place
    rejects::<PwEnvelopeHeader>(&pw, DecodeError::WrongLength);
    rejects::<PwEnvelope>(&arr(&header(1)), DecodeError::WrongLength);
    // the sealed key must have a 48-byte ciphertext
    let short = arr(&[b(&[1; 32]), b(&[2; 24]), b(&[3; 47])]);
    rejects::<PwEnvelope>(
        &arr(&[header(1), vec![short]].concat()),
        DecodeError::WrongLength,
    );

    // secrets: equality, redacted debug output
    let keys = arr(&[
        u(0),
        t("identity-keys"),
        b(&[1; 80]),
        b(&[2; 32]),
        b(&[3; 32]),
        arr(&[b(&[5; 32]), b(&[0; 32])]),
    ]);
    let ik: IdentityKeys = roundtrips(&keys);
    assert_eq!(ik.ask.expose(), &[3; 32]);
    let dbg = format!("{ik:?}");
    assert!(
        dbg.contains("Secret<80>(..)") && !dbg.contains("3, 3") && !dbg.contains("5, 5"),
        "{dbg}"
    );
    assert_ne!(ik.ask, Secret::new([4; 32]));
    assert_eq!(ik.ask, Secret::new([3; 32]));
    assert_eq!(ik.vault_roots.len(), 2);
}

#[test]
fn item_elements() {
    // Field: kinds, values, linked target
    let field = |kind: &str, value: Vec<u8>| {
        map(&[
            (u(1), b(&[1; 8])),
            (u(2), t(kind)),
            (u(3), t("l")),
            (u(4), value),
            (u(5), vec![0xf4]),
        ])
    };
    let f: Field = roundtrips(&field("linked", b(&[7; 8])));
    assert_eq!(f.linked_target(), Some([7; 8]));
    let f: Field = roundtrips(&field("linked", b(&[7; 9])));
    assert_eq!(
        f.linked_target(),
        None,
        "broken link is preserved, not resolved"
    );
    let f: Field = roundtrips(&field("linked", t("x")));
    assert_eq!(f.linked_target(), None);
    let f: Field = roundtrips(&field("text", b(&[7; 8])));
    assert_eq!(f.linked_target(), None);
    let f: Field = roundtrips(&field("password", t("geheim")));
    assert_eq!(format!("{:?}", f.value), "Text(6 bytes)");
    let f: Field = roundtrips(&field("boolean", vec![0xf5]));
    assert_eq!(format!("{:?}", f.value), "Bool(..)");
    let f: Field = roundtrips(&field("x-future", arr(&[u(1)])));
    assert_eq!(f.kind, FieldKind::Unknown("x-future".into()));
    assert_eq!(format!("{:?}", f.value), "Other(RawCbor(2 bytes))");
    rejects::<Field>(&field("text", vec![0xf7]), DecodeError::SimpleValue);
    rejects::<Field>(&map(&[(u(1), b(&[1; 8]))]), DecodeError::MissingKey);

    // Uri: explicit "host" and absent mode stay apart
    let explicit: Uri = roundtrips(&map(&[(u(1), t("https://a")), (u(2), t("host"))]));
    let absent: Uri = roundtrips(&map(&[(u(1), t("https://a"))]));
    assert_ne!(explicit, absent);
    assert_eq!(explicit.match_mode, Some(UriMatch::Known(MatchMode::Host)));

    // Conflict.ref: key or field id
    let conflict = |r: Vec<u8>| {
        map(&[
            (u(1), r),
            (u(2), t("alt")),
            (u(3), b(&[1; 16])),
            (u(4), u(5)),
        ])
    };
    let c: Conflict = roundtrips(&conflict(u(7)));
    assert_eq!(c.reference, ConflictRef::Key(7));
    let c: Conflict = roundtrips(&conflict(b(&[2; 8])));
    assert_eq!(c.reference, ConflictRef::Field([2; 8]));
    rejects::<Conflict>(&conflict(b(&[2; 7])), DecodeError::WrongLength);
    rejects::<Conflict>(&conflict(t("x")), DecodeError::WrongType);

    // Passkey: integer algorithm over the full CBOR range, private key redacted
    let passkey = |alg: Vec<u8>| {
        map(&[
            (u(1), b(&[1; 16])),
            (u(2), t("example.com")),
            (u(3), b(&[2; 8])),
            (u(4), t("user")),
            (u(6), alg),
            (u(7), b(&[3; 32])),
            (u(8), u(1)),
        ])
    };
    for alg in [n(6), n(7), u(1), n(u64::MAX), u(u64::MAX)] {
        let p: Passkey = roundtrips(&passkey(alg));
        assert!(format!("{p:?}").contains("SecretBytes(32 bytes)"));
    }
    rejects::<Passkey>(&passkey(t("ES256")), DecodeError::WrongType);

    // SigilOverride letters 1..16 bytes
    roundtrips::<SigilOverride>(&map(&[(u(1), t("AB")), (u(2), u(3))]));
    rejects::<SigilOverride>(
        &map(&[(u(1), t("")), (u(2), u(3))]),
        DecodeError::WrongLength,
    );
    rejects::<SigilOverride>(
        &map(&[(u(1), t("abcdefghijklmnopq")), (u(2), u(3))]),
        DecodeError::WrongLength,
    );

    // password history ≤ 20
    let entry = map(&[(u(1), t("alt")), (u(2), u(1))]);
    let body = |n: usize| {
        map(&[
            (u(1), u(1)),
            (u(2), t("login")),
            (u(3), t("n")),
            (u(10), u(0)),
            (u(11), u(0)),
            (u(14), arr(&vec![entry.clone(); n])),
        ])
    };
    roundtrips::<ItemBody>(&body(20));
    rejects::<ItemBody>(&body(21), DecodeError::CountRange);
}

#[test]
fn account_vault_bodies() {
    let base = |ty: &str| {
        vec![
            (u(1), u(1)),
            (u(2), t(ty)),
            (u(3), t("n")),
            (u(10), u(0)),
            (u(11), u(0)),
        ]
    };
    let mut st = base("account-settings");
    st.extend([
        (u(30), arr(&[arr(&[t("a.de"), t("a.com")])])),
        (
            u(31),
            arr(&[map(&[
                (u(1), b(&[1; 16])),
                (u(2), b(&[2; 16])),
                (u(3), t("a.de")),
                (u(4), u(1)),
            ])]),
        ),
        (
            u(32),
            map(&[(u(1), vec![0xf5]), (u(9), map(&[(u(1), u(1))]))]),
        ),
    ]);
    let s: AccountSettingsBody = roundtrips(&map(&st));
    assert_eq!(s.settings.as_ref().map(BTreeMap::len), Some(2));
    st[5].1 = arr(&[arr(&[t("only-one")])]);
    rejects::<AccountSettingsBody>(&map(&st), DecodeError::CountRange);

    let mut c = base("contact");
    c.extend([
        (u(40), b(&[1; 16])),
        (u(41), b(&[2; 32])),
        (u(42), b(&[3; 2689])),
        (u(43), b(&[4; 1665])),
        (u(44), u(9999)),
    ]);
    roundtrips::<ContactBody>(&map(&c));
    c[9].1 = u(10_000);
    rejects::<ContactBody>(&map(&c), DecodeError::IntRange);
}

#[test]
fn api_bodies() {
    roundtrips::<EmptyBody>(&map(&[]));
    rejects::<EmptyBody>(&map(&[(u(1), u(1))]), DecodeError::UnknownKey);
    rejects::<EmptyBody>(&arr(&[]), DecodeError::WrongType);

    let e: ErrorBody = roundtrips(&map(&[(u(1), t("NotFound")), (u(2), vec![NULL])]));
    assert_eq!(e.detail, None);
    roundtrips::<ErrorBody>(&map(&[(u(1), t("NotFound")), (u(2), t(""))]));
    rejects::<ErrorBody>(
        &map(&[(u(1), t("")), (u(2), vec![NULL])]),
        DecodeError::WrongLength,
    );
    rejects::<ErrorBody>(&map(&[(u(1), t("x"))]), DecodeError::MissingKey);
    rejects::<ErrorBody>(
        &map(&[(u(1), t("x")), (u(2), vec![NULL]), (u(3), u(0))]),
        DecodeError::UnknownKey,
    );

    let h: HealthResponse = roundtrips(&map(&[(u(1), t("degraded")), (u(2), t("standby"))]));
    assert_eq!(
        (h.status, h.role),
        (HealthStatus::Degraded, ServerRole::Standby)
    );
    assert_eq!(HealthStatus::ALL.len(), 2);
    assert_eq!(HealthStatus::from_name("ok"), Some(HealthStatus::Ok));
    rejects::<HealthResponse>(
        &map(&[(u(1), t("fine")), (u(2), t("primary"))]),
        DecodeError::InvalidValue,
    );

    // verifier-update: at least one verifier, each with its envelope
    let (one, two) = (|k| (u(k), b(&[1; 32])), |k| (u(k), b(&[2; 32])));
    for bad in [
        vec![],
        vec![one(1)],
        vec![one(2)],
        vec![two(3)],
        vec![one(1), two(4)],
        vec![one(1), one(2), two(3)],
    ] {
        rejects::<VerifierUpdateRequest>(&map(&bad), DecodeError::Rule(Rule::VerifierUpdate));
    }
    roundtrips::<VerifierUpdateRequest>(&map(&[one(1), two(3)]));
    roundtrips::<VerifierUpdateRequest>(&map(&[one(2), two(4)]));

    // blob size range
    rejects::<BlobCreateRequest>(
        &map(&[(u(1), b(&[1; 16])), (u(2), b(&[2; 16])), (u(3), u(583))]),
        DecodeError::IntRange,
    );
    roundtrips::<BlobCreateRequest>(&map(&[
        (u(1), b(&[1; 16])),
        (u(2), b(&[2; 16])),
        (u(3), u(584)),
    ]));

    // vault genesis: the commit must have counter 0
    let genesis = arr(&with(
        &with(&common::commit_items(0), 3, u(0)),
        4,
        b(&[0; 32]),
    ));
    let vg = map(&[
        (u(1), arr(&[tag(24, b(&genesis)), sig(4700)])),
        (u(2), arr(&[])),
    ]);
    roundtrips::<VaultGenesis>(&vg);
    let later = arr(&common::commit_items(0));
    let vg = map(&[
        (u(1), arr(&[tag(24, b(&later)), sig(4700)])),
        (u(2), arr(&[])),
    ]);
    rejects::<VaultGenesis>(&vg, DecodeError::Rule(Rule::VaultGenesisCounterZero));

    // snapshot records sorted by item_id
    let rec = |id: u8| arr(&with(&common::record_items(), 3, b(&[id; 16])));
    let snap = |records: Vec<Vec<u8>>| {
        map(&[
            (u(1), arr(&[tag(24, b(&later)), sig(4700)])),
            (u(2), arr(&records)),
            (u(3), vec![NULL]),
        ])
    };
    roundtrips::<SnapshotResponse>(&snap(vec![rec(1), rec(2)]));
    rejects::<SnapshotResponse>(
        &snap(vec![rec(2), rec(1)]),
        DecodeError::Rule(Rule::SnapshotRecordsSorted),
    );
    rejects::<SnapshotResponse>(
        &snap(vec![rec(1), rec(1)]),
        DecodeError::Rule(Rule::SnapshotRecordsSorted),
    );

    // a record inside a response keeps the record rules
    let bad = arr(&with(&common::record_items(), 5, u(7)));
    rejects::<RecordResponse>(
        &map(&[(u(1), bad)]),
        DecodeError::Rule(Rule::RecordBaseBelowRevision),
    );

    // state list sorted and unique
    let op = |id: u8| arr(&[b(&[id; 16]), u(1), b(&[0; 32])]);
    roundtrips::<StateList>(&arr(&[op(1), op(2)]));
    rejects::<StateList>(
        &arr(&[op(2), op(1)]),
        DecodeError::Rule(Rule::StateListSortedUnique),
    );
}

#[test]
fn size_limits() {
    // An item body over 256 KiB is refused before it is parsed.
    let big = map(&[
        (u(1), u(1)),
        (u(2), t("login")),
        (u(3), t("n")),
        (u(7), t(&"x".repeat(256 * 1024))),
        (u(10), u(0)),
        (u(11), u(0)),
    ]);
    rejects::<ItemBody>(&big, DecodeError::TooLarge);
    assert_eq!(ItemBody::MAX_BYTES, limits::MAX_ITEM_BODY_BYTES);
    let mut body = ItemBody::new("login".into(), "n".into(), 0, 0);
    body.notes = Some("x".repeat(256 * 1024).into());
    assert_eq!(
        body.encode(),
        Err(EncodeError::Invalid(DecodeError::TooLarge))
    );
    // A request body over 9 MiB.
    let blob = map(&[(u(1), b(&vec![0; 9 * 1024 * 1024]))]);
    rejects::<BlobCompleteRequest>(&blob, DecodeError::TooLarge);
}

#[test]
fn depth_32_map_key() {
    // A map at depth 32 with an entry: its key would sit at depth 33.
    let mut x = map(&[(u(1), u(0))]);
    for _ in 0..31 {
        x = arr(&[x]);
    }
    assert_eq!(validate(&x), Err(DecodeError::DepthExceeded));
    let mut y = map(&[]);
    for _ in 0..31 {
        y = arr(&[y]);
    }
    assert_eq!(validate(&y), Ok(()));
}

#[test]
fn raw_and_errors() {
    let r = RawCbor::new(&[0xf6]).unwrap();
    assert!(r.is_null());
    assert!(!RawCbor::new(&[0x00]).unwrap().is_null());
    assert_eq!(format!("{r:?}"), "RawCbor(1 bytes)");
    assert_eq!(format!("{:?}", Signature(vec![0; 3])), "Signature(3 bytes)");

    assert_eq!(
        DecodeError::Truncated.to_string(),
        "Truncated (encoding stage)"
    );
    assert_eq!(
        DecodeError::MissingKey.to_string(),
        "MissingKey (cddl stage)"
    );
    assert_eq!(
        DecodeError::Rule(Rule::IdMapLimit).to_string(),
        "rule id-map-limit broken"
    );
    assert_eq!(
        EncodeError::Invalid(DecodeError::IntRange).to_string(),
        "value cannot be encoded: IntRange (cddl stage)"
    );
    assert_eq!(
        EncodeError::NotCanonical.to_string(),
        "value has no canonical encoding of its own"
    );
    assert_eq!(
        EncodeError::from(DecodeError::Float),
        EncodeError::Invalid(DecodeError::Float)
    );
    let ids: std::collections::BTreeSet<&str> = Rule::ALL.iter().map(|r| r.id()).collect();
    assert_eq!(ids.len(), Rule::ALL.len());
    assert_eq!(Stage::Rule.name(), "rule");
    assert!(roundtrip("NoSuchStructure", &[]).is_none());
    assert_eq!(STRUCTURES.len(), 140);
    assert_eq!(VaultHeads::NAME, "vault-heads");
    // id-map limit: 1025 ids
    let entries: Vec<(Vec<u8>, Vec<u8>)> = (0u16..1025)
        .map(|i| {
            let mut id = [0u8; 16];
            id[..2].copy_from_slice(&i.to_be_bytes());
            (b(&id), arr(&[u(1), b(&[0; 32])]))
        })
        .collect();
    assert_eq!(
        validate(&map(&entries)),
        Err(DecodeError::Rule(Rule::IdMapLimit))
    );
    assert!(VaultHeads::decode(&map(&entries[..1024])).is_ok());
}
