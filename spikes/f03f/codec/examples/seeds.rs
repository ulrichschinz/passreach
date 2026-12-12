//! Write the seed corpus for the fuzz targets: `cargo run --example seeds -- <dir>`.

use f03f::own::Own;
use f03f::*;
use std::collections::BTreeMap;

type C = Codec<Own>;

fn main() {
    let dir = std::env::args().nth(1).expect("usage: seeds <dir>");
    std::fs::create_dir_all(&dir).unwrap();
    let raw = |b: &[u8]| C::raw(b).unwrap();
    let sealed = |n: usize| Sealed {
        commit: [0xc0; 32],
        nonce: [0x4e; 24],
        ct: vec![0xaa; n],
    };

    let record = Record {
        suite: Suite::Draft,
        vault_id: [0x11; 16],
        item_id: [0x22; 16],
        revision: 300,
        base_revision: Some(299),
        kind: RecordKind::Item,
        epoch: 3,
        wrapped_item_key: sealed(48),
        sealed_body: sealed(1040),
    };
    let tombstone = Record {
        base_revision: None,
        kind: RecordKind::Tombstone,
        sealed_body: sealed(528),
        ..record.clone()
    };

    let commit = Commit {
        suite: Suite::Draft,
        vault_id: [0x11; 16],
        counter: 70_000,
        parent_hash: [0x33; 32],
        epoch: 3,
        author_account_id: [0x44; 16],
        author_device_id: [0x55; 16],
        author_chain_seq: 9,
        ops: (1..4u8)
            .map(|i| Op {
                item_id: [i; 16],
                revision: u64::from(i) + 1,
                record_hash: [i ^ 0xff; 32],
            })
            .collect(),
        purged: vec![[0x66; 16]],
        state_root: [0x77; 32],
        time: 1_797_000_000,
    };
    let genesis = Commit {
        counter: 0,
        parent_hash: [0; 32],
        ops: vec![],
        purged: vec![],
        ..commit.clone()
    };

    let mut heads = VaultHeads::default();
    heads.0.insert(
        [1; 16],
        Head {
            counter: 5,
            commit_hash: [9; 32],
        },
    );
    heads.0.insert(
        [2; 16],
        Head {
            counter: u64::MAX,
            commit_hash: [8; 32],
        },
    );

    let mut unknown: Unknown = BTreeMap::new();
    unknown.insert(raw(&[0x00]), raw(&[0x20]));
    // 99: [{1: 3, 2: "x", 3: h'05'*16, 4: 7}]  (conflicts, schema-checked)
    let mut conflict = vec![0x81, 0xa4, 0x01, 0x03, 0x02, 0x61, b'x', 0x03, 0x50];
    conflict.extend([5u8; 16]);
    conflict.extend([0x04, 0x07]);
    unknown.insert(raw(&[0x18, 99]), raw(&conflict));
    // 20: 24(h'a10102')  (embedded {1: 2})
    unknown.insert(raw(&[0x14]), raw(&[0xd8, 0x18, 0x43, 0xa1, 0x01, 0x02]));
    // 14: [{1: "alt", 2: 5}]  (password_history, schema-checked)
    unknown.insert(
        raw(&[0x0e]),
        raw(&[0x81, 0xa2, 0x01, 0x63, b'a', b'l', b't', 0x02, 0x05]),
    );
    unknown.insert(
        raw(&[0x19, 0x01, 0x00]),
        raw(&[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
    );
    let mut field_unknown: Unknown = BTreeMap::new();
    field_unknown.insert(raw(&[0x07]), raw(&[0x82, 0x01, 0xf6]));
    let body = ItemBody {
        schema_version: 1,
        item_type: "login".into(),
        name: "Beispiel".into(),
        fields: Some(vec![
            Field {
                field_id: [0xf1; 8],
                kind: FieldKind::Known(KnownKind::Password),
                label: "Passwort".into(),
                value: FieldValue::Text("hunter2".into()),
                sensitive: true,
                section: Some(None),
                unknown: Unknown::new(),
            },
            Field {
                field_id: [0xf2; 8],
                kind: FieldKind::Unknown("bio".into()),
                label: String::new(),
                value: FieldValue::Other(raw(&[0xa1, 0x01, 0x41, 0x05])),
                sensitive: false,
                section: Some(Some("S".into())),
                unknown: field_unknown,
            },
            Field {
                field_id: [0xf3; 8],
                kind: FieldKind::Known(KnownKind::Linked),
                label: "Verweis".into(),
                value: FieldValue::Other(raw(&[
                    0x48, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2, 0xf2,
                ])),
                sensitive: false,
                section: None,
                unknown: Unknown::new(),
            },
        ]),
        uris: Some(vec![
            Uri {
                uri: "https://example.com".into(),
                match_mode: Some(UriMatch::Known(MatchMode::Domain)),
                unknown: Unknown::new(),
            },
            Uri {
                uri: "x".into(),
                match_mode: Some(UriMatch::Unknown("subdomain".into())),
                unknown: Unknown::new(),
            },
        ]),
        tags: Some(vec!["arbeit".into()]),
        notes: Some("Notiz äöü".into()),
        favorite: Some(false),
        reprompt: Some(true),
        created_at: 1_700_000_000,
        modified_at: 1_797_000_000,
        trashed_at: Some(None),
        archived: Some(false),
        unknown,
    };

    let seeds: Vec<(&str, Vec<u8>)> = vec![
        ("record", C::encode_record(&record).unwrap()),
        ("tombstone", C::encode_record(&tombstone).unwrap()),
        ("commit", C::encode_commit(&commit).unwrap()),
        ("genesis", C::encode_commit(&genesis).unwrap()),
        ("heads", C::encode_vault_heads(&heads).unwrap()),
        (
            "heads-empty",
            C::encode_vault_heads(&VaultHeads::default()).unwrap(),
        ),
        ("body", C::encode_item_body(&body).unwrap()),
        (
            "body-minimal",
            C::encode_item_body(&ItemBody::default()).unwrap(),
        ),
        // a few invalid shapes so the fuzzer knows the forbidden encodings exist
        ("x-nonshortest", vec![0xa1, 0x18, 0x14, 0x19, 0x00, 0x01]),
        ("x-indefinite", vec![0xa1, 0x14, 0x9f, 0x01, 0xff]),
        (
            "x-float-tag",
            vec![0xa2, 0x14, 0xf9, 0x00, 0x00, 0x15, 0xc1, 0x00],
        ),
        ("x-embedded", vec![0xa1, 0x14, 0xd8, 0x18, 0x42, 0x81, 0x00]),
    ];
    for (name, bytes) in seeds {
        std::fs::write(format!("{dir}/{name}"), bytes).unwrap();
    }
}
