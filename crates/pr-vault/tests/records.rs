// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Sealing and opening records (`spec/protocol.md` §6.1), mixed epochs,
//! and the item templates.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::*;
use pr_crypto::{SymmetricKey, aead_seal, pad};
use pr_format::{ItemBody, KnownKind, Record, RecordBodyAad, RecordKind, Wire};
use pr_vault::{
    BuildError, Damage, Keyring, Language, OpenError, RecordContent, RecordMeta, VaultKeys,
    open_record, seal_record, template, templates,
};

fn meta(revision: u64, base: Option<u64>, epoch: u32) -> RecordMeta {
    RecordMeta {
        vault_id: VAULT,
        item_id: item(1),
        revision,
        base_revision: base,
        epoch,
    }
}

#[test]
fn items_and_tombstones_round_trip() {
    let keys = keyring(&[0]);
    let body = content(login("Mail", "secret", T0));
    let r = record(item(1), 3, Some(2), &body);
    assert_eq!(r.kind, RecordKind::Item);
    assert_eq!(r.sealed_body.ct.len(), 512 + 16);
    assert_eq!(open_record(&keys, &r).unwrap(), body);
    // The record decodes (pr-format's rules hold) and re-encodes identically.
    let bytes = r.encode().unwrap();
    assert_eq!(Record::decode(&bytes).unwrap(), r);

    let t = record(item(1), 4, Some(3), &RecordContent::Tombstone);
    assert_eq!(t.kind, RecordKind::Tombstone);
    assert_eq!(t.sealed_body.ct.len(), 512 + 16);
    assert_eq!(
        open_record(&Keyring::new(), &t).unwrap(),
        RecordContent::Tombstone
    );
    assert!(RecordContent::Tombstone.body().is_none());
    // Every seal is fresh (item key and nonces).
    assert_ne!(record(item(1), 3, Some(2), &body), r);
}

#[test]
fn larger_bodies_use_the_padding_steps() {
    let mut b = login("Big", "p", T0);
    b.notes = Some(text(&"n".repeat(5000)));
    let r = record(item(1), 1, None, &content(b.clone()));
    assert_eq!(r.sealed_body.ct.len(), 8192 + 16);
    assert_eq!(open_record(&keyring(&[0]), &r).unwrap(), content(b));
}

#[test]
fn sealing_refuses_bad_input() {
    let k = vault_key(0);
    let body = content(login("M", "p", T0));
    assert_eq!(
        seal_record(&k, &meta(0, None, 0), &body).unwrap_err(),
        BuildError::Revision
    );
    assert_eq!(
        seal_record(&k, &meta(2, Some(2), 0), &body).unwrap_err(),
        BuildError::Revision
    );
    let mut big = login("Big", "p", T0);
    big.notes = Some(text(&"x".repeat(256 * 1024)));
    assert_eq!(
        seal_record(&k, &meta(1, None, 0), &content(big)).unwrap_err(),
        BuildError::ItemTooLarge
    );
}

#[test]
fn missing_and_wrong_keys() {
    let r = record(item(1), 1, None, &content(login("M", "p", T0)));
    assert_eq!(
        open_record(&Keyring::new(), &r).unwrap_err(),
        OpenError::MissingKey { epoch: 0 }
    );
    let mut wrong = Keyring::new();
    wrong.insert(0, SymmetricKey::from_bytes(&[1; 32]));
    assert_eq!(
        open_record(&wrong, &r).unwrap_err(),
        OpenError::Damaged(Damage::ItemKey)
    );
}

#[test]
fn tampering_damages_only_the_record() {
    let keys = keyring(&[0]);
    let r = record(item(1), 2, Some(1), &content(login("M", "p", T0)));
    // Body ciphertext changed.
    let mut t = r.clone();
    t.sealed_body.ct[0] ^= 1;
    assert_eq!(
        open_record(&keys, &t).unwrap_err(),
        OpenError::Damaged(Damage::Body)
    );
    // The wrapped key of another item (AAD binds item, revision, kind, epoch).
    let other = record(item(2), 2, Some(1), &content(login("M", "p", T0)));
    let mut t = r.clone();
    t.wrapped_item_key = other.wrapped_item_key.clone();
    assert_eq!(
        open_record(&keys, &t).unwrap_err(),
        OpenError::Damaged(Damage::ItemKey)
    );
    // Same item, other revision.
    let mut t = r.clone();
    t.revision = 3;
    assert_eq!(
        open_record(&keys, &t).unwrap_err(),
        OpenError::Damaged(Damage::ItemKey)
    );
    // Item record presented as a tombstone opens as a tombstone without
    // reading the body; the commit's record hash covers the kind.
    let mut t = r;
    t.kind = RecordKind::Tombstone;
    assert_eq!(open_record(&keys, &t).unwrap(), RecordContent::Tombstone);
}

/// A record whose body is sealed correctly but holds `plaintext` (already
/// padded or not), as a faulty author could write it.
fn crafted(padded: &[u8]) -> Record {
    let mut r = record(item(1), 1, None, &content(login("M", "p", T0)));
    let item_key = SymmetricKey::from_bytes(&[9; 32]);
    let key_aad = pr_format::RecordKeyAad {
        vault_id: VAULT,
        item_id: item(1),
        revision: 1,
        kind: RecordKind::Item,
        epoch: 0,
    }
    .encode()
    .unwrap();
    let w = aead_seal(&vault_key(0), &key_aad, item_key.as_bytes()).unwrap();
    r.wrapped_item_key = pr_format::SealedKey {
        commit: w.commit,
        nonce: w.nonce,
        ct: w.ct,
    };
    let body_aad = RecordBodyAad {
        vault_id: VAULT,
        item_id: item(1),
        revision: 1,
        kind: RecordKind::Item,
        epoch: 0,
    }
    .encode()
    .unwrap();
    let b = aead_seal(&item_key, &body_aad, padded).unwrap();
    r.sealed_body = pr_format::SealedBody {
        commit: b.commit,
        nonce: b.nonce,
        ct: b.ct,
    };
    r
}

#[test]
fn author_errors_are_typed() {
    let keys = keyring(&[0]);
    // Not padded: 512 bytes with a length prefix beyond the buffer.
    let mut junk = vec![0xff; 512];
    junk[..4].copy_from_slice(&600u32.to_be_bytes());
    assert_eq!(
        open_record(&keys, &crafted(&junk)).unwrap_err(),
        OpenError::Damaged(Damage::Padding)
    );
    // Padded, but not an ItemBody.
    let not_body = pad(&[0x82, 0x01, 0x02]).unwrap();
    assert_eq!(
        open_record(&keys, &crafted(not_body.expose())).unwrap_err(),
        OpenError::Damaged(Damage::Content)
    );
    // A valid body round-trips through the crafted path (control).
    let body = login("M", "p", T0);
    let ok = pad(&body.encode().unwrap()).unwrap();
    assert_eq!(
        open_record(&keys, &crafted(ok.expose())).unwrap(),
        content(body)
    );
}

#[test]
fn mixed_epochs() {
    let mut keys = keyring(&[0, 1]);
    assert_eq!(keys.current_epoch(), Some(1));
    assert_eq!(keys.epochs().collect::<Vec<_>>(), vec![0, 1]);
    let old = record_in(VAULT, item(1), 1, None, 0, &content(login("Old", "p", T0)));
    let new = record_in(VAULT, item(2), 1, None, 1, &content(login("New", "p", T0)));
    assert!(open_record(&keys, &old).is_ok());
    assert!(open_record(&keys, &new).is_ok());
    // Under the other epoch's key the record does not open.
    let mut swapped = Keyring::new();
    swapped.insert(0, vault_key(1));
    assert_eq!(
        open_record(&swapped, &old).unwrap_err(),
        OpenError::Damaged(Damage::ItemKey)
    );
    assert!(keys.remove(0).is_some());
    assert!(keys.key(0).is_none());
    assert_eq!(
        open_record(&keys, &old).unwrap_err(),
        OpenError::MissingKey { epoch: 0 }
    );
    // The keyring never prints key bytes.
    let dbg = format!("{keys:?}");
    assert!(dbg.contains("epochs") && !dbg.contains("90"), "{dbg}");
}

#[test]
fn templates_are_complete_and_valid() {
    let all = templates();
    assert_eq!(all.len(), 11);
    let ids: Vec<_> = all.iter().map(|t| t.id).collect();
    for want in [
        "login",
        "card",
        "identity",
        "note",
        "ssh-key",
        "wifi",
        "software-license",
        "bank-account",
        "id-document",
        "api-access",
        "custom",
    ] {
        assert!(ids.contains(&want), "{want}");
    }
    assert!(all.windows(2).all(|w| w[0].order < w[1].order));
    for t in all {
        assert!(!t.name.de.is_empty() && !t.name.en.is_empty());
        for f in t.fields {
            assert!(
                KnownKind::from_name(f.kind).is_some(),
                "{}: unknown kind {}",
                t.id,
                f.kind
            );
            assert!(!f.label.get(Language::De).is_empty());
            assert!(!f.label.get(Language::En).is_empty());
        }
        let body = t.instantiate(text("Test"), Language::De, T0).unwrap();
        assert_eq!(body.item_type, t.id);
        assert_eq!(body.fields.as_ref().map_or(0, Vec::len), t.fields.len());
        assert_eq!(body.uris.is_some(), t.uris);
        // A template item is a valid body.
        let bytes = body.encode().unwrap();
        assert_eq!(ItemBody::decode(&bytes).unwrap(), body);
    }
    let login = template("login").unwrap();
    assert_eq!(login.name.get(Language::En), "Login");
    let item = login.instantiate(text("X"), Language::En, T0).unwrap();
    let fields = item.fields.unwrap();
    assert_eq!(fields[1].label.expose(), "Password");
    assert!(fields[1].sensitive);
    assert_ne!(fields[0].field_id, fields[1].field_id);
    assert_eq!(template("card").unwrap().name.get(Language::De), "Karte");
    assert!(template("passport").is_none());
}

#[test]
fn new_field_ids_avoid_existing_ones() {
    let existing = vec![field(1, KnownKind::Text, "a", "b")];
    for _ in 0..100 {
        assert_ne!(pr_vault::new_field_id(&existing).unwrap(), [1; 8]);
    }
}

/// build.rs reads only a TOML subset; the `toml` crate must read the same
/// files to exactly the table it built (ADR 0623).
#[test]
fn build_script_reads_the_templates_as_toml_does() {
    let dir = repo_root().join("crates/pr-vault/templates");
    let mut seen = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let doc: toml::Table = std::fs::read_to_string(&path).unwrap().parse().unwrap();
        let id = doc["id"].as_str().unwrap();
        let t = template(id).unwrap_or_else(|| panic!("{id} missing from the table"));
        assert_eq!(t.order, doc["order"].as_integer().unwrap());
        assert_eq!(
            t.uris,
            doc.get("uris").is_some_and(|v| v.as_bool().unwrap())
        );
        assert_eq!(t.name.de, doc["name"]["de"].as_str().unwrap());
        assert_eq!(t.name.en, doc["name"]["en"].as_str().unwrap());
        let fields = doc
            .get("fields")
            .and_then(|f| f.as_array())
            .cloned()
            .unwrap_or_default();
        assert_eq!(t.fields.len(), fields.len(), "{id}");
        for (f, d) in t.fields.iter().zip(&fields) {
            assert_eq!(f.kind, d["kind"].as_str().unwrap());
            assert_eq!(f.label.de, d["label"]["de"].as_str().unwrap());
            assert_eq!(f.label.en, d["label"]["en"].as_str().unwrap());
            assert_eq!(
                f.sensitive,
                d.get("sensitive").is_some_and(|v| v.as_bool().unwrap())
            );
        }
        seen += 1;
    }
    assert_eq!(seen, templates().len());
}
