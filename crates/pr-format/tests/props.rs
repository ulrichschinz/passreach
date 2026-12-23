// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Property tests, per structure family (`docs/05` §5.1 C-02):
//!
//! 1. `decode(encode(x)) == x` for generated values of every family
//!    (common, account, vault, item, pairing, local, sharing, api);
//! 2. `encode(decode(b)) == b` for every byte string a decoder accepts:
//!    mutated encodings of generated values, mutated spec vectors of all 137
//!    structures, arbitrary CBOR and random bytes;
//! 3. arbitrary profile-valid CBOR survives as an unknown `ItemBody` value
//!    through decode → modify → encode, byte for byte;
//! 4. the profile verdict agrees with an independent minicbor-based
//!    validator (`common/mini.rs`) on random, mutated and generated input.
//!
//! Adapted from the F-03f spike (`spikes/f03f/codec/tests/props.rs`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::cast_possible_truncation,
    reason = "test code: a failed expectation is a test failure"
)]

mod common;

use common::{b, head, mini, n, t, tag, u};
use pr_format::*;
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;
use proptest::strategy::ValueTree;
use std::sync::OnceLock;

// ------------------------------------------------------- arbitrary CBOR --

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
    RawCbor::new(&enc(v)).expect("generator emits deterministic CBOR")
}

/// Unknown entries: integer keys that no typed field of the map uses.
fn unknown(typed: &'static [u64]) -> impl Strategy<Value = Unknown> {
    let k = prop_oneof![0u64..120, int()].prop_filter("typed key", move |k| !typed.contains(k));
    btree_map(k, value().prop_map(|v| raw(&v)), 0..4)
}

// --------------------------------------------------- small strategies --

fn opt<S: Strategy>(s: S) -> impl Strategy<Value = Option<S::Value>>
where
    S::Value: Clone,
{
    proptest::option::weighted(0.7, s)
}

fn text() -> impl Strategy<Value = String> {
    ".{0,24}"
}

fn bounded_text(min: usize, max: usize) -> impl Strategy<Value = String> {
    "[a-zA-Z0-9äöü ]{0,40}".prop_filter_map("length", move |s: String| {
        let mut s = s;
        while s.len() > max {
            s.pop();
        }
        while s.len() < min {
            s.push('x');
        }
        Some(s)
    })
}

fn id() -> impl Strategy<Value = [u8; 16]> {
    any::<[u8; 16]>()
}

fn hash() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>()
}

fn key32() -> impl Strategy<Value = Key32> {
    any::<[u8; 32]>().prop_map(Secret::new)
}

fn sig_pub() -> impl Strategy<Value = SigPub> {
    any::<u8>().prop_map(|x| [x; 2689])
}

fn kem_pub() -> impl Strategy<Value = KemPub> {
    any::<u8>().prop_map(|x| [x; 1665])
}

fn signature() -> impl Strategy<Value = Signature> {
    (4635usize..=4730, any::<u8>()).prop_map(|(len, x)| Signature(vec![x; len]))
}

fn sealed<const MIN: usize, const MAX: usize>(
    ct_len: impl Strategy<Value = usize>,
) -> impl Strategy<Value = Sealed<MIN, MAX>> {
    (hash(), any::<[u8; 24]>(), ct_len, any::<u8>()).prop_map(|(commit, nonce, len, fill)| Sealed {
        commit,
        nonce,
        ct: vec![fill; len],
    })
}

fn sorted_ids(max: usize) -> impl Strategy<Value = Vec<[u8; 16]>> {
    proptest::collection::btree_set(id(), 0..max).prop_map(|s| s.into_iter().collect())
}

fn heads() -> impl Strategy<Value = VaultHeads> {
    btree_map(
        id(),
        (any::<u64>(), hash()).prop_map(|(counter, commit_hash)| VaultHead {
            counter,
            commit_hash,
        }),
        0..6,
    )
    .prop_map(VaultHeads)
}

fn kdf() -> impl Strategy<Value = KdfParams> {
    (65_536u64..=262_144, 3u64..=16).prop_map(|(m_kib, t)| KdfParams { m_kib, t })
}

// ------------------------------------------------------------- vault --

/// Padded body ciphertext lengths, from the smallest step to past 16 KiB.
fn body_len() -> impl Strategy<Value = usize> {
    prop_oneof![
        (9u32..=14).prop_map(|p| (1usize << p) + 16),
        (2usize..=6).prop_map(|m| m * 16_384 + 16),
    ]
}

fn record() -> impl Strategy<Value = Record> {
    (
        id(),
        id(),
        1u64..1000,
        any::<bool>(),
        any::<u32>(),
        sealed(Just(48)),
        sealed(body_len()),
    )
        .prop_flat_map(
            |(vault_id, item_id, revision, tombstone, epoch, key, body)| {
                let base = proptest::option::of(1..=revision.max(2) - 1)
                    .prop_map(move |b| b.filter(|b| *b < revision));
                (
                    Just((vault_id, item_id, revision, tombstone, epoch, key, body)),
                    base,
                )
            },
        )
        .prop_map(
            |((vault_id, item_id, revision, tombstone, epoch, key, mut body), base_revision)| {
                if tombstone {
                    body.ct.truncate(528);
                }
                Record {
                    vault_id,
                    item_id,
                    revision,
                    base_revision,
                    kind: if tombstone {
                        RecordKind::Tombstone
                    } else {
                        RecordKind::Item
                    },
                    epoch,
                    wrapped_item_key: key,
                    sealed_body: body,
                }
            },
        )
}

fn commit() -> impl Strategy<Value = Commit> {
    (
        id(),
        any::<u64>(),
        hash(),
        any::<u32>(),
        id(),
        id(),
        0u64..=9999,
        proptest::collection::btree_map(id(), (1u64..u64::MAX, hash()), 0..12),
        sorted_ids(6),
        hash(),
        any::<u64>(),
    )
        .prop_map(
            |(
                vault_id,
                counter,
                parent,
                epoch,
                account,
                device,
                seq,
                ops,
                purged,
                state_root,
                time,
            )| {
                let ops: Vec<CommitOp> = ops
                    .into_iter()
                    .map(|(item_id, (revision, record_hash))| CommitOp {
                        item_id,
                        revision,
                        record_hash,
                    })
                    .collect();
                let purged = purged
                    .into_iter()
                    .filter(|p| ops.iter().all(|o| o.item_id != *p))
                    .collect();
                let parent_hash = if counter == 0 {
                    [0; 32]
                } else if parent == [0; 32] {
                    [1; 32]
                } else {
                    parent
                };
                Commit {
                    vault_id,
                    counter,
                    parent_hash,
                    epoch,
                    author_account_id: account,
                    author_device_id: device,
                    author_chain_seq: seq,
                    ops,
                    purged,
                    state_root,
                    time,
                }
            },
        )
}

fn signed_commit() -> impl Strategy<Value = SignedCommit> {
    (commit(), signature()).prop_map(|(c, signature)| Signed {
        content: Embedded::new(c).unwrap(),
        signature,
    })
}

// -------------------------------------------------------------- item --

fn kind() -> impl Strategy<Value = FieldKind> {
    prop_oneof![
        (0usize..KnownKind::ALL.len()).prop_map(|i| FieldKind::Known(KnownKind::ALL[i])),
        text()
            .prop_filter("known kind", |s| KnownKind::from_name(s).is_none())
            .prop_map(FieldKind::Unknown),
        Just(FieldKind::Unknown("Password".into())),
        Just(FieldKind::Unknown("linked ".into())),
    ]
}

fn field_value() -> impl Strategy<Value = FieldValue> {
    prop_oneof![
        text().prop_map(|t| FieldValue::Text(t.into())),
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
        unknown(&[1, 2, 3, 4, 5, 6]),
    )
        .prop_map(
            |(field_id, kind, label, value, sensitive, section, unknown)| Field {
                field_id,
                kind,
                label: label.into(),
                value,
                sensitive,
                section: section.map(|s| s.map(Into::into)),
                unknown,
            },
        )
}

fn uri() -> impl Strategy<Value = Uri> {
    let m = prop_oneof![
        (0usize..MatchMode::ALL.len()).prop_map(|i| UriMatch::Known(MatchMode::ALL[i])),
        text()
            .prop_filter("known mode", |s| MatchMode::from_name(s).is_none())
            .prop_map(UriMatch::Unknown),
    ];
    (text(), opt(m), unknown(&[1, 2])).prop_map(|(uri, match_mode, unknown)| Uri {
        uri: uri.into(),
        match_mode,
        unknown,
    })
}

fn history() -> impl Strategy<Value = PasswordHistoryEntry> {
    (text(), any::<u64>(), unknown(&[1, 2])).prop_map(|(value, replaced_at, unknown)| {
        PasswordHistoryEntry {
            value: value.into(),
            replaced_at,
            unknown,
        }
    })
}

fn attachment() -> impl Strategy<Value = Attachment> {
    (
        id(),
        text(),
        any::<u64>(),
        key32(),
        hash(),
        opt(text()),
        unknown(&[1, 2, 3, 4, 5, 6]),
    )
        .prop_map(
            |(blob_id, file_name, size, key, blob_hash, media_type, unknown)| Attachment {
                blob_id,
                file_name: file_name.into(),
                size,
                key,
                blob_hash,
                media_type,
                unknown,
            },
        )
}

fn passkey() -> impl Strategy<Value = Passkey> {
    (
        vec(any::<u8>(), 1..40),
        text(),
        vec(any::<u8>(), 0..64),
        text(),
        opt(text()),
        prop_oneof![
            Just(-7i128),
            Just(-8),
            any::<i64>().prop_map(i128::from),
            Just(-(1i128 << 64))
        ],
        vec(any::<u8>(), 0..64),
        any::<u64>(),
        unknown(&[1, 2, 3, 4, 5, 6, 7, 8]),
    )
        .prop_map(
            |(
                credential_id,
                rp_id,
                user_handle,
                user_name,
                display_name,
                alg,
                key,
                created_at,
                unknown,
            )| Passkey {
                credential_id: credential_id.into(),
                rp_id: rp_id.into(),
                user_handle: user_handle.into(),
                user_name: user_name.into(),
                display_name: display_name.map(Into::into),
                alg,
                private_key: SecretBytes::new(key),
                created_at,
                unknown,
            },
        )
}

fn conflict() -> impl Strategy<Value = Conflict> {
    (
        prop_oneof![
            any::<u64>().prop_map(ConflictRef::Key),
            any::<[u8; 8]>().prop_map(ConflictRef::Field)
        ],
        value(),
        id(),
        any::<u64>(),
        unknown(&[1, 2, 3, 4]),
    )
        .prop_map(|(reference, v, device_id, time, unknown)| Conflict {
            reference,
            value: raw(&v),
            device_id,
            time,
            unknown,
        })
}

fn unique_ids(mut fields: Vec<Field>) -> Vec<Field> {
    let mut seen = std::collections::BTreeSet::new();
    fields.retain(|f| seen.insert(f.field_id));
    fields
}

const ITEM_KEYS: &[u64] = &[
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 99,
];

fn item_body() -> impl Strategy<Value = ItemBody> {
    let head = (
        any::<u64>(),
        text(),
        text(),
        opt(vec(field(), 0..4).prop_map(unique_ids)),
        opt(vec(uri(), 0..3)),
        opt(vec(text(), 0..3)),
        opt(text()),
    );
    let flags = (
        opt(any::<bool>()),
        opt(any::<bool>()),
        any::<u64>(),
        any::<u64>(),
        opt(opt(any::<u64>())),
        opt(any::<bool>()),
    );
    let lists = (
        opt(vec(history(), 0..3)),
        opt(vec(attachment(), 0..2)),
        opt(opt((bounded_text(1, 16), any::<u64>(), unknown(&[1, 2]))
            .prop_map(|(letters, tile, unknown)| SigilOverride {
                letters: letters.into(),
                tile,
                unknown,
            }))),
        opt(vec(
            (text(), any::<[u8; 32]>(), text(), unknown(&[1, 2, 3])).prop_map(
                |(package, cert_sha256, verified_by, unknown)| AppLink {
                    package: package.into(),
                    cert_sha256,
                    verified_by,
                    unknown,
                },
            ),
            0..2,
        )),
        opt(vec(passkey(), 0..2)),
        opt(vec(conflict(), 0..2)),
        unknown(ITEM_KEYS),
    );
    (head, flags, lists).prop_map(
        |(
            (schema_version, item_type, name, fields, uris, tags, notes),
            (favorite, reprompt, created_at, modified_at, trashed_at, archived),
            (
                password_history,
                attachments,
                sigil_override,
                app_links,
                passkeys,
                conflicts,
                unknown,
            ),
        )| ItemBody {
            schema_version,
            item_type,
            name: name.into(),
            fields,
            uris,
            tags: tags.map(|t| t.into_iter().map(Into::into).collect()),
            notes: notes.map(Into::into),
            favorite,
            reprompt,
            created_at,
            modified_at,
            trashed_at,
            archived,
            password_history,
            attachments,
            sigil_override,
            app_links,
            passkeys,
            conflicts,
            unknown,
        },
    )
}

fn vault_keys_body() -> impl Strategy<Value = VaultKeysBody> {
    (
        any::<u64>(),
        text(),
        any::<u64>(),
        any::<u64>(),
        id(),
        text(),
        btree_map(any::<u64>(), key32(), 1..4),
        unknown(&[1, 2, 3, 10, 11, 20, 21, 22]),
    )
        .prop_map(
            |(
                schema_version,
                name,
                created_at,
                modified_at,
                vault_id,
                vault_kind,
                keys,
                unknown,
            )| VaultKeysBody {
                schema_version,
                item_type: VaultKeysType::VaultKeys,
                name: name.into(),
                created_at,
                modified_at,
                vault_id,
                vault_kind,
                keys,
                unknown,
            },
        )
}

fn account_settings_body() -> impl Strategy<Value = AccountSettingsBody> {
    (
        any::<u64>(),
        text(),
        opt(vec(vec(text(), 2..4), 0..3)),
        opt(vec(
            (id(), id(), text(), any::<u64>(), unknown(&[1, 2, 3, 4])).prop_map(
                |(vault_id, item_id, host, time, unknown)| MatchConfirmation {
                    vault_id,
                    item_id,
                    host: host.into(),
                    time,
                    unknown,
                },
            ),
            0..3,
        )),
        opt(btree_map(any::<u64>(), value().prop_map(|v| raw(&v)), 0..3)),
        unknown(&[1, 2, 3, 10, 11, 30, 31, 32]),
    )
        .prop_map(
            |(schema_version, name, domain_groups, match_confirmations, settings, unknown)| {
                AccountSettingsBody {
                    schema_version,
                    item_type: AccountSettingsType::AccountSettings,
                    name: name.into(),
                    created_at: 1,
                    modified_at: 2,
                    domain_groups: domain_groups.map(|g| {
                        g.into_iter()
                            .map(|d| d.into_iter().map(Into::into).collect())
                            .collect()
                    }),
                    match_confirmations,
                    settings,
                    unknown,
                }
            },
        )
}

// ----------------------------------------------------------- account --

fn device_cert() -> impl Strategy<Value = DeviceCert> {
    (
        id(),
        sig_pub(),
        kem_pub(),
        bounded_text(1, 64),
        bounded_text(1, 32),
    )
        .prop_map(|(device_id, sig_pub, kem_pub, name, platform)| DeviceCert {
            device_id,
            sig_pub,
            kem_pub,
            name,
            platform,
        })
}

fn chain_payload() -> impl Strategy<Value = ChainPayload> {
    prop_oneof![
        (sig_pub(), kem_pub(), device_cert(), hash(), hash(), id()).prop_map(
            |(ik_sig_pub, ik_kem_pub, device, pw, key, vault)| {
                ChainPayload::Genesis(Box::new(GenesisPayload {
                    ik_sig_pub,
                    ik_kem_pub,
                    device,
                    pw_envelope_hash: pw,
                    key_envelope_hash: key,
                    account_vault_id: vault,
                }))
            }
        ),
        device_cert().prop_map(|c| ChainPayload::DeviceAdd(Box::new(c))),
        device_cert().prop_map(|c| ChainPayload::DeviceAddRecovery(Box::new(c))),
        (id(), heads()).prop_map(|(device_id, vault_heads)| ChainPayload::DeviceRevoke(
            DeviceRevokePayload {
                device_id,
                vault_heads
            }
        )),
        (id(), "[a-zäß ]{1,32}").prop_map(|(device_id, name)| ChainPayload::DeviceRename(
            DeviceRenamePayload { device_id, name }
        )),
        hash().prop_map(|h| ChainPayload::PwEnvelopeHash(PwEnvelopeHashPayload {
            pw_envelope_hash: h
        })),
        (0u64..=255, any::<u64>()).prop_map(|(min_suite, flags)| ChainPayload::SecurityState(
            SecurityStatePayload { min_suite, flags }
        )),
        (sig_pub(), kem_pub(), hash(), hash(), any::<u32>()).prop_map(|(a, b, c, d, e)| {
            ChainPayload::IdentityRotate(Box::new(IdentityRotatePayload {
                ik_sig_pub: a,
                ik_kem_pub: b,
                pw_envelope_hash: c,
                key_envelope_hash: d,
                epoch: e,
            }))
        }),
        hash().prop_map(|h| ChainPayload::RecoverySet(RecoverySetPayload {
            recovery_envelope_hash: h
        })),
        Just(ChainPayload::RecoveryRevoke),
        (
            any::<u32>(),
            proptest::collection::btree_set(id(), 1..5),
            heads()
        )
            .prop_map(|(epoch, r, vault_heads)| {
                ChainPayload::RotationBegin(RotationBeginPayload {
                    epoch,
                    remaining: r.into_iter().collect(),
                    vault_heads,
                })
            }),
        any::<u32>().prop_map(|epoch| ChainPayload::RotationEnd(RotationEndPayload { epoch })),
    ]
}

fn chain_entry() -> impl Strategy<Value = ChainEntry> {
    (
        id(),
        1u64..=9999,
        hash(),
        chain_payload(),
        any::<u64>(),
        id(),
    )
        .prop_map(|(account_id, seq, prev, payload, time, signer)| {
            let genesis = matches!(payload, ChainPayload::Genesis(_));
            let signer = match &payload {
                ChainPayload::Genesis(g) => Some(g.device.device_id),
                ChainPayload::DeviceAddRecovery(_) => None,
                ChainPayload::DeviceRename(p) => Some(p.device_id),
                _ => Some(signer),
            };
            ChainEntry {
                account_id,
                seq: if genesis { 0 } else { seq },
                prev_hash: if genesis {
                    [0; 32]
                } else if prev == [0; 32] {
                    [1; 32]
                } else {
                    prev
                },
                payload,
                time,
                signer,
            }
        })
}

fn signed_chain_entry() -> impl Strategy<Value = SignedChainEntry> {
    (chain_entry(), vec(signature(), 3)).prop_map(|(e, mut sigs)| {
        sigs.truncate(e.payload.signature_count());
        SignedChainEntry {
            content: Embedded::new(e).unwrap(),
            signatures: sigs,
        }
    })
}

fn pw_envelope() -> impl Strategy<Value = PwEnvelope> {
    (
        id(),
        kdf(),
        hash(),
        any::<u64>(),
        1u64..u64::MAX,
        sealed(Just(48)),
    )
        .prop_map(
            |(account_id, kdf, salt, created_at, envelope_version, sealed_urk)| PwEnvelope {
                account_id,
                kdf,
                salt,
                created_at,
                envelope_version,
                sealed_urk,
            },
        )
}

// --------------------------------------- pairing, local, sharing, api --

fn server_response_sig_input() -> impl Strategy<Value = ServerResponseSigInput> {
    // The all-zero nonce only with 400, 429 or 503 (`response-zero-nonce`).
    let status_nonce = prop_oneof![
        (100u64..=599, any::<[u8; 16]>()),
        prop_oneof![Just(400u64), Just(429), Just(503)].prop_map(|s| (s, [0u8; 16])),
    ];
    (
        0usize..4,
        bounded_text(1, 2048),
        hash(),
        status_nonce,
        hash(),
    )
        .prop_map(
            |(m, target, request_body_hash, (status, nonce), response_body_hash)| {
                ServerResponseSigInput {
                    method: HttpMethod::ALL[m],
                    target,
                    request_body_hash,
                    status,
                    response_body_hash,
                    nonce,
                }
            },
        )
}

fn pairing_payload() -> impl Strategy<Value = PairingPayload> {
    (id(), key32(), key32(), 0u64..=9999, hash(), heads(), id()).prop_map(
        |(account_id, urk, ask, seq, entry_hash, vault_heads, existing_device_id)| PairingPayload {
            account_id,
            urk,
            ask,
            chain_head: ChainHead { seq, entry_hash },
            vault_heads,
            existing_device_id,
        },
    )
}

fn prf_slot() -> impl Strategy<Value = PrfSlot> {
    (
        id(),
        bounded_text(1, 253),
        vec(any::<u8>(), 16..64),
        any::<[u8; 32]>(),
        sealed(Just(48)),
    )
        .prop_map(
            |(account_id, rp_id, credential_id, prf_input, sealed_urk)| PrfSlot {
                account_id,
                rp_id,
                credential_id,
                prf_input,
                sealed_urk,
            },
        )
}

fn member_log_entry() -> impl Strategy<Value = SignedMemberLogEntry> {
    (
        id(),
        any::<u64>(),
        hash(),
        0usize..3,
        id(),
        opt(0usize..3),
        opt(any::<u32>()),
        any::<u64>(),
        id(),
        signature(),
    )
        .prop_map(
            |(
                vault_id,
                seq,
                prev_hash,
                ty,
                account_id,
                role,
                epoch,
                time,
                signer_account_id,
                signature,
            )| Signed {
                content: Embedded::new(MemberLogEntry {
                    vault_id,
                    seq,
                    prev_hash,
                    entry_type: MemberLogType::ALL[ty],
                    payload: MemberPayload {
                        account_id,
                        role: role.map(|r| MemberRole::ALL[r]),
                        epoch,
                    },
                    time,
                    signer_account_id,
                })
                .unwrap(),
                signature,
            },
        )
}

fn commit_push_request() -> impl Strategy<Value = CommitPushRequest> {
    // Records name exactly the ops' items and revisions and the commit's
    // vault (`push-records-match-ops`; the hash part is pr-vault's).
    (signed_commit(), vec(record(), 12)).prop_map(|(commit, pool)| {
        let c = commit.content.value();
        let records = c
            .ops
            .iter()
            .zip(pool)
            .map(|(op, mut r)| {
                r.vault_id = c.vault_id;
                r.item_id = op.item_id;
                r.revision = op.revision;
                r.base_revision = r.base_revision.filter(|b| *b < op.revision);
                r
            })
            .collect();
        CommitPushRequest { commit, records }
    })
}

fn audit_response() -> impl Strategy<Value = AuditResponse> {
    vec(
        (
            any::<u64>(),
            opt(id()),
            bounded_text(1, 64),
            opt(bounded_text(0, 64)),
            any::<u64>(),
        )
            .prop_map(|(id, device_id, kind, source, time)| AuditEvent {
                id,
                device_id,
                kind,
                source,
                time,
            }),
        0..4,
    )
    .prop_map(|mut events| {
        // Ids unique and strictly ascending (`audit-ascending`).
        events.sort_by_key(|e| e.id);
        events.dedup_by_key(|e| e.id);
        AuditResponse { events }
    })
}

fn verifier_update() -> impl Strategy<Value = VerifierUpdateRequest> {
    (opt(key32()), opt(key32()))
        .prop_filter("at least one key", |(a, b)| a.is_some() || b.is_some())
        .prop_map(|(k_auth, recovery_auth)| VerifierUpdateRequest {
            k_auth,
            recovery_auth,
        })
}

// ------------------------------------------------------------ oracles --

/// `decode(encode(x)) == x` and the bytes are canonical.
fn value_roundtrip<T: Wire + PartialEq + std::fmt::Debug>(x: &T) -> Result<(), TestCaseError> {
    let bytes = x
        .encode()
        .map_err(|e| TestCaseError::fail(format!("{} encode: {e:?}", T::NAME)))?;
    prop_assert_eq!(&T::decode(&bytes).unwrap(), x);
    prop_assert!(validate(&bytes).is_ok());
    prop_assert!(mini::valid(&bytes));
    Ok(())
}

/// Mutations: flip, insert, delete and overwrite bytes.
fn mutated(bytes: Vec<u8>) -> impl Strategy<Value = Vec<u8>> {
    let len = bytes.len().max(1);
    vec((0usize..4, 0..len, any::<u8>()), 1..4).prop_map(move |muts| {
        let mut x = bytes.clone();
        for (op, at, byte) in muts {
            let at = at.min(x.len());
            match op {
                0 if at < x.len() => x[at] ^= 1 << (byte % 8),
                1 => x.insert(at, byte),
                2 if at < x.len() => {
                    x.remove(at);
                }
                _ if at < x.len() => x[at] = byte,
                _ => x.push(byte),
            }
        }
        x
    })
}

/// For arbitrary bytes: every structure that accepts them re-encodes them
/// exactly; anything accepted passes the profile; the profile verdict agrees
/// with the minicbor-based validator.
fn check_bytes(names: &[&str], bytes: &[u8]) -> Result<(), TestCaseError> {
    let profile = validate(bytes).is_ok();
    prop_assert_eq!(
        profile,
        mini::valid(bytes),
        "profile verdict differs from minicbor"
    );
    for name in names {
        match roundtrip(name, bytes).unwrap() {
            Roundtrip::Rejected(_) => {}
            Roundtrip::Accepted(out) => {
                prop_assert!(profile, "{} accepted what the profile rejects", name);
                prop_assert_eq!(
                    out.as_deref(),
                    Ok(bytes),
                    "{}: encode(decode(b)) != b",
                    name
                );
            }
        }
    }
    Ok(())
}

/// Valid spec vectors: (structure, bytes).
fn spec_valid() -> &'static [(String, Vec<u8>)] {
    static V: OnceLock<Vec<(String, Vec<u8>)>> = OnceLock::new();
    V.get_or_init(|| {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors");
        let m: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.join("manifest.json")).unwrap())
                .unwrap();
        let mut out = Vec::new();
        for e in m["structures"].as_array().unwrap() {
            if e["format"] != "cbor" {
                continue;
            }
            let f: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(dir.join(e["file"].as_str().unwrap())).unwrap(),
            )
            .unwrap();
            for v in f["vectors"].as_array().unwrap() {
                if v["valid"] == true {
                    let h = v["cbor"].as_str().unwrap();
                    let bytes = (0..h.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&h[i..i + 2], 16).unwrap())
                        .collect();
                    out.push((e["structure"].as_str().unwrap().to_string(), bytes));
                }
            }
        }
        out
    })
}

fn cases(n: u32) -> ProptestConfig {
    ProptestConfig {
        cases: n,
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cases(256))]

    // 1. decode(encode(x)) == x, per family.

    #[test]
    fn common_values(h in heads(), s in sealed::<16, 278_544>(16usize..600), to in (any::<u8>(), vec(any::<u8>(), 16..100)).prop_map(|(k, sealed)| SealedTo { kem_ct: [k; 1665], sealed })) {
        value_roundtrip(&h)?;
        value_roundtrip(&s)?;
        value_roundtrip(&to)?;
    }

    #[test]
    fn account_values(e in chain_entry(), se in signed_chain_entry(), pw in pw_envelope()) {
        value_roundtrip(&e)?;
        value_roundtrip(&se)?;
        prop_assert_eq!(se.hash_input(), se.content.raw());
        value_roundtrip(&pw)?;
    }

    #[test]
    fn vault_values(r in record(), c in commit(), sc in signed_commit()) {
        value_roundtrip(&r)?;
        value_roundtrip(&c)?;
        value_roundtrip(&sc)?;
        prop_assert_eq!(sc.hash_input(), &sc.content.value().encode().unwrap()[..]);
    }

    #[test]
    fn item_values(x in item_body(), vk in vault_keys_body(), st in account_settings_body()) {
        value_roundtrip(&x)?;
        value_roundtrip(&vk)?;
        value_roundtrip(&st)?;
    }

    #[test]
    fn pairing_local_sharing_values(s in server_response_sig_input(), p in pairing_payload(), prf in prf_slot(), m in member_log_entry()) {
        value_roundtrip(&s)?;
        value_roundtrip(&p)?;
        value_roundtrip(&prf)?;
        value_roundtrip(&m)?;
    }

    #[test]
    fn api_values(c in commit_push_request(), a in audit_response(), v in verifier_update(),
                  (seq, entry_hash, vault_heads) in (0u64..=9999, hash(), heads()),
                  finish_without in proptest::option::of(proptest::collection::vec(any::<[u8; 16]>(), 0..4))) {
        let chain_head = ChainHead { seq, entry_hash };
        value_roundtrip(&ReconcileRequest { chain_head, vault_heads, finish_without })?;
        value_roundtrip(&c)?;
        value_roundtrip(&a)?;
        value_roundtrip(&v)?;
    }

    // 3. preservation through modification.

    #[test]
    fn arbitrary_unknown_value_survives(v in value(), k in 19u64..100_000, name in text()) {
        prop_assume!(k != 99);
        let mut body = ItemBody::new("login".into(), "x".into(), 1, 2);
        let r = raw(&v);
        body.unknown.insert(k, r.clone());
        let bytes = body.encode().unwrap();
        let mut back = ItemBody::decode(&bytes).unwrap();
        back.name = name.into();
        back.favorite = Some(true);
        let again = ItemBody::decode(&back.encode().unwrap()).unwrap();
        prop_assert_eq!(again.unknown.get(&k).map(RawCbor::as_bytes), Some(r.as_bytes()));
    }
}

proptest! {
    #![proptest_config(cases(4000))]

    // 2. encode(decode(b)) == b on mutated and random input; 4. differential.

    #[test]
    fn mutated_spec_vectors(i in any::<proptest::sample::Index>(), seed in any::<u64>()) {
        let all = spec_valid();
        let (name, bytes) = &all[i.index(all.len())];
        let mut runner = proptest::test_runner::TestRunner::new_with_rng(
            ProptestConfig::default(),
            proptest::test_runner::TestRng::from_seed(proptest::test_runner::RngAlgorithm::ChaCha, &{
                let mut s = [0u8; 32];
                s[..8].copy_from_slice(&seed.to_le_bytes());
                s
            }),
        );
        let m = mutated(bytes.clone()).new_tree(&mut runner).unwrap().current();
        check_bytes(&[name.as_str()], &m)?;
    }

    #[test]
    fn mutated_item_body(bytes in item_body().prop_flat_map(|x| mutated(x.encode().unwrap()))) {
        check_bytes(&["ItemBody", "Field", "Uri", "Conflict"], &bytes)?;
    }

    #[test]
    fn mutated_commit_and_record(bytes in prop_oneof![
        commit().prop_flat_map(|x| mutated(x.encode().unwrap())),
        record().prop_flat_map(|x| mutated(x.encode().unwrap())),
    ]) {
        check_bytes(&["Commit", "Record", "StateList", "CommitOp"], &bytes)?;
    }

    #[test]
    fn mutated_arbitrary_cbor(bytes in value().prop_flat_map(|v| mutated(enc(&v)))) {
        check_bytes(STRUCTURES, &bytes)?;
    }

    #[test]
    fn arbitrary_cbor_is_valid(v in value()) {
        let bytes = enc(&v);
        prop_assert!(validate(&bytes).is_ok());
        prop_assert!(mini::valid(&bytes));
        let r = RawCbor::new(&bytes).unwrap();
        prop_assert_eq!(r.as_bytes(), &bytes[..]);
        check_bytes(STRUCTURES, &bytes)?;
    }

    #[test]
    fn random_bytes(bytes in vec(any::<u8>(), 0..64)) {
        check_bytes(STRUCTURES, &bytes)?;
    }

    #[test]
    fn random_cbor_like_bytes(bytes in vec(prop_oneof![
        Just(0x18u8), Just(0x19), Just(0x1a), Just(0x1b), Just(0x40), Just(0x58),
        Just(0x60), Just(0x78), Just(0x80), Just(0x81), Just(0x98), Just(0xa0),
        Just(0xa1), Just(0xb8), Just(0xd8), Just(0x18), Just(0xf4), Just(0xf6),
        Just(0xf7), Just(0xf9), Just(0xff), Just(0x50), Just(0x00), any::<u8>(),
    ], 0..48)) {
        check_bytes(STRUCTURES, &bytes)?;
    }
}
