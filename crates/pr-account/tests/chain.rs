// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Full and incremental verification, head checks, device records and the
//! builders' own refusals (`spec/protocol.md` §5). Most chains here use the
//! placeholder signatures (fast); `tests/chain_vectors.rs` covers the same
//! rules with real signatures.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use std::collections::BTreeMap;

use common::*;
use pr_account::{
    AccountError, ChainError, ChainRule, ChainState, DeviceStatus, GrantError, HeadStatus,
    LinkError, PlaceholderKey, RotationError, Signer, TextError, append, device_add,
    device_add_recovery, device_rename, device_revoke, genesis_entry, revoke_recovery,
    security_state,
};
use pr_crypto::h;
use pr_format::{
    BootstrapResponse, ChainHead, ChainPayload, DecodeError, DeviceCert, Id16,
    IdentityRotatePayload, RotationBeginPayload, RotationEndPayload, SignedChainEntry, VaultHead,
    VaultHeads,
};
use proptest::prelude::*;

const ACCOUNT: Id16 = [0xa1; 16];

fn pcert(n: u8) -> DeviceCert {
    DeviceCert {
        device_id: device_id(n),
        sig_pub: [n; 2689],
        kem_pub: [n; 1665],
        name: format!("p{n}"),
        platform: "test".into(),
    }
}

fn pkey(n: u8) -> PlaceholderKey {
    PlaceholderKey::new(&[n; 2689])
}

/// IK generation `g` (100 + g).
fn ik(g: u8) -> PlaceholderKey {
    PlaceholderKey::new(&[100 + g; 2689])
}

fn heads(c: u64) -> VaultHeads {
    let mut m = BTreeMap::new();
    m.insert(
        [0xb1; 16],
        VaultHead {
            counter: c,
            commit_hash: [c as u8; 32],
        },
    );
    VaultHeads(m)
}

/// A placeholder-signed chain under construction.
struct Chain {
    entries: Vec<SignedChainEntry>,
    state: ChainState,
    ik_gen: u8,
}

impl Chain {
    fn new() -> Self {
        let g = genesis_entry(
            ACCOUNT,
            &ik(0),
            &[100; 1665],
            pcert(0),
            &pkey(0),
            [1; 32],
            [2; 32],
            [0xb1; 16],
            T0,
        )
        .unwrap();
        let state =
            ChainState::verify_full(std::slice::from_ref(&g), &h(g.hash_input()), &MOCK).unwrap();
        Self {
            entries: vec![g],
            state,
            ik_gen: 0,
        }
    }

    fn signer(n: u8) -> (Id16, PlaceholderKey) {
        (device_id(n), pkey(n))
    }

    fn push(
        &mut self,
        r: Result<(SignedChainEntry, ChainState), AccountError>,
    ) -> Result<(), AccountError> {
        let (e, s) = r?;
        self.entries.push(e);
        self.state = s;
        Ok(())
    }

    fn add(&mut self, by: u8, n: u8) -> Result<(), AccountError> {
        let (id, k) = Self::signer(by);
        let r = device_add(
            &self.state,
            Signer {
                device_id: id,
                key: &k,
            },
            pcert(n),
            T0,
            &MOCK,
        );
        self.push(r)
    }

    fn add_recovery(&mut self, n: u8) -> Result<(), AccountError> {
        let r = device_add_recovery(&self.state, &ik(self.ik_gen), pcert(n), T0, &MOCK);
        self.push(r)
    }

    fn revoke(&mut self, by: u8, n: u8) -> Result<(), AccountError> {
        let (id, k) = Self::signer(by);
        let r = device_revoke(
            &self.state,
            Signer {
                device_id: id,
                key: &k,
            },
            device_id(n),
            heads(self.entries.len() as u64),
            T0,
            &MOCK,
        );
        self.push(r)
    }

    fn rename(&mut self, by: u8, name: &str) -> Result<(), AccountError> {
        let (id, k) = Self::signer(by);
        let r = device_rename(
            &self.state,
            Signer {
                device_id: id,
                key: &k,
            },
            name,
            T0,
            &MOCK,
        );
        self.push(r)
    }

    fn other(&mut self, by: u8, payload: ChainPayload) -> Result<(), AccountError> {
        let (id, k) = Self::signer(by);
        let r = append(&self.state, payload, Some(id), &[&k], T0, &MOCK);
        self.push(r)
    }

    /// rotation_begin + identity_rotate by `by`, keeping `remaining`.
    fn rotate(&mut self, by: u8, remaining: &[u8]) -> Result<(), AccountError> {
        let (id, k) = Self::signer(by);
        let epoch = self.state.epoch() + 1;
        let mut rem: Vec<Id16> = remaining.iter().map(|n| device_id(*n)).collect();
        rem.sort();
        let begin = ChainPayload::RotationBegin(RotationBeginPayload {
            epoch,
            remaining: rem,
            vault_heads: heads(1),
        });
        let b = pr_account::sign_entry(self.state.next_entry(begin, Some(id), T0), &[&k])?;
        let mid = self.state.extend(std::slice::from_ref(&b), &MOCK)?;
        let next_ik = ik(self.ik_gen + 1);
        let rot = ChainPayload::IdentityRotate(Box::new(IdentityRotatePayload {
            ik_sig_pub: [101 + self.ik_gen; 2689],
            ik_kem_pub: [101 + self.ik_gen; 1665],
            pw_envelope_hash: [3; 32],
            key_envelope_hash: [4; 32],
            epoch,
        }));
        let r = pr_account::sign_entry(
            mid.next_entry(rot, Some(id), T0),
            &[&k, &ik(self.ik_gen), &next_ik],
        )?;
        let st = mid.extend(std::slice::from_ref(&r), &MOCK)?;
        self.entries.push(b);
        self.entries.push(r);
        self.state = st;
        self.ik_gen += 1;
        Ok(())
    }

    fn end(&mut self, by: u8) -> Result<(), AccountError> {
        let epoch = self.state.epoch();
        self.other(by, ChainPayload::RotationEnd(RotationEndPayload { epoch }))
    }

    fn genesis(&self) -> [u8; 32] {
        h(self.entries[0].hash_input())
    }
}

/// A chain with every entry type.
fn full_chain() -> Chain {
    let mut c = Chain::new();
    c.add(0, 1).unwrap();
    c.add(1, 2).unwrap();
    c.add_recovery(3).unwrap();
    c.revoke(0, 2).unwrap();
    c.other(
        1,
        ChainPayload::PwEnvelopeHash(pr_format::PwEnvelopeHashPayload {
            pw_envelope_hash: [9; 32],
        }),
    )
    .unwrap();
    c.other(
        1,
        ChainPayload::RecoverySet(pr_format::RecoverySetPayload {
            recovery_envelope_hash: [8; 32],
        }),
    )
    .unwrap();
    c.rotate(0, &[0, 1]).unwrap();
    c.add(1, 4).unwrap();
    c.end(4).unwrap();
    c.other(0, ChainPayload::RecoveryRevoke).unwrap();
    c.other(
        0,
        ChainPayload::SecurityState(pr_format::SecurityStatePayload {
            min_suite: 0,
            flags: 0,
        }),
    )
    .unwrap();
    c
}

#[test]
fn full_chain_state() {
    let c = full_chain();
    let st = ChainState::verify_full(&c.entries, &c.genesis(), &MOCK).unwrap();
    assert_eq!(st, c.state);
    assert_eq!(st.len(), 13);
    assert!(!st.is_empty());
    assert_eq!(st.head().seq, 12);
    assert_eq!(st.epoch(), 1);
    assert_eq!(st.ik_sig_pub(), &[101; 2689]);
    assert_eq!(st.ik_kem_pub(), &[101; 1665]);
    assert_eq!(st.pw_envelope_hash(), &[3; 32]);
    assert_eq!(st.key_envelope_hash(), &[4; 32]);
    assert!(st.recovery_envelope_hash().is_none());
    assert_eq!(st.min_suite(), 0);
    assert_eq!(
        st.active_devices(),
        vec![device_id(0), device_id(1), device_id(4)]
    );
    let d2 = st.device(&device_id(2)).unwrap();
    assert_eq!(d2.inactive_from(), Some(4));
    assert_eq!(d2.cutoff(), Some(&heads(4)));
    let d3 = st.device(&device_id(3)).unwrap();
    assert!(matches!(
        d3.status,
        DeviceStatus::Excluded {
            seq: 7,
            epoch: 1,
            ..
        }
    ));
    assert_eq!(d3.cutoff(), Some(&heads(1)));
    assert_eq!(st.devices().count(), 5);
    // The same chain with real signatures fails at genesis.
    assert_eq!(
        ChainState::verify_full(&c.entries, &c.genesis(), &REAL).unwrap_err(),
        ChainError {
            rule: ChainRule::Signature,
            seq: 0
        }
    );
}

#[test]
fn recovery_hash_is_cleared_by_rotation() {
    let mut c = Chain::new();
    c.other(
        0,
        ChainPayload::RecoverySet(pr_format::RecoverySetPayload {
            recovery_envelope_hash: [8; 32],
        }),
    )
    .unwrap();
    assert_eq!(c.state.recovery_envelope_hash(), Some(&[8; 32]));
    c.rotate(0, &[0]).unwrap();
    assert!(c.state.recovery_envelope_hash().is_none());
    // A second rotation needs rotation_end of the first.
    let e = c.rotate(0, &[0]).unwrap_err();
    assert_eq!(e.rule_id(), Some("chain-rotation-order"));
    c.end(0).unwrap();
    c.rotate(0, &[0]).unwrap();
    assert_eq!(c.state.epoch(), 2);
    // The genesis IK cannot enrol after two rotations.
    let e = device_add_recovery(&c.state, &ik(0), pcert(9), T0, &MOCK).unwrap_err();
    assert_eq!(e.rule_id(), Some("chain-current-ik"));
    assert!(device_add_recovery(&c.state, &ik(2), pcert(9), T0, &MOCK).is_ok());
}

#[test]
fn head_checks() {
    let c = full_chain();
    let st = &c.state;
    let head = st.head();
    assert_eq!(st.check_head(&head).unwrap(), HeadStatus::Current);
    assert_eq!(
        st.check_head(&ChainHead {
            seq: 20,
            entry_hash: [0; 32]
        })
        .unwrap(),
        HeadStatus::More
    );
    let five = ChainHead {
        seq: 5,
        entry_hash: *st.entry_hash(5).unwrap(),
    };
    assert_eq!(
        st.check_head(&five).unwrap(),
        HeadStatus::Behind { server_seq: 5 }
    );
    assert_eq!(
        st.check_head(&ChainHead {
            seq: 5,
            entry_hash: [0; 32]
        })
        .unwrap_err()
        .rule,
        ChainRule::Fork
    );
    assert!(st.require_at_least(&five).is_ok());
    assert_eq!(
        st.require_at_least(&ChainHead {
            seq: 13,
            entry_hash: [0; 32]
        })
        .unwrap_err()
        .rule,
        ChainRule::Rollback
    );
    assert_eq!(
        st.require_at_least(&ChainHead {
            seq: 3,
            entry_hash: [0; 32]
        })
        .unwrap_err()
        .rule,
        ChainRule::Fork
    );
    assert!(st.entry_hash(u64::MAX).is_none());
    // A page that ends past the head it names.
    let prefix = ChainState::verify_full(&c.entries[..5], &c.genesis(), &MOCK).unwrap();
    let e = prefix
        .verify_page(&c.entries[5..], &five, &MOCK)
        .unwrap_err();
    assert_eq!(e.rule, ChainRule::HeadHash);
    // Unpaired rotation_begin at the head.
    let begin_seq = 7;
    let upto = ChainState::verify_full(&c.entries[..begin_seq], &c.genesis(), &MOCK).unwrap();
    let begin_head = ChainHead {
        seq: begin_seq as u64,
        entry_hash: h(c.entries[begin_seq].hash_input()),
    };
    let e = upto
        .verify_page(&c.entries[begin_seq..=begin_seq], &begin_head, &MOCK)
        .unwrap_err();
    assert_eq!(e.rule, ChainRule::RotationOrder);
    // ... but fine when the head lies beyond it.
    let (mid, status) = upto
        .verify_page(&c.entries[begin_seq..=begin_seq], &head, &MOCK)
        .unwrap();
    assert_eq!(status, HeadStatus::More);
    assert!(mid.rotation().is_some_and(|r| !r.rotated));
    assert_eq!(
        mid.check_head(&begin_head).unwrap_err().rule,
        ChainRule::RotationOrder
    );
    let (done, status) = mid
        .verify_page(&c.entries[begin_seq + 1..], &head, &MOCK)
        .unwrap();
    assert_eq!(status, HeadStatus::Current);
    assert_eq!(&done, st);
    // Only old entries while the head is further on.
    let e = st
        .verify_page(
            &c.entries[2..4],
            &ChainHead {
                seq: 20,
                entry_hash: [0; 32],
            },
            &MOCK,
        )
        .unwrap_err();
    assert_eq!(e.rule, ChainRule::Gap);
}

#[test]
fn bootstrap_pages() {
    let a = account();
    let resp = |chain: Vec<SignedChainEntry>, head_seq: u64| BootstrapResponse {
        chain,
        pw_envelope: a.pw_envelope.clone(),
        key_envelope: a.key_envelope.clone(),
        head_seq,
        recovery_envelope: None,
    };
    let pin = *a.state.genesis_hash();
    let (st, s) =
        ChainState::verify_bootstrap(&resp(vec![a.genesis.clone()], 0), &pin, &REAL).unwrap();
    assert_eq!(s, HeadStatus::Current);
    assert_eq!(st, a.state);
    let (_, s) =
        ChainState::verify_bootstrap(&resp(vec![a.genesis.clone()], 3), &pin, &REAL).unwrap();
    assert_eq!(s, HeadStatus::More);
    assert_eq!(
        ChainState::verify_bootstrap(&resp(vec![], 0), &pin, &REAL)
            .unwrap_err()
            .rule,
        ChainRule::NotGenesis
    );
    assert!(pr_account::checks::check_bootstrap(&resp(vec![a.genesis.clone()], 0), &REAL).is_ok());
}

#[test]
fn extend_refuses_links_that_do_not_hold() {
    let c = full_chain();
    let g = c.genesis();
    let prefix = ChainState::verify_full(&c.entries[..6], &g, &MOCK).unwrap();
    // Overlap is fine, a gap is not.
    assert_eq!(prefix.extend(&c.entries[3..], &MOCK).unwrap(), c.state);
    assert_eq!(
        prefix.extend(&c.entries[7..], &MOCK).unwrap_err().rule,
        ChainRule::Gap
    );
    // A known entry after new ones, or any repeat in a full verification.
    let mut dup = c.entries[6..9].to_vec();
    dup.push(c.entries[7].clone());
    assert_eq!(
        prefix.extend(&dup, &MOCK).unwrap_err().rule,
        ChainRule::PageLinked
    );
    let mut dup = c.entries[..4].to_vec();
    dup.push(c.entries[3].clone());
    assert_eq!(
        ChainState::verify_full(&dup, &g, &MOCK).unwrap_err().rule,
        ChainRule::PageLinked
    );
    // Re-delivering genesis is an overlap; a different genesis is a fork.
    assert_eq!(prefix.extend(&c.entries[..1], &MOCK).unwrap(), prefix);
    let other = Chain::new();
    let mut alt = Chain::new();
    alt.add(0, 7).unwrap();
    assert_eq!(
        prefix.extend(&alt.entries[1..2], &MOCK).unwrap_err().rule,
        ChainRule::Fork
    );
    let _ = other;
    // Not a genesis first.
    assert_eq!(
        ChainState::verify_full(&c.entries[1..], &g, &MOCK)
            .unwrap_err()
            .rule,
        ChainRule::NotGenesis
    );
    assert_eq!(
        ChainState::verify_full(&[], &g, &MOCK).unwrap_err().rule,
        ChainRule::NotGenesis
    );
}

#[test]
fn builders_refuse_what_receivers_would_refuse() {
    let mut c = Chain::new();
    c.add(0, 1).unwrap();
    // Re-adding an id.
    assert_eq!(
        c.add(0, 1).unwrap_err().rule_id(),
        Some("chain-device-unique")
    );
    // Revoking an unknown device, or by an unknown signer.
    assert_eq!(c.revoke(0, 9).unwrap_err(), AccountError::RevokeTarget);
    assert_eq!(c.revoke(9, 1).unwrap_err(), AccountError::DeviceNotActive);
    assert_eq!(c.add(9, 5).unwrap_err(), AccountError::DeviceNotActive);
    // A device key that does not match its certificate.
    let r = device_add(
        &c.state,
        Signer {
            device_id: device_id(1),
            key: &pkey(0),
        },
        pcert(5),
        T0,
        &MOCK,
    );
    assert_eq!(r.unwrap_err().rule_id(), Some("chain-signature"));
    // A minimum suite above this client's.
    let r = security_state(
        &c.state,
        Signer {
            device_id: device_id(0),
            key: &pkey(0),
        },
        1,
        T0,
        &MOCK,
    );
    assert_eq!(
        r.unwrap_err(),
        AccountError::Chain(ChainError {
            rule: ChainRule::MinSuite,
            seq: 2
        })
    );
    let r = revoke_recovery(
        &c.state,
        Signer {
            device_id: device_id(7),
            key: &pkey(7),
        },
        T0,
        &MOCK,
    );
    assert_eq!(r.unwrap_err(), AccountError::DeviceNotActive);
    // rotation_begin without remaining signer, unknown device, skipped epoch.
    let bad = |rem: Vec<Id16>, epoch| {
        ChainPayload::RotationBegin(RotationBeginPayload {
            epoch,
            remaining: rem,
            vault_heads: heads(1),
        })
    };
    for p in [
        bad(vec![device_id(1)], 1),
        bad(vec![device_id(0), device_id(9)], 1),
        bad(vec![device_id(0)], 2),
    ] {
        assert_eq!(
            c.other(0, p).unwrap_err().rule_id(),
            Some("chain-rotation-order")
        );
    }
    // next_entry fills seq and prev_hash.
    let e = c
        .state
        .next_entry(ChainPayload::RecoveryRevoke, Some(device_id(0)), 5);
    assert_eq!(e.seq, 2);
    assert_eq!(&e.prev_hash, c.state.entry_hash(1).unwrap());
    assert_eq!(e.account_id, ACCOUNT);
    // Another account's entry.
    let mut foreign = c
        .state
        .next_entry(ChainPayload::RecoveryRevoke, Some(device_id(0)), 5);
    foreign.account_id = [0xa2; 16];
    let se = pr_account::sign_entry(foreign, &[&pkey(0)]).unwrap();
    assert_eq!(
        c.state.extend(&[se], &MOCK).unwrap_err().rule,
        ChainRule::AccountMismatch
    );
}

/// `device_rename` (SCR-10): the latest name wins, the certificate keeps the
/// one from `device_add`, and nothing else changes.
#[test]
fn device_rename_changes_the_name_only() {
    let mut c = Chain::new();
    c.add(0, 1).unwrap();
    let before = c.state.clone();
    c.rename(1, "Work laptop").unwrap();
    c.rename(1, "Arbeitsgerät").unwrap();
    let d = c.state.device(&device_id(1)).unwrap();
    assert_eq!(d.name, "Arbeitsgerät");
    assert_eq!(d.cert.name, "p1");
    assert!(d.is_active());
    assert_eq!(c.state.device(&device_id(0)).unwrap().name, "p0");
    assert_eq!(c.state.epoch(), before.epoch());
    assert_eq!(c.state.active_devices(), before.active_devices());
    assert_eq!(c.state.pw_envelope_hash(), before.pw_envelope_hash());
    assert_eq!(c.state.head().seq, before.head().seq + 2);
    // Another device verifies the same names.
    let full = ChainState::verify_full(&c.entries, &c.genesis(), &MOCK).unwrap();
    assert_eq!(full, c.state);
    // Inside an open rotation, after the atomic pair.
    c.rotate(0, &[0, 1]).unwrap();
    c.rename(1, "Laptop").unwrap();
    c.end(0).unwrap();
    // The name survives the rotation and a revocation.
    c.revoke(0, 1).unwrap();
    assert_eq!(c.state.device(&device_id(1)).unwrap().name, "Laptop");
    assert_eq!(
        c.rename(1, "ghost").unwrap_err(),
        AccountError::DeviceNotActive
    );
    let ev = c
        .state
        .events()
        .iter()
        .filter(|e| e.kind == "device_rename");
    assert_eq!(
        ev.map(|e| e.subject).collect::<Vec<_>>(),
        [Some(device_id(1)); 3]
    );
}

#[test]
fn device_rename_is_refused_for_others_and_bad_names() {
    let mut c = Chain::new();
    c.add(0, 1).unwrap();
    // Name bounds of `DeviceCert.name`: 1 to 64 bytes.
    for bad in ["", &"x".repeat(65), &"ä".repeat(33)] {
        assert!(matches!(
            c.rename(1, bad).unwrap_err(),
            AccountError::Encode(_)
        ));
    }
    c.rename(1, &"x".repeat(64)).unwrap();
    // Device 0 names device 1.
    let other = |to: u8| {
        ChainPayload::DeviceRename(pr_format::DeviceRenamePayload {
            device_id: device_id(to),
            name: "decoy".into(),
        })
    };
    assert_eq!(
        c.other(0, other(1)).unwrap_err(),
        AccountError::Encode(pr_format::EncodeError::Invalid(DecodeError::Rule(
            pr_format::Rule::ChainRenameSelf
        ))),
        "one entry decides it: pr-format neither writes nor reads such an entry"
    );
    // Device 0 signs as device 1.
    let e = c.state.next_entry(other(1), Some(device_id(1)), T0);
    let forged = pr_account::sign_entry(e, &[&pkey(0)]).unwrap();
    assert_eq!(
        c.state.extend(&[forged], &MOCK).unwrap_err().rule,
        ChainRule::Signature
    );
    // Not between `rotation_begin` and `identity_rotate`.
    let (id, k) = Chain::signer(0);
    let begin = ChainPayload::RotationBegin(RotationBeginPayload {
        epoch: 1,
        remaining: vec![device_id(0), device_id(1)],
        vault_heads: heads(1),
    });
    let b = pr_account::sign_entry(c.state.next_entry(begin, Some(id), T0), &[&k]).unwrap();
    let mid = c.state.extend(&[b], &MOCK).unwrap();
    let e = mid.next_entry(other(1), Some(device_id(1)), T0);
    let r = pr_account::sign_entry(e, &[&pkey(1)]).unwrap();
    assert_eq!(
        mid.extend(&[r], &MOCK).unwrap_err().rule.spec_rule(),
        Some("chain-rotation-order")
    );
}

#[test]
fn errors_display_and_classify() {
    let chain = AccountError::Chain(ChainError {
        rule: ChainRule::Fork,
        seq: 4,
    });
    assert!(chain.to_string().contains("entry 4"));
    assert!(chain.to_string().contains("chain-page-linked"));
    assert!(chain.server_untrusted());
    assert!(!AccountError::Decrypt.server_untrusted());
    assert!(AccountError::Rule(pr_format::Rule::RekeyEntry).server_untrusted());
    assert_eq!(
        AccountError::Rule(pr_format::Rule::RekeyEntry).rule_id(),
        Some("rekey-entry")
    );
    assert_eq!(
        AccountError::Decode(DecodeError::Rule(pr_format::Rule::ChainPrevHash)).rule_id(),
        Some("chain-prev-hash")
    );
    assert_eq!(AccountError::Decrypt.rule_id(), None);
    assert_eq!(
        ChainError {
            rule: ChainRule::TooLong,
            seq: 1
        }
        .rule
        .spec_rule(),
        None
    );
    for e in [
        AccountError::Decode(DecodeError::Truncated),
        AccountError::Encode(pr_format::EncodeError::Invalid(DecodeError::Truncated)),
        chain,
        AccountError::Rule(pr_format::Rule::RekeyAtomic),
        AccountError::EnvelopeNotAnchored,
        AccountError::WeakKdf,
        AccountError::AccountMismatch,
        AccountError::Decrypt,
        AccountError::RecoveryNotValid,
        AccountError::Grant(GrantError::Open),
        AccountError::Rotation(RotationError::SameAsk),
        AccountError::DeviceNotActive,
        AccountError::RevokeTarget,
        AccountError::Text(TextError::Checksum),
        AccountError::Link(LinkError::Scheme),
        AccountError::Crypto(pr_crypto::Error::Rng),
        ChainError {
            rule: ChainRule::TooLong,
            seq: 1,
        }
        .into(),
        AccountError::from(pr_crypto::Error::Decrypt),
        AccountError::from(pr_crypto::Error::KdfParams),
        AccountError::from(GrantError::NotNewer),
        AccountError::from(RotationError::NotOpen),
        AccountError::from(LinkError::Parameters),
        AccountError::from(DecodeError::Truncated),
    ] {
        assert!(!e.to_string().is_empty());
        let _: &dyn std::error::Error = &e;
    }
    assert_eq!(
        AccountError::from(pr_crypto::Error::Decrypt),
        AccountError::Decrypt
    );
    assert_eq!(
        AccountError::from(pr_crypto::Error::KdfParams),
        AccountError::WeakKdf
    );
}

/// Ops for the random chain property.
#[derive(Debug, Clone)]
enum Op {
    Add(u8, u8),
    Recovery(u8),
    Revoke(u8, u8),
    Rotate(u8, Vec<u8>),
    End(u8),
    Pw(u8),
    Rename(u8),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        (0u8..6, 0u8..12).prop_map(|(a, b)| Op::Add(a, b)),
        (0u8..12).prop_map(Op::Recovery),
        (0u8..6, 0u8..6).prop_map(|(a, b)| Op::Revoke(a, b)),
        (0u8..6, proptest::collection::vec(0u8..6, 1..4)).prop_map(|(a, r)| Op::Rotate(a, r)),
        (0u8..6).prop_map(Op::End),
        (0u8..6).prop_map(Op::Pw),
        (0u8..6).prop_map(Op::Rename),
    ]
}

fn random_chain(ops: &[Op]) -> Chain {
    let mut c = Chain::new();
    for o in ops {
        // Invalid steps are refused by the builders and simply skipped.
        let _ = match o {
            Op::Add(a, b) => c.add(*a, *b),
            Op::Recovery(n) => c.add_recovery(*n),
            Op::Revoke(a, b) => c.revoke(*a, *b),
            Op::Rotate(a, r) => {
                let mut r = r.clone();
                r.sort_unstable();
                r.dedup();
                c.rotate(*a, &r)
            }
            Op::End(a) => c.end(*a),
            Op::Rename(a) => c.rename(*a, &format!("n{}", c.entries.len())),
            Op::Pw(a) => c.other(
                *a,
                ChainPayload::PwEnvelopeHash(pr_format::PwEnvelopeHashPayload {
                    pw_envelope_hash: [*a; 32],
                }),
            ),
        };
    }
    c
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Incremental verification from any remembered head, in pages of any
    /// size, gives the same state as one full verification.
    #[test]
    fn incremental_equals_full(ops in proptest::collection::vec(op(), 0..24), split in 0usize..40, page in 1usize..6) {
        let c = random_chain(&ops);
        let g = c.genesis();
        let full = ChainState::verify_full(&c.entries, &g, &MOCK).unwrap();
        prop_assert_eq!(&full, &c.state);
        let k = 1 + split % c.entries.len();
        let mut st = ChainState::verify_full(&c.entries[..k], &g, &MOCK).unwrap();
        let head = full.head();
        let mut rest = &c.entries[k..];
        while !rest.is_empty() {
            let n = page.min(rest.len());
            let (next, status) = st.verify_page(&rest[..n], &head, &MOCK).unwrap();
            prop_assert_eq!(status, if n == rest.len() { HeadStatus::Current } else { HeadStatus::More });
            st = next;
            rest = &rest[n..];
        }
        prop_assert_eq!(st, full);
    }

    /// Dropping, duplicating out of place or swapping entries is always
    /// refused with a typed chain error.
    #[test]
    fn reordered_chains_are_refused(ops in proptest::collection::vec(op(), 3..24), i in 0usize..40, j in 0usize..40) {
        let c = random_chain(&ops);
        let n = c.entries.len();
        prop_assume!(n >= 3);
        let (i, j) = (1 + i % (n - 1), 1 + j % (n - 1));
        let g = c.genesis();
        let mut dropped = c.entries.clone();
        dropped.remove(i);
        if i != n - 1 {
            prop_assert!(ChainState::verify_full(&dropped, &g, &MOCK).is_err());
        }
        if i != j {
            let mut swapped = c.entries.clone();
            swapped.swap(i, j);
            prop_assert!(ChainState::verify_full(&swapped, &g, &MOCK).is_err());
        }
    }
}
