// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Vectors for every chain manipulation (`tests/vectors/chain.json`, layout
//! `pr-vectors/1`, suite `pr-account/chain`), with **real** composite
//! signatures: an honest base chain of 12 entries (genesis, pairing,
//! recovery enrolment, password change, revocation, rotation with an
//! excluded device, a device added during the rotation, `rotation_end`,
//! `recovery_set`, `security_state`) and cases that deliver base entries
//! and forged ones to a device that knows a prefix of the chain. Each case
//! names the typed outcome: `ok`, `more`, `behind`, a [`ChainRule`] or an
//! envelope error.
//!
//! Manipulations covered: signature (flipped byte, other key, genesis IK,
//! new IK, old IK), order (swapped delivery, `rotation_end` early, entry
//! inside the atomic pair, unpaired `rotation_begin` at the head, skipped
//! epoch), gap (missing entry, withheld page), fork (other entry at a known
//! seq, entry not linked to the head, other head, rollback below a
//! remembered head), foreign device (unknown signer, other account, revoked
//! or excluded signer, re-added id, revoke of an unknown device), KDF
//! downgrade (weaker envelope served, old envelope replayed, parameters
//! below the floor, downgrade entry by a revoked device), head hash,
//! genesis pin, minimum suite.
//!
//! The file is written by
//! `PR_ACCOUNT_WRITE_VECTORS=1 cargo test -p pr-account --test chain_vectors -- --ignored`;
//! signatures are randomised, so a rewrite changes the bytes, not the cases.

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
    AccountError, AccountSecretKey, ChainRule, ChainState, EntrySigner, HeadStatus, Password,
    RecoveryCode, RekeyInput, VaultRoots, change_password, check_pw_envelope, device_add,
    device_add_recovery, device_revoke, genesis_entry, prepare_rekey, rotation_end,
    seal_key_envelope, seal_pw_envelope, security_state, set_recovery, sign_entry,
};
use pr_crypto::{KdfParams, SigningKey, SymmetricKey, h};
use pr_format::{
    ChainEntry, ChainHead, ChainPayload, DeviceRevokePayload, Id16, IdentityKeys, PwEnvelope,
    PwEnvelopeHashPayload, RotationBeginPayload, RotationEndPayload, Secret, SecurityStatePayload,
    Signature, SignedChainEntry, VaultHead, VaultHeads, Wire,
};
use serde_json::{Value, json};

const FILE: &str = "crates/pr-account/tests/vectors/chain.json";
const MIN_CASES: usize = 38;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn enc(se: &SignedChainEntry) -> String {
    format!("x:{}", hex(&se.encode().unwrap()))
}

fn base_ref(i: usize) -> String {
    format!("b{i}")
}

fn kdf_t4() -> KdfParams {
    KdfParams::new(KdfParams::MIN_M_KIB, 4, 1).unwrap()
}

fn heads() -> VaultHeads {
    let mut m = BTreeMap::new();
    m.insert(
        [0xb1; 16],
        VaultHead {
            counter: 3,
            commit_hash: [7; 32],
        },
    );
    VaultHeads(m)
}

/// Sign an entry after `st`'s head without checking it.
fn forge(
    st: &ChainState,
    payload: ChainPayload,
    signer: Option<Id16>,
    keys: &[&dyn EntrySigner],
) -> SignedChainEntry {
    sign_entry(st.next_entry(payload, signer, T0 + 99), keys).unwrap()
}

/// The honest base chain, the states after each entry, and what the
/// forgeries need.
struct Base {
    entries: Vec<SignedChainEntry>,
    states: Vec<ChainState>,
    pw_after_change: PwEnvelope,
    pw_latest: PwEnvelope,
    weak_latest: PwEnvelope,
    ik0: SigningKey,
    ik1: SigningKey,
}

fn build_base() -> Base {
    let account: Id16 = [0xa1; 16];
    let ask = AccountSecretKey::from_bytes(&[0x33; 32]);
    let urk = SymmetricKey::from_bytes(&[0x44; 32]);
    let ik0 = signing_key(10);
    let ik0_kem = kem_key(10);
    let (pw0, _) = seal_pw_envelope(&account, &urk, &ask, &password(), kdf_t4(), T0, 1).unwrap();
    let ik_keys = IdentityKeys {
        ik_sig_priv: Secret::new(*ik0.to_seed_bytes()),
        ik_kem_priv: Secret::new(*ik0_kem.to_seed()),
        ask: Secret::new(*ask.expose()),
        vault_roots: Vec::new(),
    };
    let key0 = seal_key_envelope(&account, 0, &urk, &ik_keys).unwrap();
    let d: Vec<_> = (0..5).map(device_keys).collect();
    let g = genesis_entry(
        account,
        &ik0,
        ik0_kem.public_key().as_bytes(),
        cert(0),
        &d[0].sig,
        h(&pw0.encode().unwrap()),
        h(&key0.encode().unwrap()),
        ([0xb1; 16], [0xb2; 16]),
        [0xb3; 32],
        T0,
    )
    .unwrap();
    let st = ChainState::verify_full(std::slice::from_ref(&g), &h(g.hash_input()), &REAL).unwrap();
    let mut entries = vec![g];
    let mut states = vec![st.clone()];
    let push =
        |(e, s): (SignedChainEntry, ChainState), entries: &mut Vec<_>, states: &mut Vec<_>| {
            entries.push(e);
            states.push(s);
        };
    let s = |states: &Vec<ChainState>| states.last().unwrap().clone();
    push(
        device_add(&s(&states), d[0].signer(), cert(1), T0 + 1, &REAL).unwrap(),
        &mut entries,
        &mut states,
    );
    push(
        device_add(&s(&states), d[1].signer(), cert(2), T0 + 2, &REAL).unwrap(),
        &mut entries,
        &mut states,
    );
    push(
        device_add_recovery(&s(&states), &ik0, cert(3), T0 + 3, &REAL).unwrap(),
        &mut entries,
        &mut states,
    );
    let (req, st4) = change_password(
        &s(&states),
        d[0].signer(),
        &urk,
        &ask,
        &password(),
        kdf_t4(),
        2,
        T0 + 4,
        &REAL,
    )
    .unwrap();
    let pw_after_change = req.pw_envelope.clone();
    push((req.entry, st4), &mut entries, &mut states);
    push(
        device_revoke(
            &s(&states),
            d[0].signer(),
            device_id(2),
            heads(),
            T0 + 5,
            &REAL,
        )
        .unwrap(),
        &mut entries,
        &mut states,
    );
    let prepared = prepare_rekey(
        RekeyInput {
            state: &s(&states),
            signer: d[0].signer(),
            current_ik: &ik0,
            old_ask: &ask,
            roots: &VaultRoots::default(),
            remaining: vec![device_id(0), device_id(1)],
            vault_heads: heads(),
            password: &password(),
            kdf: kdf_t4(),
            envelope_version: 3,
            time: T0 + 6,
        },
        &REAL,
    )
    .unwrap();
    let st6 = s(&states)
        .extend(
            std::slice::from_ref(&prepared.request.rotation_begin),
            &REAL,
        )
        .unwrap();
    push(
        (prepared.request.rotation_begin.clone(), st6),
        &mut entries,
        &mut states,
    );
    push(
        (
            prepared.request.identity_rotate.clone(),
            prepared.state.clone(),
        ),
        &mut entries,
        &mut states,
    );
    push(
        device_add(&s(&states), d[1].signer(), cert(4), T0 + 8, &REAL).unwrap(),
        &mut entries,
        &mut states,
    );
    push(
        rotation_end(&s(&states), d[0].signer(), T0 + 9, &REAL).unwrap(),
        &mut entries,
        &mut states,
    );
    let (rreq, st10) = set_recovery(
        &s(&states),
        d[4].signer(),
        &prepared.urk,
        &RecoveryCode::from_bytes(&[5; 32]),
        T0 + 10,
        &REAL,
    )
    .unwrap();
    push((rreq.entry, st10), &mut entries, &mut states);
    push(
        security_state(&s(&states), d[1].signer(), 0, T0 + 11, &REAL).unwrap(),
        &mut entries,
        &mut states,
    );
    let (weak_latest, _) = seal_pw_envelope(
        &account,
        &prepared.urk,
        &prepared.ask,
        &password(),
        fast_kdf(),
        T0,
        4,
    )
    .unwrap();
    Base {
        entries,
        states,
        pw_after_change,
        pw_latest: prepared.request.pw_envelope.clone(),
        weak_latest,
        ik0,
        ik1: prepared.identity_sig,
    }
}

/// Base entries `from..to` as references.
fn refs(from: usize, to: usize) -> Vec<String> {
    (from..to).map(base_ref).collect()
}

fn case(id: &str, known: usize, entries: Vec<String>, head: Value, expect: &str) -> Value {
    json!({"id": id, "known": known, "entries": entries, "head": head, "expect": expect})
}

fn head_at(b: &Base, seq: usize) -> Value {
    json!({"seq": seq, "hash_hex": hex(&h(b.entries[seq].hash_input()))})
}

/// `entries` with entry `i` replaced.
fn with(mut v: Vec<String>, i: usize, x: String) -> Vec<String> {
    v[i] = x;
    v
}

#[allow(clippy::vec_init_then_push, reason = "one case per line reads best")]
fn build_cases(b: &Base) -> Vec<Value> {
    let d: Vec<_> = (0..10).map(device_keys).collect();
    let n = b.entries.len();
    let all = refs(0, n);
    let top = json!("base");
    let mut c = Vec::new();
    // Honest outcomes.
    c.push(case("ok/full-chain", 0, all.clone(), top.clone(), "ok"));
    c.push(case("ok/incremental", 5, refs(5, n), top.clone(), "ok"));
    c.push(case("ok/overlap", 6, refs(4, n), top.clone(), "ok"));
    c.push(case("ok/more-pages", 0, refs(0, 6), top.clone(), "more"));
    c.push(case("ok/server-behind", n, vec![], head_at(b, 8), "behind"));
    c.push(case("ok/up-to-date", n, vec![], top.clone(), "ok"));

    // Signatures.
    let mut flipped = b.entries[1].clone();
    flipped.signatures[0].0[100] ^= 1;
    c.push(case(
        "signature/flipped-byte",
        0,
        with(all.clone(), 1, enc(&flipped)),
        top.clone(),
        "Signature",
    ));
    let mut other_key = b.entries[4].clone();
    other_key.signatures[0] = Signature(
        d[1].sig
            .sign(pr_crypto::labels::CHAIN, other_key.hash_input())
            .unwrap(),
    );
    c.push(case(
        "signature/other-device-key",
        0,
        with(all.clone(), 4, enc(&other_key)),
        top.clone(),
        "Signature",
    ));
    let mut genesis_ik = b.entries[0].clone();
    genesis_ik.signatures[0] = Signature(
        signing_key(11)
            .sign(pr_crypto::labels::CHAIN, genesis_ik.hash_input())
            .unwrap(),
    );
    c.push(case(
        "signature/genesis-other-ik",
        0,
        with(all.clone(), 0, enc(&genesis_ik)),
        top.clone(),
        "Signature",
    ));
    let mut new_ik = b.entries[7].clone();
    new_ik.signatures[2] = Signature(
        b.ik0
            .sign(pr_crypto::labels::CHAIN, new_ik.hash_input())
            .unwrap(),
    );
    c.push(case(
        "signature/new-ik-not-signing",
        0,
        with(all.clone(), 7, enc(&new_ik)),
        top.clone(),
        "Signature",
    ));
    let mut old_ik = b.entries[7].clone();
    old_ik.signatures[1] = Signature(
        b.ik1
            .sign(pr_crypto::labels::CHAIN, old_ik.hash_input())
            .unwrap(),
    );
    c.push(case(
        "current-ik/rotate-old-ik-forged",
        0,
        with(all.clone(), 7, enc(&old_ik)),
        top.clone(),
        "CurrentIk",
    ));
    let st_head = &b.states[n - 1];
    let rec = forge(
        st_head,
        ChainPayload::DeviceAddRecovery(Box::new(cert(5))),
        None,
        &[&b.ik0],
    );
    c.push(case(
        "current-ik/recovery-by-old-ik",
        n,
        vec![enc(&rec)],
        json!({"seq": n, "hash_hex": hex(&h(rec.hash_input()))}),
        "CurrentIk",
    ));

    // Order.
    let mut swapped = all.clone();
    swapped.swap(3, 4);
    c.push(case(
        "order/swapped-delivery",
        0,
        swapped,
        top.clone(),
        "Gap",
    ));
    let end_early = forge(
        &b.states[5],
        ChainPayload::RotationEnd(RotationEndPayload { epoch: 1 }),
        Some(device_id(0)),
        &[&d[0].sig],
    );
    c.push(case(
        "order/end-before-rotate",
        6,
        vec![enc(&end_early)],
        json!("none"),
        "RotationOrder",
    ));
    let between = forge(
        &b.states[6],
        ChainPayload::DeviceAdd(Box::new(cert(5))),
        Some(device_id(0)),
        &[&d[0].sig],
    );
    c.push(case(
        "order/entry-between-begin-and-rotate",
        7,
        vec![enc(&between)],
        json!("none"),
        "RotationOrder",
    ));
    c.push(case(
        "order/begin-is-head",
        0,
        refs(0, 7),
        head_at(b, 6),
        "RotationOrder",
    ));
    let skip = forge(
        &b.states[5],
        ChainPayload::RotationBegin(RotationBeginPayload {
            epoch: 2,
            remaining: vec![device_id(0)],
            vault_heads: heads(),
        }),
        Some(device_id(0)),
        &[&d[0].sig],
    );
    c.push(case(
        "order/begin-skips-epoch",
        6,
        vec![enc(&skip)],
        json!("none"),
        "RotationOrder",
    ));

    // Gaps.
    let mut missing = all.clone();
    missing.remove(4);
    c.push(case("gap/missing-entry", 0, missing, top.clone(), "Gap"));
    c.push(case("gap/withheld-page", 5, vec![], top.clone(), "Gap"));

    // Forks.
    let alt6 = forge(
        &b.states[5],
        ChainPayload::SecurityState(SecurityStatePayload {
            min_suite: 0,
            flags: 0,
        }),
        Some(device_id(0)),
        &[&d[0].sig],
    );
    c.push(case(
        "fork/other-entry-at-known-seq",
        8,
        vec![enc(&alt6)],
        json!("none"),
        "Fork",
    ));
    let unlinked = sign_entry(
        ChainEntry {
            account_id: [0xa1; 16],
            seq: 6,
            prev_hash: [9; 32],
            payload: ChainPayload::SecurityState(SecurityStatePayload {
                min_suite: 0,
                flags: 0,
            }),
            time: T0,
            signer: Some(device_id(0)),
        },
        &[&d[0].sig],
    )
    .unwrap();
    c.push(case(
        "fork/not-linked-to-head",
        6,
        vec![enc(&unlinked)],
        json!("none"),
        "Fork",
    ));
    c.push(case(
        "fork/other-head",
        n,
        vec![],
        json!({"seq": n - 1, "hash_hex": hex(&[0x55; 32])}),
        "Fork",
    ));
    let mut rollback = case(
        "fork/rollback-below-remembered-head",
        0,
        refs(0, 5),
        head_at(b, 4),
        "Rollback",
    );
    rollback["min_head"] = json!(9);
    c.push(rollback);

    // Foreign devices.
    let unknown = forge(
        &b.states[5],
        ChainPayload::DeviceAdd(Box::new(cert(6))),
        Some(device_id(9)),
        &[&d[9].sig],
    );
    c.push(case(
        "foreign/unknown-signer",
        6,
        vec![enc(&unknown)],
        json!("none"),
        "SignerValid",
    ));
    let mut other_account = b.states[5].next_entry(
        ChainPayload::SecurityState(SecurityStatePayload {
            min_suite: 0,
            flags: 0,
        }),
        Some(device_id(0)),
        T0,
    );
    other_account.account_id = [0xa2; 16];
    let other_account = sign_entry(other_account, &[&d[0].sig]).unwrap();
    c.push(case(
        "foreign/other-account",
        6,
        vec![enc(&other_account)],
        json!("none"),
        "AccountMismatch",
    ));
    let revoked = forge(
        &b.states[5],
        ChainPayload::SecurityState(SecurityStatePayload {
            min_suite: 0,
            flags: 0,
        }),
        Some(device_id(2)),
        &[&d[2].sig],
    );
    c.push(case(
        "foreign/revoked-device-signs",
        6,
        vec![enc(&revoked)],
        json!("none"),
        "SignerValid",
    ));
    let excluded = forge(
        &b.states[7],
        ChainPayload::SecurityState(SecurityStatePayload {
            min_suite: 0,
            flags: 0,
        }),
        Some(device_id(3)),
        &[&d[3].sig],
    );
    c.push(case(
        "foreign/excluded-device-signs",
        8,
        vec![enc(&excluded)],
        json!("none"),
        "SignerValid",
    ));
    let readded = forge(
        &b.states[5],
        ChainPayload::DeviceAdd(Box::new(cert(2))),
        Some(device_id(0)),
        &[&d[0].sig],
    );
    c.push(case(
        "foreign/revoked-id-readded",
        6,
        vec![enc(&readded)],
        json!("none"),
        "DeviceUnique",
    ));
    let revoke_unknown = forge(
        &b.states[5],
        ChainPayload::DeviceRevoke(DeviceRevokePayload {
            device_id: device_id(9),
            vault_heads: heads(),
        }),
        Some(device_id(0)),
        &[&d[0].sig],
    );
    c.push(case(
        "foreign/revoke-unknown-device",
        6,
        vec![enc(&revoke_unknown)],
        json!("none"),
        "RevokeTarget",
    ));

    // KDF downgrade.
    let mut anchored = case("kdf/anchored-envelope", 0, all.clone(), top.clone(), "ok");
    anchored["pw_envelope_hex"] = json!(hex(&b.pw_latest.encode().unwrap()));
    c.push(anchored);
    let mut weaker = case(
        "kdf/weaker-envelope-served",
        0,
        all.clone(),
        top.clone(),
        "EnvelopeNotAnchored",
    );
    weaker["pw_envelope_hex"] = json!(hex(&b.weak_latest.encode().unwrap()));
    c.push(weaker);
    let mut replay = case(
        "kdf/old-envelope-replayed",
        0,
        all.clone(),
        top.clone(),
        "EnvelopeNotAnchored",
    );
    replay["pw_envelope_hex"] = json!(hex(&b.pw_after_change.encode().unwrap()));
    c.push(replay);
    let mut floor = b.weak_latest.encode().unwrap();
    // m_kib 65 536 is `1a 00 01 00 00`; 32 768 is `19 80 00`, so rebuild
    // the encoding with the smaller value instead of patching in place.
    let pos = floor
        .windows(5)
        .position(|w| w == [0x1a, 0x00, 0x01, 0x00, 0x00])
        .unwrap();
    floor.splice(pos..pos + 5, [0x19, 0x80, 0x00]);
    let mut below = case("kdf/below-floor", 0, all.clone(), top.clone(), "Decode");
    below["pw_envelope_hex"] = json!(hex(&floor));
    c.push(below);
    let downgrade = forge(
        &b.states[5],
        ChainPayload::PwEnvelopeHash(PwEnvelopeHashPayload {
            pw_envelope_hash: h(&b.weak_latest.encode().unwrap()),
        }),
        Some(device_id(2)),
        &[&d[2].sig],
    );
    c.push(case(
        "kdf/downgrade-entry-by-revoked-device",
        6,
        vec![enc(&downgrade)],
        json!("none"),
        "SignerValid",
    ));

    // Head, genesis, suite, page links.
    let over_signed =
        json!({"seq": n - 1, "hash_hex": hex(&h(&b.entries[n - 1].encode().unwrap()))});
    c.push(case(
        "head/hash-over-signed",
        0,
        all.clone(),
        over_signed,
        "HeadHash",
    ));
    let mut pinned = case(
        "genesis/other-pin",
        0,
        all.clone(),
        top.clone(),
        "GenesisMismatch",
    );
    pinned["pinned_hex"] = json!(hex(&[1; 32]));
    c.push(pinned);
    c.push(case(
        "genesis/not-first",
        0,
        refs(1, n),
        top.clone(),
        "NotGenesis",
    ));
    let suite = forge(
        st_head,
        ChainPayload::SecurityState(SecurityStatePayload {
            min_suite: 1,
            flags: 0,
        }),
        Some(device_id(1)),
        &[&d[1].sig],
    );
    c.push(case(
        "suite/min-suite-above-client",
        n,
        vec![enc(&suite)],
        json!("none"),
        "MinSuite",
    ));
    let mut relinked = b.states[1].next_entry(
        ChainPayload::DeviceAdd(Box::new(cert(2))),
        Some(device_id(1)),
        T0,
    );
    relinked.prev_hash = h(&b.entries[1].encode().unwrap());
    let relinked = sign_entry(relinked, &[&d[1].sig]).unwrap();
    c.push(case(
        "page/link-over-signed-bytes",
        0,
        with(all.clone(), 2, enc(&relinked)),
        top,
        "PageLinked",
    ));
    c
}

#[test]
#[ignore = "writes tests/vectors/chain.json; run with PR_ACCOUNT_WRITE_VECTORS=1"]
fn write_chain_vectors() {
    if std::env::var("PR_ACCOUNT_WRITE_VECTORS").as_deref() != Ok("1") {
        return;
    }
    let b = build_base();
    let doc = json!({
        "format": "pr-vectors/1",
        "suite": "pr-account/chain",
        "description": "Account-chain manipulations with real composite signatures (C-03): an honest base chain and cases that deliver base and forged entries to a device that knows a prefix; each case names its typed outcome. Written by tests/chain_vectors.rs.",
        "base_entries_hex": b.entries.iter().map(|e| hex(&e.encode().unwrap())).collect::<Vec<_>>(),
        "cases": build_cases(&b),
    });
    let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
    std::fs::write(repo().join(FILE), text).unwrap();
}

fn parse_entry(s: &str, base: &[SignedChainEntry]) -> SignedChainEntry {
    if let Some(i) = s.strip_prefix('b') {
        base[i.parse::<usize>().unwrap()].clone()
    } else {
        SignedChainEntry::decode(&unhex(s.strip_prefix("x:").unwrap()))
            .expect("pr-format accepts every forged entry")
    }
}

fn outcome(r: Result<HeadStatus, AccountError>) -> String {
    match r {
        Ok(HeadStatus::Current) => "ok".into(),
        Ok(HeadStatus::More) => "more".into(),
        Ok(HeadStatus::Behind { .. }) => "behind".into(),
        Err(AccountError::Chain(c)) => format!("{:?}", c.rule),
        Err(AccountError::Decode(_)) => "Decode".into(),
        Err(e) => {
            let s = format!("{e:?}");
            s.split('(').next().unwrap().to_owned()
        }
    }
}

fn run_case(c: &Value, base: &[SignedChainEntry]) -> String {
    let pinned: [u8; 32] = c["pinned_hex"]
        .as_str()
        .map_or_else(|| h(base[0].hash_input()), |s| unhex(s).try_into().unwrap());
    let known = c["known"].as_u64().unwrap() as usize;
    let entries: Vec<SignedChainEntry> = c["entries"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| parse_entry(e.as_str().unwrap(), base))
        .collect();
    let head = match &c["head"] {
        Value::String(s) if s == "base" => Some(ChainHead {
            seq: base.len() as u64 - 1,
            entry_hash: h(base[base.len() - 1].hash_input()),
        }),
        Value::String(s) if s == "none" => None,
        v => Some(ChainHead {
            seq: v["seq"].as_u64().unwrap(),
            entry_hash: unhex(v["hash_hex"].as_str().unwrap()).try_into().unwrap(),
        }),
    };
    let r = (|| -> Result<HeadStatus, AccountError> {
        let (st, status) = if known == 0 {
            match &head {
                Some(hd) => ChainState::verify_full_page(&entries, hd, &pinned, &REAL)?,
                None => (
                    ChainState::verify_full(&entries, &pinned, &REAL)?,
                    HeadStatus::Current,
                ),
            }
        } else {
            let st = ChainState::verify_full(&base[..known], &pinned, &REAL).unwrap();
            match &head {
                Some(hd) => st.verify_page(&entries, hd, &REAL)?,
                None => (st.extend(&entries, &REAL)?, HeadStatus::Current),
            }
        };
        if let Some(m) = c["min_head"].as_u64() {
            st.require_at_least(&ChainHead {
                seq: m,
                entry_hash: h(base[m as usize].hash_input()),
            })?;
        }
        if let Some(env) = c["pw_envelope_hex"].as_str() {
            let env = PwEnvelope::decode(&unhex(env))?;
            check_pw_envelope(&st, &env)?;
        }
        Ok(status)
    })();
    outcome(r)
}

#[test]
fn check_chain_vectors() {
    let doc = read_json(FILE);
    assert_eq!(doc["format"], "pr-vectors/1");
    assert_eq!(doc["suite"], "pr-account/chain");
    let base: Vec<SignedChainEntry> = doc["base_entries_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| SignedChainEntry::decode(&unhex(e.as_str().unwrap())).unwrap())
        .collect();
    assert_eq!(base.len(), 12);
    let cases = doc["cases"].as_array().unwrap();
    assert!(cases.len() >= MIN_CASES, "{} cases", cases.len());
    let mut ids = std::collections::BTreeSet::new();
    for c in cases {
        let id = c["id"].as_str().unwrap();
        assert!(ids.insert(id), "duplicate id {id}");
        assert_eq!(run_case(c, &base), c["expect"].as_str().unwrap(), "{id}");
    }
    // Every manipulation class of the C-03 card has a case.
    for prefix in ["signature/", "order/", "gap/", "fork/", "foreign/", "kdf/"] {
        assert!(
            ids.iter().any(|i| i.starts_with(prefix)),
            "no {prefix} case"
        );
    }
    // Every typed chain rule a manipulation can produce appears.
    for rule in [
        ChainRule::Signature,
        ChainRule::CurrentIk,
        ChainRule::SignerValid,
        ChainRule::DeviceUnique,
        ChainRule::RevokeTarget,
        ChainRule::PageLinked,
        ChainRule::Gap,
        ChainRule::Fork,
        ChainRule::AccountMismatch,
        ChainRule::HeadHash,
        ChainRule::RotationOrder,
        ChainRule::NotGenesis,
        ChainRule::GenesisMismatch,
        ChainRule::Rollback,
        ChainRule::MinSuite,
    ] {
        let name = format!("{rule:?}");
        assert!(
            cases.iter().any(|c| c["expect"] == name.as_str()),
            "no case for {name}"
        );
    }
}

/// The base chain verifies with real signatures, and the vectors' head is
/// the state's head.
#[test]
fn base_chain_is_honest() {
    let doc = read_json(FILE);
    let base: Vec<SignedChainEntry> = doc["base_entries_hex"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| SignedChainEntry::decode(&unhex(e.as_str().unwrap())).unwrap())
        .collect();
    let st = ChainState::verify_full(&base, &h(base[0].hash_input()), &REAL).unwrap();
    assert_eq!(st.head_seq(), 11);
    assert_eq!(st.epoch(), 1);
    assert!(st.rotation().is_none());
    assert_eq!(
        st.active_devices(),
        vec![device_id(0), device_id(1), device_id(4)]
    );
    assert!(st.recovery_envelope_hash().is_some());
    // Real signatures are not placeholder signatures.
    assert!(ChainState::verify_full(&base, &h(base[0].hash_input()), &MOCK).is_err());
    let _: Password = password();
}
