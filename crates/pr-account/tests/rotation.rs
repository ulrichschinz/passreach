// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Rotation building blocks (`spec/protocol.md` §5.6, §8): the rekey
//! request, grant acceptance with its three conditions and the bounded
//! open, `rotation_end`.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::*;
use pr_account::{
    AccountError, ChainRule, ChainState, GrantError, NewAccount, PreparedRekey, RekeyInput,
    RotationError, VaultRoots, accept_rekey_grant, apply_rekey, device_add, device_add_recovery,
    device_revoke, open_pw_envelope, prepare_rekey, rotation_end, vault_root,
};
use pr_crypto::{KemPublicKey, SealInfo, SealLabel, SigningKey, limits};
use pr_format::{
    ChainPayload, RekeyGrant, SealedRekeyGrant, Secret, StoredGrant, VaultHeads, Wire,
};

/// Account with devices 0–3; device 2 revoked ("revoke only").
fn setup() -> (NewAccount, ChainState) {
    let a = account();
    let s = a.device.signer();
    let (_, st) = device_add(&a.state, s, cert(1), T0 + 1, &REAL).unwrap();
    let (_, st) = device_add(&st, s, cert(2), T0 + 2, &REAL).unwrap();
    let (_, st) =
        device_revoke(&st, s, device_id(2), VaultHeads::default(), T0 + 3, &REAL).unwrap();
    let (_, st) = device_add(&st, s, cert(3), T0 + 4, &REAL).unwrap();
    (a, st)
}

fn rekey(
    a: &NewAccount,
    st: &ChainState,
    remaining: Vec<[u8; 16]>,
) -> Result<PreparedRekey, AccountError> {
    prepare_rekey(
        RekeyInput {
            state: st,
            signer: a.device.signer(),
            current_ik: &a.identity_sig,
            old_ask: &a.ask,
            roots: &a.roots,
            remaining,
            vault_heads: VaultHeads::default(),
            password: &password(),
            kdf: fast_kdf(),
            envelope_version: 2,
            time: T0 + 10,
        },
        &REAL,
    )
}

fn stored(p: &PreparedRekey, i: usize) -> StoredGrant {
    StoredGrant {
        epoch: p.epoch,
        sealed: p.request.grants[i].sealed.clone(),
    }
}

#[test]
fn rekey_excludes_unlisted_devices_and_grants_open() {
    let (a, st) = setup();
    let p = rekey(&a, &st, vec![device_id(1), device_id(0), device_id(1)]).unwrap();
    assert_eq!(p.epoch, 1);
    assert!(!p.ask.ct_eq(&a.ask));
    assert_eq!(p.request.grants.len(), 1);
    assert_eq!(p.request.grants[0].device_id, device_id(1));
    assert!(p.request.encode().is_ok());
    assert!(format!("{p:?}").contains("epoch"));
    let after = &p.state;
    assert_eq!(after.epoch(), 1);
    assert!(after.rotation().is_some_and(|r| r.rotated && r.epoch == 1));
    assert!(!after.is_active(&device_id(3)));
    assert!(matches!(
        after.device(&device_id(3)).unwrap().status,
        pr_account::DeviceStatus::Excluded { epoch: 1, .. }
    ));
    assert!(after.first_revoke_since_rotation().is_none());
    assert_eq!(after.last_identity_rotate(), Some(after.head_seq()));
    // The new envelopes are the anchored ones and open with the new ASK.
    let u = open_pw_envelope(
        after,
        &p.request.pw_envelope,
        &p.request.key_envelope,
        &password(),
        &p.ask,
    )
    .unwrap();
    assert!(u.urk.ct_eq(&p.urk));
    // Another replica applies the same request.
    assert_eq!(&apply_rekey(&st, &p.request, &REAL).unwrap(), after);
    // Device 1 accepts its grant.
    let g = accept_rekey_grant(
        after,
        &device_id(1),
        &kem_key(1),
        0,
        &stored(&p, 0),
        &p.request.key_envelope,
    )
    .unwrap();
    assert!(g.urk.ct_eq(&p.urk));
    assert!(g.ask.ct_eq(&p.ask));
    assert_eq!(g.epoch, 1);
    assert_eq!(
        g.identity.ik_sig_priv.expose(),
        &*p.identity_sig.to_seed_bytes()
    );
    assert!(format!("{g:?}").contains("epoch"));
    // rotation_end closes it; a second one cannot follow.
    let (_, ended) = rotation_end(after, a.device.signer(), T0 + 11, &REAL).unwrap();
    assert!(ended.rotation().is_none());
    assert_eq!(
        rotation_end(&ended, a.device.signer(), T0 + 12, &REAL).unwrap_err(),
        AccountError::Rotation(RotationError::NotOpen)
    );
    // Devices may be added between identity_rotate and rotation_end.
    let d1 = device_keys(1);
    assert!(device_add(after, d1.signer(), cert(7), T0 + 11, &REAL).is_ok());
    // The excluded device cannot sign any more.
    let d3 = device_keys(3);
    assert_eq!(
        device_add(after, d3.signer(), cert(8), T0 + 11, &REAL).unwrap_err(),
        AccountError::DeviceNotActive
    );
    // The old IK no longer enrols a device.
    let err = device_add_recovery(after, &a.identity_sig, cert(9), T0 + 11, &REAL).unwrap_err();
    assert_eq!(err.rule_id(), Some("chain-current-ik"));
    assert!(device_add_recovery(after, &p.identity_sig, cert(9), T0 + 11, &REAL).is_ok());
}

#[test]
fn grants_are_refused_unless_all_three_conditions_hold() {
    let (a, st) = setup();
    let p = rekey(&a, &st, vec![device_id(0), device_id(1)]).unwrap();
    let after = &p.state;
    let ke = &p.request.key_envelope;
    let me = device_id(1);
    let kem = kem_key(1);
    let g = stored(&p, 0);
    let err = |r: Result<_, AccountError>| match r {
        Err(AccountError::Grant(e)) => e,
        Err(e) => panic!("{e:?}"),
        Ok(_) => panic!("accepted"),
    };
    // Replay to a device that already has the epoch.
    assert_eq!(
        err(accept_rekey_grant(after, &me, &kem, 1, &g, ke)),
        GrantError::NotNewer
    );
    // Not the epoch of the latest identity_rotate.
    let mut old = g.clone();
    old.epoch = 0;
    assert_eq!(
        err(accept_rekey_grant(after, &me, &kem, 0, &old, ke)),
        GrantError::NotLatestEpoch
    );
    // No identity_rotate yet.
    assert_eq!(
        err(accept_rekey_grant(&st, &me, &kem, 0, &old, ke)),
        GrantError::NotLatestEpoch
    );
    // An excluded device.
    assert_eq!(
        err(accept_rekey_grant(
            after,
            &device_id(3),
            &kem_key(3),
            0,
            &g,
            ke
        )),
        GrantError::DeviceNotActive
    );
    // Another key envelope.
    let mut other_ke = ke.clone();
    other_ke.sealed_identity.nonce[0] ^= 1;
    assert_eq!(
        err(accept_rekey_grant(after, &me, &kem, 0, &g, &other_ke)),
        GrantError::KeyEnvelopeNotAnchored
    );
    // Sealed to another device, tampered, or oversized.
    assert_eq!(
        err(accept_rekey_grant(after, &me, &kem_key(5), 0, &g, ke)),
        GrantError::Open
    );
    let mut tampered = g.clone();
    tampered.sealed.sealed[0] ^= 1;
    assert_eq!(
        err(accept_rekey_grant(after, &me, &kem, 0, &tampered, ke)),
        GrantError::Open
    );
    let mut big = g.clone();
    big.sealed.sealed = vec![0; limits::REKEY_GRANT + 17];
    assert_eq!(
        err(accept_rekey_grant(after, &me, &kem, 0, &big, ke)),
        GrantError::Open
    );
    // A server-made grant (seal_to is unauthenticated): a URK that does not
    // open the anchored key envelope, or an ASK that differs from it.
    let forge = |urk: [u8; 32], ask: [u8; 32], account: [u8; 16], epoch: u32| {
        let pk = KemPublicKey::from_bytes(kem.public_key().as_bytes()).unwrap();
        let plain = RekeyGrant {
            account_id: account,
            epoch,
            urk: Secret::new(urk),
            ask: Secret::new(ask),
        }
        .encode()
        .unwrap();
        let s = pr_crypto::seal_to_bounded(
            &pk,
            &SealInfo::new(SealLabel::Rekey, &pk, *after.account_id(), 1),
            &plain,
            limits::REKEY_GRANT,
        )
        .unwrap();
        StoredGrant {
            epoch: 1,
            sealed: SealedRekeyGrant {
                kem_ct: s.kem_ct,
                sealed: s.sealed,
            },
        }
    };
    let urk = *p.urk.as_bytes();
    let ask = *p.ask.expose();
    let acct = *after.account_id();
    assert_eq!(
        err(accept_rekey_grant(
            after,
            &me,
            &kem,
            0,
            &forge([1; 32], ask, acct, 1),
            ke
        )),
        GrantError::UrkMismatch
    );
    assert_eq!(
        err(accept_rekey_grant(
            after,
            &me,
            &kem,
            0,
            &forge(urk, [2; 32], acct, 1),
            ke
        )),
        GrantError::AskMismatch
    );
    assert_eq!(
        err(accept_rekey_grant(
            after,
            &me,
            &kem,
            0,
            &forge(urk, ask, [3; 16], 1),
            ke
        )),
        GrantError::Open
    );
    assert_eq!(
        err(accept_rekey_grant(
            after,
            &me,
            &kem,
            0,
            &forge(urk, ask, acct, 2),
            ke
        )),
        GrantError::Open
    );
    assert!(accept_rekey_grant(after, &me, &kem, 0, &forge(urk, ask, acct, 1), ke).is_ok());
}

#[test]
fn rotation_preconditions() {
    let (a, st) = setup();
    let r = |res: Result<PreparedRekey, AccountError>| res.unwrap_err();
    assert_eq!(
        r(rekey(&a, &st, vec![])),
        AccountError::Rotation(RotationError::RemainingSize)
    );
    assert_eq!(
        r(rekey(&a, &st, vec![device_id(1)])),
        AccountError::Rotation(RotationError::SignerNotRemaining)
    );
    assert_eq!(
        r(rekey(&a, &st, vec![device_id(0), device_id(2)])),
        AccountError::Rotation(RotationError::DeviceNotActive)
    );
    let many: Vec<[u8; 16]> = (0..65u8).map(|i| [i; 16]).collect();
    assert_eq!(
        r(rekey(&a, &st, many)),
        AccountError::Rotation(RotationError::RemainingSize)
    );
    let p = rekey(&a, &st, vec![device_id(0), device_id(1)]).unwrap();
    // The wrong identity key: the receiver's check fails, so nothing leaves.
    let wrong = SigningKey::from_seed_bytes(&[0x21; 80]).unwrap();
    let err = prepare_rekey(
        RekeyInput {
            state: &st,
            signer: a.device.signer(),
            current_ik: &wrong,
            old_ask: &a.ask,
            roots: &a.roots,
            remaining: vec![device_id(0)],
            vault_heads: VaultHeads::default(),
            password: &password(),
            kdf: fast_kdf(),
            envelope_version: 2,
            time: T0,
        },
        &REAL,
    )
    .unwrap_err();
    assert_eq!(
        err,
        AccountError::Chain(pr_account::ChainError {
            rule: ChainRule::CurrentIk,
            seq: 6
        })
    );
    // A signer that is not active.
    let d2 = device_keys(2);
    let err = prepare_rekey(
        RekeyInput {
            state: &st,
            signer: d2.signer(),
            current_ik: &a.identity_sig,
            old_ask: &a.ask,
            roots: &a.roots,
            remaining: vec![device_id(2)],
            vault_heads: VaultHeads::default(),
            password: &password(),
            kdf: fast_kdf(),
            envelope_version: 2,
            time: T0,
        },
        &REAL,
    )
    .unwrap_err();
    assert_eq!(err, AccountError::DeviceNotActive);
    // rotation_end by an inactive device.
    let d3 = device_keys(3);
    assert_eq!(
        rotation_end(&p.state, d3.signer(), T0, &REAL).unwrap_err(),
        AccountError::DeviceNotActive
    );
}

/// The rotation of `by` on top of `p`, keeping `remaining` (SCR-22).
fn rekey_after(p: &PreparedRekey, by: u8, roots: &VaultRoots, remaining: &[u8]) -> PreparedRekey {
    let by = device_keys(by);
    prepare_rekey(
        RekeyInput {
            state: &p.state,
            signer: by.signer(),
            current_ik: &p.identity_sig,
            old_ask: &p.ask,
            roots,
            remaining: remaining.iter().map(|d| device_id(*d)).collect(),
            vault_heads: VaultHeads::default(),
            password: &password(),
            kdf: fast_kdf(),
            envelope_version: 3,
            time: T0 + 20,
        },
        &REAL,
    )
    .unwrap()
}

/// The device that never ends its rotation can still be removed: the next
/// rotation takes the place of the open one (SCR-22, ADR 0803).
#[test]
fn a_new_rotation_replaces_an_open_one() {
    let (a, st) = setup();
    let p = rekey(&a, &st, vec![device_id(0), device_id(1)]).unwrap();
    let kem = kem_key(1);
    let ke = &p.request.key_envelope;
    let g = accept_rekey_grant(&p.state, &device_id(1), &kem, 0, &stored(&p, 0), ke).unwrap();
    let q = rekey_after(&p, 1, &g.roots, &[1]);
    let open = q.state.rotation().unwrap();
    assert_eq!((open.epoch, open.signer), (2, device_id(1)));
    assert!(!q.state.is_active(&device_id(0)));
    // Only the newer one is ended.
    let d1 = device_keys(1);
    let old_end = pr_account::append(
        &q.state,
        ChainPayload::RotationEnd(pr_format::RotationEndPayload { epoch: 1 }),
        Some(device_id(1)),
        &[&d1.sig],
        T0 + 21,
        &REAL,
    );
    assert_eq!(old_end.unwrap_err().rule_id(), Some("chain-rotation-order"));
    let (_, ended) = rotation_end(&q.state, d1.signer(), T0 + 21, &REAL).unwrap();
    assert!(ended.rotation().is_none());
    // Which epoch an entry belongs to, and who began it.
    let begun = p.state.head_seq();
    assert_eq!(ended.epoch_at(begun - 1), 0);
    assert_eq!(ended.epoch_at(begun), 1);
    assert_eq!(ended.epoch_at(ended.head_seq()), 2);
    assert_eq!(ended.epoch_signer(1), Some(device_id(0)));
    assert_eq!(ended.epoch_signer(2), Some(device_id(1)));
    assert_eq!(ended.epoch_signer(3), None);
}

/// Whoever opens the newest envelope has the root of every epoch, also if it
/// missed the rotations in between (SCR-22, ADR 0800).
#[test]
fn the_newest_envelope_brings_every_root() {
    let (a, st) = setup();
    let p = rekey(&a, &st, vec![device_id(0), device_id(1)]).unwrap();
    let mut held = p_roots(&p);
    let q = rekey_after(&p, 0, &held, &[0, 1]);
    assert_eq!(
        q.request.key_envelope.sealed_identity.ct.len(),
        167 + 68 + 16
    );
    let ke = &q.request.key_envelope;
    let g =
        accept_rekey_grant(&q.state, &device_id(1), &kem_key(1), 0, &stored(&q, 0), ke).unwrap();
    assert_eq!(g.wrong_roots, Vec::<u32>::new());
    held.fill_from(&g.roots);
    for (epoch, urk) in [(0, &a.urk), (1, &p.urk), (2, &q.urk)] {
        let want = vault_root(q.state.account_id(), epoch, urk).unwrap();
        assert!(g.roots.get(epoch).unwrap().ct_eq(&want), "epoch {epoch}");
        assert!(held.get(epoch).unwrap().ct_eq(&want), "epoch {epoch}");
    }
    assert!(g.roots.get(3).is_none());
}

fn p_roots(p: &PreparedRekey) -> VaultRoots {
    let ke = &p.request.key_envelope;
    pr_account::unlock_identity(
        &p.state,
        ke,
        pr_crypto::SymmetricKey::from_bytes(p.urk.as_bytes()),
    )
    .unwrap()
    .roots
}

/// A request like `p`, but with these roots in the envelope and this
/// commitment: what a hostile device could sign.
fn forged(
    a: &NewAccount,
    st: &ChainState,
    roots: Vec<[u8; 32]>,
    commit_right: bool,
) -> PreparedRekey {
    let mut p = rekey(a, st, vec![device_id(0), device_id(1)]).unwrap();
    let keys = pr_format::IdentityKeys {
        ik_sig_priv: Secret::new(*p.identity_sig.to_seed_bytes()),
        ik_kem_priv: Secret::new(*p.identity_kem.to_seed()),
        ask: Secret::new(*p.ask.expose()),
        vault_roots: roots.iter().map(|r| Secret::new(*r)).collect(),
    };
    p.request.key_envelope = common::seal_any_key_envelope(st.account_id(), 1, &p.urk, &keys);
    let begin = p.request.rotation_begin.clone();
    let mut e = p.request.identity_rotate.entry().clone();
    let ChainPayload::IdentityRotate(r) = &mut e.payload else {
        unreachable!()
    };
    r.key_envelope_hash = pr_crypto::h(&p.request.key_envelope.encode().unwrap());
    if !commit_right {
        r.vault_root_hash[0] ^= 1;
    }
    let signers: [&dyn pr_account::EntrySigner; 3] =
        [&a.device.sig, &a.identity_sig, &p.identity_sig];
    p.request.identity_rotate = pr_account::sign_entry(e, &signers).unwrap();
    p.state = st
        .extend(&[begin, p.request.identity_rotate.clone()], &REAL)
        .unwrap();
    p
}

/// A false, missing or surplus old root never counts and never locks a
/// device out; a root counts only if the chain commits to it (SCR-22, ADR
/// 0801).
#[test]
fn a_false_old_root_counts_as_missing() {
    let (a, st) = setup();
    let right = *a.roots.get(0).unwrap().as_bytes();
    for (roots, wrong) in [
        (vec![[7; 32]], vec![0]),
        (vec![[0; 32]], vec![0]),
        (vec![], vec![0]),
        (vec![right, [7; 32]], vec![]),
    ] {
        let p = forged(&a, &st, roots, true);
        let ke = &p.request.key_envelope;
        let me = device_id(1);
        let g = accept_rekey_grant(&p.state, &me, &kem_key(1), 0, &stored(&p, 0), ke).unwrap();
        assert_eq!(g.wrong_roots, wrong);
        assert_eq!(g.roots.get(0).is_some(), wrong.is_empty());
        assert!(g.roots.get(1).is_some());
        // Whoever has the right one keeps it, and the next envelope of that
        // device hands it on again.
        let mut held = a.roots.clone();
        held.fill_from(&g.roots);
        let next = rekey_after(&p, 1, &held, &[1]);
        assert!(
            p_roots(&next)
                .get(0)
                .unwrap()
                .ct_eq(a.roots.get(0).unwrap())
        );
        // Whoever lacks it does not write a wrong one on.
        let next = rekey_after(&p, 1, &g.roots, &[1]);
        assert_eq!(p_roots(&next).get(0).is_some(), wrong.is_empty());
    }
}

/// Keys whose own root is not the committed one are not taken over: nobody
/// could read what is written under it.
#[test]
fn a_urk_without_the_committed_root_is_refused() {
    let (a, st) = setup();
    let right = *a.roots.get(0).unwrap().as_bytes();
    let p = forged(&a, &st, vec![right], false);
    let ke = &p.request.key_envelope;
    let me = device_id(1);
    assert_eq!(
        accept_rekey_grant(&p.state, &me, &kem_key(1), 0, &stored(&p, 0), ke).unwrap_err(),
        AccountError::Grant(GrantError::VaultRoot)
    );
    let urk = pr_crypto::SymmetricKey::from_bytes(p.urk.as_bytes());
    assert_eq!(
        pr_account::unlock_identity(&p.state, ke, urk).unwrap_err(),
        AccountError::VaultRoot
    );
}

/// A root of a rotation that this chain does not contain (the server lost
/// it) is sorted out.
#[test]
fn a_root_of_another_chain_does_not_count() {
    let (a, st) = setup();
    let lost = rekey(&a, &st, vec![device_id(0), device_id(1)]).unwrap();
    let other = rekey(&a, &st, vec![device_id(0), device_id(1)]).unwrap();
    let held = p_roots(&lost);
    let left = held.matching(&other.state).unwrap();
    assert!(left.get(0).is_some() && left.get(1).is_none());
    assert!(held.matching(&lost.state).unwrap().get(1).is_some());
    assert!(held.matching(&st).unwrap().get(1).is_none());
}

/// A writer never seals an envelope with another number of roots.
#[test]
fn an_envelope_is_sealed_with_one_root_per_earlier_epoch() {
    let (a, st) = setup();
    let p = rekey(&a, &st, vec![device_id(0)]).unwrap();
    let keys = |n: usize| pr_format::IdentityKeys {
        ik_sig_priv: Secret::new(*p.identity_sig.to_seed_bytes()),
        ik_kem_priv: Secret::new(*p.identity_kem.to_seed()),
        ask: Secret::new(*p.ask.expose()),
        vault_roots: (0..n).map(|_| Secret::new([1; 32])).collect(),
    };
    for (epoch, n, ok) in [
        (0, 0, true),
        (0, 1, false),
        (2, 2, true),
        (2, 1, false),
        (4999, 4999, true),
    ] {
        let r = pr_account::seal_key_envelope(st.account_id(), epoch, &p.urk, &keys(n));
        assert_eq!(r.is_ok(), ok, "epoch {epoch}, {n} roots");
        if let Ok(env) = r {
            assert!(env.encode().is_ok());
        }
    }
}

/// A tampered rekey request is refused by `rekey-atomic` / `rekey-entry`.
#[test]
fn tampered_rekey_requests() {
    let (a, st) = setup();
    let p = rekey(&a, &st, vec![device_id(0), device_id(1)]).unwrap();
    let mut wrong_env = p.request.clone();
    wrong_env.pw_envelope.created_at += 1;
    assert_eq!(
        apply_rekey(&st, &wrong_env, &REAL).unwrap_err().rule_id(),
        Some("rekey-entry")
    );
    let mut wrong_key = p.request.clone();
    wrong_key.key_envelope.sealed_identity.commit[0] ^= 1;
    assert_eq!(
        apply_rekey(&st, &wrong_key, &REAL).unwrap_err().rule_id(),
        Some("rekey-entry")
    );
    let mut swapped = p.request.clone();
    swapped.identity_rotate = p.request.rotation_begin.clone();
    assert_eq!(
        apply_rekey(&st, &swapped, &REAL).unwrap_err().rule_id(),
        Some("rekey-atomic")
    );
    // Applied to a chain that moved on: the entries do not link (fork).
    let (_, moved) = device_add(&st, a.device.signer(), cert(6), T0 + 20, &REAL).unwrap();
    assert_eq!(
        apply_rekey(&moved, &p.request, &REAL)
            .unwrap_err()
            .rule_id(),
        Some("chain-page-linked")
    );
}
