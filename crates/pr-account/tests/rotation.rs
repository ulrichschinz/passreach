// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Rotation building blocks (`spec/protocol.md` §5.6, §8): the rekey
//! request, grant acceptance with its three conditions and the bounded
//! open, `rotation_end`, the default `remaining` list.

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
    RotationError, accept_rekey_grant, apply_rekey, device_add, device_add_recovery, device_revoke,
    open_pw_envelope, prepare_rekey, rotation_end, suggested_remaining,
};
use pr_crypto::{KemPublicKey, SealInfo, SealLabel, SigningKey, limits};
use pr_format::{RekeyGrant, SealedRekeyGrant, Secret, StoredGrant, VaultHeads, Wire};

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
    // Device 3 was added after the revoke-only: left out by default.
    assert_eq!(
        suggested_remaining(&st, &[], None),
        vec![device_id(0), device_id(1)]
    );
    assert_eq!(
        suggested_remaining(&st, &[device_id(1)], Some(1)),
        vec![device_id(0)]
    );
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
    let u = open_pw_envelope(after, &p.request.pw_envelope, &password(), &p.ask).unwrap();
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
    // A rotation is open until rotation_end.
    let p = rekey(&a, &st, vec![device_id(0), device_id(1)]).unwrap();
    assert_eq!(
        r(rekey(&a, &p.state, vec![device_id(0)])),
        AccountError::Rotation(RotationError::AlreadyOpen)
    );
    // The wrong identity key: the receiver's check fails, so nothing leaves.
    let wrong = SigningKey::from_seed_bytes(&[0x21; 80]).unwrap();
    let err = prepare_rekey(
        RekeyInput {
            state: &st,
            signer: a.device.signer(),
            current_ik: &wrong,
            old_ask: &a.ask,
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
