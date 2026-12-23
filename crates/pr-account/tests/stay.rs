// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Which devices stay by default (`spec/protocol.md` §5.6, SCR-15).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "test helpers: a failed expectation is a test failure"
)]

mod common;

use common::*;
use pr_account::{
    ChainState, DeviceOrigin, NewAccount, RekeyInput, StayDoubt, device_add, device_add_recovery,
    device_revoke, devices_unchanged_since, open_rotation_matches, prepare_rekey, stay_candidates,
};
use pr_format::VaultHeads;

fn add(st: &ChainState, by: u8, new: u8) -> ChainState {
    let time = T0 + st.head_seq() + 1;
    device_add(st, device_keys(by).signer(), cert(new), time, &REAL)
        .unwrap()
        .1
}

fn add_by_kit(a: &NewAccount, st: &ChainState, new: u8) -> ChainState {
    device_add_recovery(st, &a.identity_sig, cert(new), T0, &REAL)
        .unwrap()
        .1
}

fn revoke(st: &ChainState, target: u8) -> ChainState {
    device_revoke(
        st,
        device_keys(0).signer(),
        device_id(target),
        VaultHeads::default(),
        T0,
        &REAL,
    )
    .unwrap()
    .1
}

/// `(device, doubt)` of every candidate, oldest first.
fn doubts(st: &ChainState, removing: &[u8]) -> Vec<(u8, Option<StayDoubt>)> {
    doubts_for(0, st, removing)
}

/// The same when device `signer` makes the change.
fn doubts_for(signer: u8, st: &ChainState, removing: &[u8]) -> Vec<(u8, Option<StayDoubt>)> {
    let removing: Vec<_> = removing.iter().map(|d| device_id(*d)).collect();
    stay_candidates(st, &device_id(signer), &removing)
        .iter()
        .map(|c| (c.device_id[0] - device_id(0)[0], c.doubt))
        .collect()
}

const BY: Option<StayDoubt> = Some(StayDoubt::AddedBySuspect);
const KIT: Option<StayDoubt> = Some(StayDoubt::Unattributed);

/// Review finding B3: the stolen device 1 added 2, 2 added 3. All of them
/// are left out; 4, added by the first device, stays.
#[test]
fn helpers_of_the_removed_device_are_left_out_transitively() {
    let a = account();
    let st = add(&add(&add(&add(&a.state, 0, 1), 1, 2), 2, 3), 0, 4);
    assert_eq!(doubts(&st, &[1]), [(0, None), (2, BY), (3, BY), (4, None)]);
    // Without a removal nothing is suspect.
    assert_eq!(
        doubts(&st, &[]),
        [(0, None), (1, None), (2, None), (3, None), (4, None)]
    );
    // Revoked, the device stays suspect until the keys change.
    let st = revoke(&st, 1);
    assert_eq!(doubts(&st, &[]), [(0, None), (2, BY), (3, BY), (4, None)]);
    let c = stay_candidates(&st, &device_id(0), &[]);
    assert_eq!(c[0].origin, DeviceOrigin::Genesis);
    assert_eq!(c[1].added_by, Some(device_id(1)));
    assert_eq!(c[1].added_at, T0 + 2);
}

/// Review finding M7: a phone paired by a trusted device after an earlier
/// "revoke only" stays.
#[test]
fn a_device_paired_after_a_revoke_only_stays() {
    let a = account();
    let st = add(&revoke(&add(&a.state, 0, 1), 1), 0, 2);
    assert_eq!(doubts(&st, &[]), [(0, None), (2, None)]);
}

/// A kit login is signed by `IK_sig` alone, which the removed device has.
#[test]
fn kit_logins_after_the_removed_device_are_left_out() {
    let a = account();
    let st = add_by_kit(&a, &a.state, 1);
    let st = add_by_kit(&a, &add(&st, 0, 2), 3);
    let st = add(&st, 3, 4);
    assert_eq!(doubts(&st, &[2]), [(0, None), (1, None), (3, KIT), (4, BY)]);
    assert_eq!(stay_candidates(&st, &device_id(0), &[])[1].added_by, None);
}

#[test]
fn a_choice_is_only_valid_for_the_devices_it_was_made_from() {
    let a = account();
    let st = add(&a.state, 0, 1);
    let seen = st.head_seq();
    assert!(devices_unchanged_since(&st, seen));
    assert!(!devices_unchanged_since(&st, seen + 1), "beyond the head");
    assert!(!devices_unchanged_since(&add(&st, 0, 2), seen), "added");
    assert!(!devices_unchanged_since(&revoke(&st, 1), seen), "revoked");
}

/// The device in the user's hand is not suspect, however it joined: what it
/// added stays. What others added through the removed device does not.
#[test]
fn devices_added_by_the_signing_device_stay() {
    let a = account();
    // 1 is removed; it added 2 and 3; 2 added 4, 3 added 5.
    let st = add(&add(&a.state, 0, 1), 1, 2);
    let st = add(&add(&add(&st, 1, 3), 2, 4), 3, 5);
    assert_eq!(
        doubts_for(2, &st, &[1]),
        [(0, None), (2, None), (3, BY), (4, None), (5, BY)]
    );
    // 2 came in by kit after 1 and added 3; another kit login stays doubtful.
    let st = add(&add_by_kit(&a, &add(&a.state, 0, 1), 2), 2, 3);
    let st = add(&add_by_kit(&a, &st, 4), 4, 5);
    assert_eq!(
        doubts_for(2, &st, &[1]),
        [(0, None), (2, None), (3, None), (4, KIT), (5, BY)]
    );
}

/// An open rotation is resumed only for the list it was started with, and
/// not when a device got the new keys first and was revoked afterwards.
#[test]
fn an_open_rotation_matches_only_its_own_list() {
    let a = account();
    let st = add(&add(&a.state, 0, 1), 0, 2);
    let seen = st.head_seq();
    let ids = |v: &[u8]| v.iter().map(|d| device_id(*d)).collect::<Vec<_>>();
    let rotate = |remaining: &[u8]| {
        let input = RekeyInput {
            state: &st,
            signer: a.device.signer(),
            current_ik: &a.identity_sig,
            old_ask: &a.ask,
            roots: &a.roots,
            remaining: ids(remaining),
            vault_heads: VaultHeads::default(),
            password: &password(),
            kdf: fast_kdf(),
            envelope_version: 2,
            time: T0 + 10,
        };
        prepare_rekey(input, &REAL).unwrap().state
    };
    assert!(!open_rotation_matches(&st, seen, &ids(&[0, 1, 2])), "none");
    let open = rotate(&[0, 1]);
    assert!(open_rotation_matches(&open, seen, &ids(&[0, 1])));
    assert!(!open_rotation_matches(&open, seen, &ids(&[0, 1, 2])));
    assert!(!open_rotation_matches(&open, seen, &ids(&[0])));
    assert!(!open_rotation_matches(&open, u64::MAX, &ids(&[0, 1])));
    // It kept 2, which was revoked later: 2 has the new keys.
    let open = revoke(&rotate(&[0, 1, 2]), 2);
    assert!(!open_rotation_matches(&open, seen, &ids(&[0, 1])));
    // The user saw it leave, but it still has them.
    let head = open.head_seq();
    assert!(!open_rotation_matches(&open, head, &ids(&[0, 1])));
}
