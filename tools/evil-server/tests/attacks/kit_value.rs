// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device of the account puts a value of its own at the kit login. The
//! server cannot tell it from the right one, so the kit opens nothing any
//! more, and whoever has the value gets in with it, also after "revoke only"
//! (ADR 0836).

use pr_client::{AccessProof, Client, ClientError, TrustState, WasUnlocked};
use pr_evil_server::{Reply, attacks};
use pr_format::{ErrorBody, Wire};
use std::sync::{Arc, Mutex};

use crate::commits::throw_out;
use crate::restored::{finish, waits};
use crate::rogue::{NOW, Rogue, parse_kit};
use crate::vault_keys::restart;
use crate::world::{Device, PW, World};

const OWN: [u8; 32] = [9; 32];

fn proof() -> AccessProof {
    AccessProof::Password(PW.into())
}

async fn show_kit(d: &Device) -> Result<(), ClientError> {
    d.client.account().emergency_kit(proof()).await.map(drop)
}

/// The victim has set the right value and noted it, then `r` sets its own.
async fn attacked(w: &World, r: &Rogue) {
    show_kit(&w.victim).await.unwrap();
    set_own(w, r).await.unwrap();
    assert!(own_value_opens(w).await);
}

async fn set_own(w: &World, r: &Rogue) -> Result<(), pr_sync::SyncError> {
    let envelope = *w.chain().await.pw_envelope_hash();
    r.api.put_k_auth(&OWN, &envelope).await
}

async fn own_value_opens(w: &World) -> bool {
    let account = parse_kit(w.kit.expose()).account_id;
    let api = w.genuine_api().await;
    api.login_emergency_kit(&account, &OWN).await.is_ok()
}

async fn the_kit_opens(w: &World) {
    let (_, joined) = w.kit_login().await;
    assert_eq!(joined, Ok(()));
    assert!(!own_value_opens(w).await);
}

/// Nobody can set the kit login until the server is honest again.
fn cut(w: &World) {
    w.evil.attack(attacks::before(|req, _| {
        let hit = req.path() == "/v1/account/verifiers";
        hit.then(|| Reply::new(502, Vec::new()))
    }));
}

/// A kit that is shown opens the account, whatever the device had noted.
#[tokio::test(flavor = "multi_thread")]
async fn a_shown_kit_opens_the_account() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    attacked(&w, &r).await;
    let (_, joined) = w.kit_login().await;
    assert_eq!(joined, Err(ClientError::BadCredentials));
    show_kit(&w.victim).await.unwrap();
    assert!(w.victim.client.kit_checked());
    the_kit_opens(&w).await;
    // Also after a new start.
    set_own(&w, &r).await.unwrap();
    restart(&mut w.victim).await;
    show_kit(&w.victim).await.unwrap();
    the_kit_opens(&w).await;
}

/// If the server cannot be asked for the value, the kit is shown, but not as
/// one that works.
#[tokio::test(flavor = "multi_thread")]
async fn a_kit_that_was_not_checked_says_so() {
    let w = World::new().await;
    let r = w.rogue().await;
    attacked(&w, &r).await;
    cut(&w);
    show_kit(&w.victim).await.unwrap();
    assert!(!w.victim.client.kit_checked());
    w.evil.honest();
    show_kit(&w.victim).await.unwrap();
    assert!(w.victim.client.kit_checked());
    the_kit_opens(&w).await;
}

/// The device without the master password brings a helper in with the value
/// it had set.
async fn comes_back(was: WasUnlocked) -> Result<(), String> {
    let w = World::new().await;
    let r = w.rogue().await;
    attacked(&w, &r).await;
    throw_out(&w, &r, was).await.unwrap();
    assert!(set_own(&w, &r).await.is_err(), "it is removed");
    if was == WasUnlocked::No {
        let (_, joined) = w.kit_login().await;
        assert_eq!(joined, Ok(()), "the kit of the owner");
    }
    let chain = w.chain().await;
    let api = w.genuine_api().await;
    api.login_emergency_kit(chain.account_id(), &OWN)
        .await
        .map_err(|e| format!("login: {e:?}"))?;
    let helper = pr_account::DeviceKeys::generate().unwrap();
    let (entry, _) = pr_account::device_add_recovery(
        &chain,
        &r.secrets.identity_sig,
        helper.cert("helper", "cli").unwrap(),
        NOW,
        &pr_account::Composite,
    )
    .map_err(|e| format!("entry: {e:?}"))?;
    let added = api.chain_append(entry).await;
    added.map(drop).map_err(|e| format!("append: {e:?}"))
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_does_not_return_with_a_value_of_its_own() {
    for was in [WasUnlocked::No, WasUnlocked::Yes] {
        let back = comes_back(was).await.unwrap_err();
        assert!(back.contains("BadCredentials"), "{was:?}: {back}");
    }
}

/// The removal is cut off before the value is set again. The next master
/// password does it, at the device that removed and at any other one.
#[tokio::test(flavor = "multi_thread")]
async fn a_removal_that_was_cut_off_is_made_up_for() {
    for by_other in [false, true] {
        let mut w = World::new().await;
        let r = w.rogue().await;
        let (mut other, joined) = w.kit_login().await;
        joined.unwrap();
        show_kit(&other).await.unwrap();
        attacked(&w, &r).await;
        cut(&w);
        throw_out(&w, &r, WasUnlocked::No).await.expect("removed");
        assert!(own_value_opens(&w).await);
        w.evil.honest();
        let d = if by_other { &mut other } else { &mut w.victim };
        d.sync().await.unwrap();
        restart(d).await;
        the_kit_opens(&w).await;
    }
}

/// The device has also anchored a password only it knows. The older password
/// is enough to remove it, but its value fits another envelope: it is not
/// set, and the kit works once the password is set again.
#[tokio::test(flavor = "multi_thread")]
async fn a_replaced_password_does_not_set_the_value() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    show_kit(&w.victim).await.unwrap();
    r.exchange_password().await;
    set_own(&w, &r).await.unwrap();
    w.victim.sync().await.unwrap();
    let from = w.evil.history().len();
    throw_out(&w, &r, WasUnlocked::No).await.expect("removed");
    let seen = w.seen_since(from);
    assert!(!seen.iter().any(|r| r.contains("verifiers")), "{seen:?}");
    let account = w.victim.client.account();
    account.change_password(PW.into(), PW.into()).await.unwrap();
    the_kit_opens(&w).await;
}

/// The backup of the server holds a wrong value, and the device has noted
/// that it has set the right one since.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_with_a_wrong_value() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    attacked(&w, &r).await;
    w.backup();
    restart(&mut w.victim).await;
    show_kit(&w.victim).await.unwrap();
    the_kit_opens(&w).await;
    w.restore();
    assert!(own_value_opens(&w).await);
    waits(&w.victim).await;
    finish(&w.victim).await;
    // No kit is shown: the password of an unlock is enough.
    restart(&mut w.victim).await;
    the_kit_opens(&w).await;
}

/// Two devices are removed one after the other. The value set after the
/// first removal does not count any more after the second one: the next
/// master password sets it again.
#[tokio::test(flavor = "multi_thread")]
async fn every_removal_makes_the_note_stale() {
    let mut w = World::new().await;
    let (first, second) = (w.rogue().await, w.rogue().await);
    show_kit(&w.victim).await.unwrap();
    throw_out(&w, &first, WasUnlocked::No).await.unwrap();
    set_own(&w, &second).await.unwrap();
    cut(&w);
    throw_out(&w, &second, WasUnlocked::No)
        .await
        .expect("removed");
    assert!(own_value_opens(&w).await);
    w.evil.honest();
    w.victim.sync().await.unwrap();
    restart(&mut w.victim).await;
    the_kit_opens(&w).await;
}

/// The server says that the value does not fit its password envelope. That
/// kit fails for sure, so it is not shown as one that was not checked, also
/// by a device that had set the value before.
#[tokio::test(flavor = "multi_thread")]
async fn a_kit_the_server_refuses_is_not_shown() {
    let w = World::new().await;
    show_kit(&w.victim).await.unwrap();
    w.evil.attack(attacks::before(|req, _| {
        let conflict = ErrorBody {
            code: "ChainConflict".to_owned(),
            detail: None,
        };
        (req.path() == "/v1/account/verifiers").then(|| Reply::new(409, conflict.encode().unwrap()))
    }));
    let refused = show_kit(&w.victim).await;
    assert!(
        matches!(&refused, Err(ClientError::InvalidState { reason }) if reason.contains("kit")),
        "{refused:?}"
    );
    w.evil.honest();
    show_kit(&w.victim).await.unwrap();
    assert!(w.victim.client.kit_checked());
}

/// The backup holds the value of a device that was removed afterwards. The
/// removal comes back in the restore phase, the value stays (threat model
/// no. 9). The device on which the user ends the phase had set the right one
/// before; that does not count any more, so its next unlock does it.
#[tokio::test(flavor = "multi_thread")]
async fn a_restore_brings_the_value_of_a_removed_device_back() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    attacked(&w, &r).await;
    w.backup();
    throw_out(&w, &r, WasUnlocked::No).await.unwrap();
    the_kit_opens(&w).await;
    w.victim.sync().await.unwrap();
    w.restore();
    waits(&w.victim).await;
    finish(&w.victim).await;
    assert!(!w.chain().await.is_active(&r.device.device_id));
    assert!(own_value_opens(&w).await, "nobody has typed the password");
    restart(&mut w.victim).await;
    the_kit_opens(&w).await;
}

/// A server that takes connections and answers nothing: the kit waits for it
/// once, with the sync, and not again for the value. The same holds for a
/// device that does not fit the server.
#[tokio::test(flavor = "multi_thread")]
async fn a_silent_server_is_asked_only_once() {
    for forked in [false, true] {
        let w = World::new().await;
        show_kit(&w.victim).await.unwrap();
        if forked {
            w.attack("chain-head-forged");
            w.victim.sync().await.unwrap_err();
            let trust = w.victim.client.status().trust;
            assert!(
                matches!(trust, TrustState::ServerUntrusted { .. }),
                "{trust:?}"
            );
        }
        let asked = Arc::new(Mutex::new(Vec::new()));
        let seen = Arc::clone(&asked);
        w.evil.attack(attacks::before(move |req, _| {
            seen.lock().unwrap().push(req.path().to_owned());
            let mut none = Reply::new(200, Vec::new());
            none.hang_up = true;
            Some(none)
        }));
        let take = || std::mem::take(&mut *asked.lock().unwrap());
        assert_eq!(w.victim.sync().await.err(), Some(ClientError::Offline));
        let sync = take();
        assert!(!sync.is_empty());
        show_kit(&w.victim).await.unwrap();
        assert!(!w.victim.client.kit_checked());
        assert_eq!(take(), sync, "forked: {forked}");
        // It is asked again as soon as it answers.
        w.evil.honest();
        show_kit(&w.victim).await.unwrap();
        assert!(w.victim.client.kit_checked());
    }
}

/// Its silence is forgotten with the next unlock that reaches it: the value
/// that is still due is set then.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_is_back_gets_the_value() {
    let w = World::new().await;
    let r = w.rogue().await;
    attacked(&w, &r).await;
    cut(&w);
    throw_out(&w, &r, WasUnlocked::No).await.expect("removed");
    w.evil.attack(attacks::before(|_, _| {
        let mut none = Reply::new(200, Vec::new());
        none.hang_up = true;
        Some(none)
    }));
    assert_eq!(w.victim.sync().await.err(), Some(ClientError::Offline));
    w.evil.honest();
    w.victim.client.lock().await.unwrap();
    w.victim.unlock().await.unwrap();
    the_kit_opens(&w).await;
}
