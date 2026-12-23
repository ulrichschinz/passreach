// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device of the account anchors a password envelope that the user's
//! password does not open (ADR 0805).

use pr_client::{Client, ClientError, DeviceId, SecretString, WasUnlocked};

use crate::commits::throw_out;
use crate::rogue::Rogue;
use crate::vault_keys::{end, names, new_kit, restart};
use crate::world::{PW, World, login};

const NEW: &str = "another long enough password";

async fn change(w: &World, old: &str, new: &str) -> Result<(), ClientError> {
    let account = w.victim.client.account();
    account
        .change_password(SecretString::from(old), SecretString::from(new))
        .await
}

fn id(r: &Rogue) -> DeviceId {
    DeviceId::from_bytes(r.device.device_id)
}

/// Who changed the password, as long as nobody has typed the new one here.
async fn doubt(w: &World) -> Option<DeviceId> {
    let by = w.victim.client.password_changed_by().await.unwrap();
    by.map(|e| e.device_id)
}

/// The user sets the password again and removes the device, with and
/// without a restart in between.
#[tokio::test(flavor = "multi_thread")]
async fn the_password_can_be_set_again() {
    for restarted in [false, true] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        assert_eq!(doubt(&w).await, None);
        r.exchange_password().await;
        w.victim.sync().await.unwrap();
        assert_eq!(doubt(&w).await, Some(id(&r)), "it is named");
        if restarted {
            restart(&mut w.victim).await;
            assert_eq!(doubt(&w).await, Some(id(&r)), "still");
        }
        let wrong = change(&w, "not the password", NEW).await;
        assert!(matches!(wrong, Err(ClientError::WrongPassword { .. })));
        change(&w, PW, PW).await.expect("set again");
        assert_eq!(doubt(&w).await, None);
        restart(&mut w.victim).await;
        let (new, joined) = w.kit_login().await;
        joined.expect("the password opens the account again");
        assert_eq!(names(&new).await, ["Bank", "Mail"]);
        throw_out(&w, &r, WasUnlocked::Yes).await.expect("removed");
        new_kit(&mut w).await;
        end(&w).await;
        restart(&mut w.victim).await;
        w.victim.client.vault().create(login("New")).await.unwrap();
        w.victim.sync().await.unwrap();
        assert_eq!(names(&w.victim).await, ["Bank", "Mail", "New"]);
    }
}

/// The device does it again and again. It can be removed all the same: its
/// own envelope does not count for that.
#[tokio::test(flavor = "multi_thread")]
async fn the_device_can_be_removed_at_once() {
    for was in [WasUnlocked::Yes, WasUnlocked::No] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        for _ in 0..3 {
            r.exchange_password().await;
            w.victim.sync().await.unwrap();
        }
        throw_out(&w, &r, was).await.expect("removed");
        if was == WasUnlocked::No {
            assert_eq!(doubt(&w).await, Some(id(&r)));
            change(&w, PW, PW).await.expect("set again");
        }
        assert_eq!(doubt(&w).await, None);
        restart(&mut w.victim).await;
        new_kit(&mut w).await;
        if was == WasUnlocked::Yes {
            end(&w).await;
        }
        let (new, joined) = w.kit_login().await;
        joined.expect("a new device can join");
        assert_eq!(names(&new).await, ["Bank", "Mail"]);
    }
}

/// An honest change on another device looks the same. The new password ends
/// the doubt, and from then on the old one opens nothing.
#[tokio::test(flavor = "multi_thread")]
async fn an_honest_change_ends_with_the_new_password() {
    let mut w = World::new().await;
    let (other, joined) = w.kit_login().await;
    joined.unwrap();
    let account = other.client.account();
    account
        .change_password(PW.into(), NEW.into())
        .await
        .unwrap();
    w.victim.sync().await.unwrap();
    assert!(doubt(&w).await.is_some());
    // Nothing but a new password or the removal goes with the old one.
    let devices = w.victim.client.devices();
    let stay = devices.stay_preview(None).await.unwrap().suggested();
    let old = pr_client::AccessProof::Password(PW.into());
    let r = w.victim.client.account().rotate_keys(stay, old).await;
    assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
    w.victim.restart();
    w.victim.load().await.unwrap();
    let unlock = |pw: &str| w.victim.client.unlock_with_password(SecretString::from(pw));
    unlock(NEW).await.expect("the new password");
    assert_eq!(doubt(&w).await, None);
    w.victim.client.lock().await.unwrap();
    let r = unlock(PW).await;
    assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
}
