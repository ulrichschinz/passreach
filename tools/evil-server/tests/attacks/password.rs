// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device of the account anchors a password envelope that the user's
//! password does not open, alone or with new keys (ADR 0805, 0808).

use pr_client::{
    AccessProof, Client, ClientError, DeviceId, ExportFormat, ExportRequest, SecretString,
    SecurityEventKind, WasUnlocked,
};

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
    let old = AccessProof::Password(PW.into());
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

/// How the hostile device puts its envelope in place.
#[derive(Clone, Copy, Debug, PartialEq)]
enum By {
    Password,
    Rotation,
    TwoRotations,
    PasswordAndRotation,
}

const EVERY: [By; 4] = [
    By::Password,
    By::Rotation,
    By::TwoRotations,
    By::PasswordAndRotation,
];

async fn replace(w: &World, r: &mut Rogue, by: By, followed: bool) {
    let follow = || async {
        if followed {
            w.victim.sync().await.expect("follows");
        }
    };
    if matches!(by, By::Password | By::PasswordAndRotation) {
        r.exchange_password().await;
        follow().await;
    }
    if by != By::Password {
        r.rotate_under_its_own_password().await;
        follow().await;
    }
    if by == By::TwoRotations {
        r.rotate_under_its_own_password().await;
        follow().await;
    }
}

async fn export(w: &World, pw: &str) -> Result<(), ClientError> {
    let request = ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: AccessProof::Password(pw.into()),
        export_password: Some("export password 1".into()),
    };
    let r = w.victim.client.transfer().export(request).await;
    r.map(drop)
}

/// The user's password still opens the device, after every restart, also if
/// the server is away: to read, to export, and with a change that was not
/// sent. The device that did it is named, and removing it ends it.
async fn opens_reads_exports_and_removes(by: By) {
    for unlocked in [true, false] {
        let what = format!("{by:?}, unlocked: {unlocked}");
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        if !unlocked {
            w.victim.client.lock().await.unwrap();
        }
        replace(&w, &mut r, by, unlocked).await;
        for n in 0..3 {
            w.victim.restart();
            w.victim.load().await.unwrap();
            w.victim
                .unlock()
                .await
                .unwrap_or_else(|e| panic!("{what}, start {n}: {e:?}"));
            assert_eq!(names(&w.victim).await, ["Bank", "Mail"], "{what}");
            let notice = w.victim.client.password_changed_by().await.unwrap();
            let notice = notice.expect("it is named");
            assert_eq!(notice.device_id, id(&r), "{what}");
            let kind = match by {
                By::Password => SecurityEventKind::PasswordChanged,
                _ => SecurityEventKind::KeysRotated,
            };
            assert_eq!(notice.kind, kind, "{what}");
            export(&w, PW).await.expect("export");
            let wrong = export(&w, "not the password").await;
            assert!(matches!(wrong, Err(ClientError::WrongPassword { .. })));
        }
        w.victim.client.vault().create(login("New")).await.unwrap();
        restart(&mut w.victim).await;
        assert_eq!(names(&w.victim).await, ["Bank", "Mail", "New"], "{what}");
        throw_out(&w, &r, WasUnlocked::Yes).await.expect("removed");
        assert_eq!(doubt(&w).await, None, "{what}");
        new_kit(&mut w).await;
        end(&w).await;
        restart(&mut w.victim).await;
        assert_eq!(names(&w.victim).await, ["Bank", "Mail", "New"], "{what}");
        let (new, joined) = w.kit_login().await;
        joined.expect("the password opens the account again");
        assert_eq!(names(&new).await, ["Bank", "Mail", "New"], "{what}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_known_password_opens_after_a_change() {
    opens_reads_exports_and_removes(By::Password).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_known_password_opens_after_a_rotation() {
    opens_reads_exports_and_removes(By::Rotation).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_known_password_opens_after_two_rotations() {
    opens_reads_exports_and_removes(By::TwoRotations).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_known_password_opens_after_a_change_and_a_rotation() {
    opens_reads_exports_and_removes(By::PasswordAndRotation).await;
}

/// "Revoke only" and a new password after a rotation under another password.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_only_after_a_rotation_under_its_own_password() {
    for restarted in [false, true] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        replace(&w, &mut r, By::Rotation, true).await;
        if restarted {
            restart(&mut w.victim).await;
        }
        throw_out(&w, &r, WasUnlocked::No).await.expect("revoked");
        change(&w, PW, PW).await.expect("set again");
        assert_eq!(doubt(&w).await, None);
        restart(&mut w.victim).await;
        new_kit(&mut w).await;
        let (new, joined) = w.kit_login().await;
        joined.expect("a new device can join");
        assert_eq!(names(&new).await, ["Bank", "Mail"]);
    }
}

/// The whole time without a server.
#[tokio::test(flavor = "multi_thread")]
async fn the_known_password_opens_without_the_server() {
    for by in EVERY {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        replace(&w, &mut r, by, true).await;
        w.victim.client.vault().create(login("New")).await.unwrap();
        w.attack("signature-missing");
        restart(&mut w.victim).await;
        assert_eq!(names(&w.victim).await, ["Bank", "Mail", "New"], "{by:?}");
        export(&w, PW).await.expect("export");
        w.evil.honest();
        restart(&mut w.victim).await;
        w.victim.sync().await.expect("sent");
        assert_eq!(w.victim.client.status().pending_writes, 0);
        r.pull().await;
        r.find("New");
    }
}

/// An honest rotation on another device: under the same password it raises no
/// doubt after the next unlock; under a new one, the old one opens nothing
/// any more once the new one was typed.
#[tokio::test(flavor = "multi_thread")]
async fn an_honest_rotation_ends_with_the_current_password() {
    for (changed, locked) in [(false, true), (false, false), (true, true), (true, false)] {
        let mut w = World::new().await;
        let (other, joined) = w.kit_login().await;
        joined.unwrap();
        w.victim.sync().await.unwrap();
        if locked {
            w.victim.client.lock().await.unwrap();
        }
        let account = other.client.account();
        let mut current = PW;
        if changed {
            current = NEW;
            let r = account.change_password(PW.into(), NEW.into()).await;
            r.unwrap();
        }
        let stay = other.client.devices().stay_preview(None).await.unwrap();
        let proof = AccessProof::Password(current.into());
        account.rotate_keys(stay.suggested(), proof).await.unwrap();
        if !locked {
            w.victim.sync().await.unwrap();
            assert!(doubt(&w).await.is_some());
        }
        w.victim.restart();
        w.victim.load().await.unwrap();
        let unlock = |pw: &str| w.victim.client.unlock_with_password(SecretString::from(pw));
        unlock(PW).await.expect("the password known here");
        assert_eq!(doubt(&w).await.is_some(), changed);
        w.victim.client.lock().await.unwrap();
        unlock(current).await.expect("the current password");
        assert_eq!(doubt(&w).await, None);
        assert_eq!(names(&w.victim).await, ["Bank", "Mail"]);
        w.victim.restart();
        w.victim.load().await.unwrap();
        if changed {
            let unlock = w.victim.client.unlock_with_password(PW.into());
            let r = unlock.await;
            assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
        } else {
            w.victim.unlock().await.unwrap();
        }
    }
}
