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

/// "Revoke only" ends what the known password may do on top of ADR 0126: once
/// the device that set the new password is gone, new keys need that password.
/// Otherwise whoever knows the old one could bring it back.
#[tokio::test(flavor = "multi_thread")]
async fn the_known_password_does_not_renew_the_keys_after_a_revocation() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    r.exchange_password().await;
    w.victim.sync().await.unwrap();
    throw_out(&w, &r, WasUnlocked::No).await.expect("revoked");
    let head = w.chain().await.head_seq();
    let stay = w.victim.client.devices().stay_preview(None).await.unwrap();
    let account = w.victim.client.account();
    let proof = AccessProof::Password(PW.into());
    let keys = account.rotate_keys(stay.suggested(), proof).await;
    assert!(
        matches!(keys, Err(ClientError::WrongPassword { .. })),
        "{keys:?}"
    );
    assert_eq!(w.chain().await.head_seq(), head);
}

/// The program ends after the server took this device's new keys. Before it
/// starts again, another device replaces the password envelope in them. The
/// device gets its keys from its own record, but the envelope is not its own.
#[tokio::test(flavor = "multi_thread")]
async fn an_own_rotation_with_an_envelope_of_another_device() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    let taken = |req: &pr_evil_server::Request| req.path().ends_with("/account/rekey");
    w.evil
        .attack(pr_evil_server::attacks::after(move |req, _, _| {
            taken(req).then(|| pr_evil_server::Reply {
                hang_up: true,
                ..pr_evil_server::Reply::new(200, Vec::new())
            })
        }));
    let stay = w.victim.client.devices().stay_preview(None).await.unwrap();
    let account = w.victim.client.account();
    let proof = AccessProof::Password(PW.into());
    let keys = account.rotate_keys(stay.suggested(), proof).await;
    keys.expect_err("no answer");
    w.evil.honest();
    let own = w.chain().await;
    assert_eq!(own.epoch(), 1, "the server took it");
    // Whoever has the grant can do this.
    r.take_the_grant().await;
    r.exchange_password().await;
    for _ in 0..3 {
        restart(&mut w.victim).await;
        assert_eq!(names(&w.victim).await, ["Bank", "Mail"]);
        assert_eq!(doubt(&w).await, Some(id(&r)));
        w.victim.sync().await.expect("sync");
    }
    change(&w, PW, PW).await.expect("set again");
    restart(&mut w.victim).await;
}

/// The device lacks the keys the chain names. It cannot set the password
/// again: with its older keys nobody would get in any more.
#[tokio::test(flavor = "multi_thread")]
async fn no_new_password_without_the_keys_of_the_chain() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    let mut p = r.prepared("nobody else knows this", &r.secrets.roots);
    for g in &mut p.request.grants {
        g.sealed.sealed[3] ^= 1;
    }
    r.api.rekey(&p.request).await.unwrap();
    for _ in 0..2 {
        let sync = w.victim.sync().await;
        assert_eq!(sync.err(), Some(ClientError::GrantRejected));
        let head = w.chain().await.head_seq();
        change(&w, PW, NEW).await.expect_err("it has not the keys");
        assert_eq!(w.chain().await.head_seq(), head, "nothing was sent");
        restart(&mut w.victim).await;
        assert_eq!(names(&w.victim).await, ["Bank", "Mail"]);
    }
}

/// A recovery login on the locked device sets a password there: from then on
/// that one is the known one, and the old one opens nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_password_set_with_the_recovery_code_is_the_known_one() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    let code = w.recovery_code().await;
    w.victim.client.lock().await.unwrap();
    let onboarding = w.victim.client.onboarding();
    let login = onboarding.login_with_recovery_code(None, code, NEW.into());
    login.await.expect("recovered");
    assert_eq!(doubt(&w).await, None);
    r.exchange_password().await;
    w.victim.sync().await.unwrap();
    w.victim.restart();
    w.victim.load().await.unwrap();
    let unlock = |pw: &str| w.victim.client.unlock_with_password(SecretString::from(pw));
    let old = unlock(PW).await;
    assert!(
        matches!(old, Err(ClientError::WrongPassword { .. })),
        "{old:?}"
    );
    unlock(NEW).await.expect("the known password");
    assert_eq!(names(&w.victim).await, ["Bank", "Mail"]);
}
