// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device of the account that knows the user's password anchors an envelope
//! that this password opens, but with a URK that opens nothing (ADR 0816).
//! It counts like an envelope the password does not open: nothing the victim
//! has kept is replaced by it, whatever the user does next.

use pr_account::{Composite, RecoveryCode};
use pr_client::{
    AccessProof, Client, ClientError, ClientResult, ExportFormat, ExportRequest, WasUnlocked,
};
use pr_crypto::SymmetricKey;

use crate::commits::throw_out;
use crate::pairing::{answer, offer};
use crate::rogue::{NOW, Rogue};
use crate::vault_keys::{end, names, new_kit, restart};
use crate::world::{Device, PW, World, ends, login};

const NEW: &str = "a brand new password";

fn proof() -> AccessProof {
    AccessProof::Password(PW.into())
}

fn wrong<T: core::fmt::Debug>(r: ClientResult<T>) {
    assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
}

async fn export(w: &World) -> ClientResult<()> {
    let request = ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: proof(),
        export_password: Some("export password 1".into()),
    };
    let r = w.victim.client.transfer().export(request).await;
    r.map(drop)
}

async fn unlock(d: &Device, password: &str) -> ClientResult<()> {
    let r = d.client.unlock_with_password(password.into());
    ends("unlock", r).await.map(drop)
}

/// The victim after the attack, unlocked and with a change that was not sent.
/// `rotated`: the envelope comes on top of new keys.
async fn attacked(rotated: bool) -> (World, Rogue) {
    let w = World::new().await;
    let mut r = w.rogue().await;
    if rotated {
        r.rotate_under_its_own_password().await;
        w.victim.sync().await.expect("follows");
    }
    r.anchor(PW, &SymmetricKey::generate().unwrap()).await;
    w.victim.sync().await.expect("sync");
    w.victim.client.vault().create(login("New")).await.unwrap();
    (w, r)
}

/// Every start opens with `password` and has everything, with and without the
/// server.
async fn opens(w: &mut World, password: &str) {
    for offline in [false, false, true] {
        if offline {
            w.attack("signature-missing");
        }
        w.victim.restart();
        w.victim.load().await.unwrap();
        let r = unlock(&w.victim, password).await;
        r.unwrap_or_else(|e| panic!("offline: {offline}: {e:?}"));
        assert_eq!(names(&w.victim).await, ["Bank", "Mail", "New"]);
        w.evil.honest();
    }
}

async fn named(w: &World) -> bool {
    let by = w.victim.client.password_changed_by().await.unwrap();
    by.is_some()
}

#[tokio::test(flavor = "multi_thread")]
async fn the_known_password_still_opens() {
    for rotated in [false, true] {
        let (mut w, _r) = attacked(rotated).await;
        opens(&mut w, PW).await;
        assert!(named(&w).await, "the notice stays");
    }
}

/// The victim was locked meanwhile and meets the envelope at the unlock.
#[tokio::test(flavor = "multi_thread")]
async fn a_locked_device_still_opens() {
    for rotated in [false, true] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        w.victim.client.vault().create(login("New")).await.unwrap();
        w.victim.sync().await.unwrap();
        w.victim.client.lock().await.unwrap();
        r.pull().await;
        if rotated {
            r.rotate_under_its_own_password().await;
        }
        r.anchor(PW, &SymmetricKey::generate().unwrap()).await;
        opens(&mut w, PW).await;
        assert!(named(&w).await);
    }
}

/// What the known password is enough for (ADR 0808) works and keeps the kept
/// set; everything else is refused and keeps it too.
#[tokio::test(flavor = "multi_thread")]
async fn no_proof_replaces_what_the_device_has_kept() {
    for rotated in [false, true] {
        let (mut w, _r) = attacked(rotated).await;
        export(&w).await.expect("export");
        let account = w.victim.client.account();
        wrong(account.emergency_kit(proof()).await);
        wrong(account.create_recovery_code(proof()).await);
        let stay = w.victim.client.devices().stay_preview(None).await.unwrap();
        wrong(account.rotate_keys(stay.suggested(), proof()).await);
        opens(&mut w, PW).await;
        assert!(named(&w).await, "nothing here opened that envelope");
    }
}

/// The remedy the notice names: the right URK goes under the new password.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_password_ends_it() {
    for rotated in [false, true] {
        let (mut w, _r) = attacked(rotated).await;
        let account = w.victim.client.account();
        let set = account.change_password(PW.into(), NEW.into()).await;
        set.expect("set again");
        assert!(!named(&w).await);
        opens(&mut w, NEW).await;
        w.victim.sync().await.unwrap();
        let account = w.victim.client.account();
        let kit = account.emergency_kit(AccessProof::Password(NEW.into()));
        let kit = kit.await.expect("kit").link;
        let new = Device::new();
        let onboarding = new.client.onboarding();
        let joined = onboarding.login_with_emergency_kit(kit, NEW.into(), crate::world::info("n"));
        ends("kit login", joined).await.expect("a new device joins");
        assert_eq!(names(&new).await, ["Bank", "Mail", "New"]);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_removal_with_new_keys_ends_it() {
    for rotated in [false, true] {
        let (mut w, r) = attacked(rotated).await;
        throw_out(&w, &r, WasUnlocked::Yes).await.expect("removed");
        assert!(!named(&w).await);
        new_kit(&mut w).await;
        end(&w).await;
        opens(&mut w, PW).await;
        let (new, joined) = w.kit_login().await;
        joined.expect("a new device joins");
        assert_eq!(names(&new).await, ["Bank", "Mail", "New"]);
    }
}

/// Nobody new joins with it, and a refused device stores nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_device_does_not_join_with_it() {
    let (w, _r) = attacked(false).await;
    let before = w.chain().await.head_seq();
    let (new, joined) = w.kit_login().await;
    wrong(joined);
    assert!(new.client.status().account.is_none());
    // Pairing: the password would do on this device, but not on the new one.
    let o = offer(&w).await;
    let d = Device::new();
    answer(&d, o.link.clone()).await;
    let devices = w.victim.client.devices();
    devices.pairing_status(o.id.clone()).await.unwrap();
    let r = devices.confirm_pairing(o.id, true, proof()).await;
    let e = r.expect_err("not with this password");
    let text = pr_client::real::message_of(&e).map(|m| m.id);
    assert_eq!(text.as_deref(), Some("device-pair-newer-password"), "{e:?}");
    assert_eq!(w.chain().await.head_seq(), before);
}

/// The recovery code opens its own envelope: it brings a device in and sets a
/// password that opens again.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_code_gets_past_it() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    let code = w.recovery_code().await;
    r.anchor(PW, &SymmetricKey::generate().unwrap()).await;
    let (mut new, joined) = w.recovery_login(code).await;
    joined.expect("the code opens");
    new.restart();
    new.load().await.unwrap();
    unlock(&new, "another long enough password").await.unwrap();
    assert_eq!(names(&new).await, ["Bank", "Mail"]);
}

/// The same with the recovery envelope: the code opens it, but what is in it
/// opens nothing. It counts like a wrong code, and a locked device keeps its
/// password.
#[tokio::test(flavor = "multi_thread")]
async fn a_recovery_envelope_with_a_false_urk() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    let code = RecoveryCode::generate().unwrap();
    let chain = w.chain().await;
    let (req, _) = pr_account::set_recovery(
        &chain,
        r.device.signer(),
        &SymmetricKey::generate().unwrap(),
        &code,
        NOW,
        &Composite,
    )
    .unwrap();
    r.api.put_recovery(&req).await.unwrap();
    let text = || pr_client::SecretString::new(code.to_text().as_str());
    let (new, joined) = w.recovery_login(text()).await;
    assert_eq!(joined, Err(ClientError::BadCredentials));
    assert!(new.client.status().account.is_none());
    w.victim.sync().await.unwrap();
    w.victim.client.lock().await.unwrap();
    let onboarding = w.victim.client.onboarding();
    let r = onboarding.login_with_recovery_code(None, text(), NEW.into());
    assert_eq!(r.await.map(drop), Err(ClientError::BadCredentials));
    restart(&mut w.victim).await;
    assert_eq!(names(&w.victim).await, ["Bank", "Mail"]);
}

/// Two processes on one device, and only one has followed: the other one
/// finds the envelope on the disk, next to keys it does not open.
#[tokio::test(flavor = "multi_thread")]
async fn a_second_process_that_is_behind_still_opens() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    r.rotate_under_its_own_password().await;
    w.victim.sync().await.expect("follows");
    let second = w.victim.second_process();
    second.load().await.unwrap();
    r.rotate_under_its_own_password().await;
    r.anchor(PW, &SymmetricKey::generate().unwrap()).await;
    w.victim.sync().await.expect("follows");
    w.attack("signature-missing");
    second.unlock().await.expect("the known password");
    assert_eq!(names(&second).await, ["Bank", "Mail"]);
}
