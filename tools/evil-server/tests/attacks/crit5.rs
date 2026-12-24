// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! crit-live-5: a device of the account that knows the user's password (a
//! stolen, unlocked one, or one of somebody who knows the old password)
//! anchors an envelope that this password opens, but with a URK that opens
//! nothing.

use pr_client::{AccessProof, Client, ExportFormat, ExportRequest, WasUnlocked};
use pr_crypto::SymmetricKey;

use crate::commits::throw_out;
use crate::vault_keys::names;
use crate::world::{PW, World, login};

async fn export(w: &World) -> Result<(), pr_client::ClientError> {
    let request = ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: AccessProof::Password(PW.into()),
        export_password: Some("export password 1".into()),
    };
    let r = w.victim.client.transfer().export(request).await;
    r.map(drop)
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Then {
    Nothing,
    Export,
    ChangePassword,
    Remove,
}

async fn run(then: Then, rotate: bool, locked: bool) -> Vec<String> {
    let mut log = Vec::new();
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    // Something only this device has.
    if locked {
        w.victim.client.lock().await.unwrap();
    }
    if rotate {
        r.rotate_under_its_own_password().await;
        if !locked {
            w.victim.sync().await.expect("follows");
        }
    }
    r.anchor(PW, &SymmetricKey::generate().unwrap()).await;
    if !locked {
        log.push(format!("sync {:?}", w.victim.sync().await));
        w.victim.client.vault().create(login("New")).await.unwrap();
        log.push(format!(
            "doubt {}",
            w.victim
                .client
                .password_changed_by()
                .await
                .unwrap()
                .is_some()
        ));
    }
    let mut now = PW;
    match then {
        Then::Nothing => {}
        Then::Export => log.push(format!("export {:?}", export(&w).await)),
        Then::ChangePassword => {
            let a = w.victim.client.account();
            let c = a
                .change_password(PW.into(), "a brand new password".into())
                .await;
            if c.is_ok() {
                now = "a brand new password";
            }
            log.push(format!("change {c:?}"));
        }
        Then::Remove => {
            let t = throw_out(&w, &r, WasUnlocked::Yes).await;
            log.push(format!("remove {:?}", t.map(drop)));
        }
    }
    let mut opened = false;
    for (n, pw) in [now, now, PW].into_iter().enumerate() {
        w.victim.restart();
        w.victim.load().await.unwrap();
        let u = w.victim.client.unlock_with_password(pw.into()).await;
        log.push(format!(
            "start {n} unlock {:?}",
            u.as_ref().map(|s| s.trust)
        ));
        if u.is_ok() {
            opened = true;
            log.push(format!("names {:?}", names(&w.victim).await));
        }
    }
    // The same without the server.
    w.attack("signature-missing");
    w.victim.restart();
    log.push(format!(
        "offline load {:?}",
        w.victim.load().await.map(drop)
    ));
    let u = w.victim.client.unlock_with_password(PW.into()).await;
    log.push(format!("offline unlock {:?}", u.map(|s| s.trust)));
    println!(
        "== {then:?} rotate={rotate} locked={locked}\n   {}",
        log.join("\n   ")
    );
    if opened { Vec::new() } else { log }
}

async fn all(then: Then) {
    let mut bad = Vec::new();
    for rotate in [false, true] {
        for locked in [false, true] {
            if locked && then != Then::Nothing {
                continue;
            }
            let log = run(then, rotate, locked).await;
            if !log.is_empty() {
                bad.push((rotate, locked, log.last().cloned()));
            }
        }
    }
    assert!(bad.is_empty(), "{then:?}: locked out: {bad:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn crit5_right_password_false_urk() {
    all(Then::Nothing).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn crit5_right_password_false_urk_then_export() {
    all(Then::Export).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn crit5_right_password_false_urk_then_new_password() {
    all(Then::ChangePassword).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn crit5_right_password_false_urk_then_removal() {
    all(Then::Remove).await;
}
