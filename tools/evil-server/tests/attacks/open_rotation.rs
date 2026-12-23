// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device is removed while a rotation is open that keeps it
//! (`spec/protocol.md` §5.6, ADR 0803 no. 3): afterwards it has none of the
//! keys that count, whoever began that rotation.

use pr_account::VaultRoots;
use pr_client::{Client, WasUnlocked};
use pr_vault::Keyring;

use crate::commits::throw_out;
use crate::rogue::Rogue;
use crate::vault_keys::{begin, end, names, new_kit, proof, restart, settings};
use crate::world::{Device, PW, World, login};

/// The victim changes the keys for exactly the devices the list shows.
async fn rotate(d: &Device) -> Result<(), pr_client::ClientError> {
    let stay = d.client.devices().stay_preview(None).await?.suggested();
    d.client
        .account()
        .rotate_keys(stay, proof())
        .await
        .map(drop)
}

/// The roots the removed device got with its own grant.
async fn roots_by_grant(r: &Rogue, w: &World) -> VaultRoots {
    let chain = w.chain().await;
    let boot = r.api.bootstrap(chain.account_id(), None).await.unwrap();
    let grant = r.api.grants().await.unwrap().grant.unwrap();
    let id = r.device.device_id;
    let kem = &r.device.kem;
    pr_account::accept_rekey_grant(&chain, &id, kem, 0, &grant, &boot.key_envelope)
        .unwrap()
        .roots
}

/// The names of the records of the personal vault at the genuine server that
/// open with `roots`.
async fn readable_with(w: &World, roots: &VaultRoots) -> Vec<String> {
    let now = w.rogue().await;
    let vault = *now.personal.state().vault_id();
    let mut ring = Keyring::new();
    for (e, root) in roots.iter() {
        ring.insert(e, pr_account::vault_key(root, &vault).unwrap());
    }
    let mut out: Vec<String> = now
        .personal
        .items()
        .values()
        .filter_map(|i| pr_vault::open_record(&ring, i.record()).ok())
        .filter_map(|c| c.body().map(|b| b.name.expose().to_owned()))
        .collect();
    out.sort();
    out
}

/// "Revoke only", then new keys: the rotation that was open keeps the device,
/// so it is replaced, not resumed.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_only_and_then_new_keys_over_an_open_rotation() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    begin(&mut w).await;
    let stolen = roots_by_grant(&r, &w).await;
    assert!(!w.victim.client.open_rotation_is_outdated());
    throw_out(&w, &r, WasUnlocked::No).await.expect("revoked");
    assert!(w.victim.client.open_rotation_is_outdated());
    rotate(&w.victim).await.expect("reported as done");
    new_kit(&mut w).await;
    end(&w).await;
    let vault = w.victim.client.vault();
    vault.create(login("After")).await.unwrap();
    w.victim.sync().await.unwrap();
    let read = readable_with(&w, &stolen).await;
    assert_eq!(read, Vec::<String>::new(), "the revoked device reads it");
}

/// The same with a rotation the hostile device began itself: it chose every
/// key, also the one for the kit login.
#[tokio::test(flavor = "multi_thread")]
async fn revoked_only_and_then_new_keys_over_its_own_rotation() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    let p = r.prepared(PW, &r.secrets.roots);
    r.api.rekey(&p.request).await.unwrap();
    w.victim.sync().await.unwrap();
    throw_out(&w, &r, WasUnlocked::No).await.expect("revoked");
    rotate(&w.victim).await.expect("reported as done");
    new_kit(&mut w).await;
    end(&w).await;
    let vault = w.victim.client.vault();
    vault.create(login("After")).await.unwrap();
    w.victim.sync().await.unwrap();

    // It signs in with what it has made itself and enrols a new device.
    let chain = w.chain().await;
    let api = w.genuine_api().await;
    let id = *chain.account_id();
    let back = api.login_emergency_kit(&id, p.k_auth.as_bytes()).await;
    assert!(back.is_err(), "the removed device signs in again");
}

/// New keys in one step with the removal.
#[tokio::test(flavor = "multi_thread")]
async fn removed_with_new_keys_over_an_open_rotation() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    begin(&mut w).await;
    let stolen = roots_by_grant(&r, &w).await;
    throw_out(&w, &r, WasUnlocked::Yes).await.expect("removed");
    new_kit(&mut w).await;
    end(&w).await;
    let read = readable_with(&w, &stolen).await;
    assert_eq!(read, Vec::<String>::new());
}

/// The hostile device begins one rotation after the other and hands no
/// earlier root on: the removal still goes through.
#[tokio::test(flavor = "multi_thread")]
async fn removed_after_two_rotations_of_its_own() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    settings(&w, &mut r).await;
    for _ in 0..2 {
        let p = r.prepared(PW, &VaultRoots::default());
        r.api.rekey(&p.request).await.unwrap();
        w.victim.sync().await.unwrap();
        new_kit(&mut w).await;
        r.catch_up(&w).await;
    }
    let known = r.secrets.roots.clone();
    throw_out(&w, &r, WasUnlocked::Yes).await.expect("removed");
    new_kit(&mut w).await;
    end(&w).await;
    restart(&mut w.victim).await;
    assert_eq!(names(&w.victim).await, ["Bank", "Mail"]);
    assert_eq!(readable_with(&w, &known).await, Vec::<String>::new());
    let (new, joined) = w.kit_login().await;
    joined.unwrap();
    assert_eq!(names(&new).await, ["Bank", "Mail"]);
}
