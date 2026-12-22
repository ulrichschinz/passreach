// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Attacks on the pairing mailbox (`spec/protocol.md` §9.1). The pairing
//! secret goes from device to device and never to the server.

use core::time::Duration;

use pr_account::Composite;
use pr_client::{
    AccessProof, Client, ClientError, ClientResult, PairingOffer, PairingSession, SecretString,
    UntrustedReason,
};
use pr_evil_server::attacks;
use pr_format::{
    BootstrapResponse, DeviceCert, PairingConfirm, PairingHello, SignedChainEntry, VaultHead, Wire,
};
use pr_vault::BuiltCommit;

use crate::rogue::{NOW, Rogue};
use crate::world::{Device, PW, Refusal, World, ends, info};

pub async fn offer(w: &World) -> PairingOffer {
    w.victim.client.devices().start_pairing().await.unwrap()
}

pub async fn answer(d: &Device, link: SecretString) -> PairingSession {
    d.client
        .onboarding()
        .pair_as_new_device(link, info("phone"))
        .await
        .unwrap()
}

/// Both people say "yes"; returns the existing and the new device's result.
/// The client's wait blocks its thread, so each side gets its own.
pub async fn both_confirm(
    w: &World,
    d: &Device,
    o: PairingOffer,
    s: PairingSession,
) -> (ClientResult<()>, ClientResult<()>) {
    let (old, new) = (w.victim.client.clone(), d.client.clone());
    let new = tokio::spawn(async move {
        let onboarding = new.onboarding();
        let r = ends("new device", onboarding.confirm_pairing(s.id, true));
        r.await.map(drop)
    });
    let old = tokio::spawn(async move {
        let proof = AccessProof::Password(PW.into());
        let devices = old.devices();
        let r = ends(
            "existing device",
            devices.confirm_pairing(o.id, true, proof),
        );
        r.await.map(drop)
    });
    (old.await.unwrap(), new.await.unwrap())
}

async fn device_count(w: &World) -> usize {
    w.chain().await.devices().count()
}

/// The honest run, so that the refusals below mean something.
#[tokio::test(flavor = "multi_thread")]
async fn honest_pairing_works_through_the_attack_server() {
    let w = World::new().await;
    let o = offer(&w).await;
    let d = Device::new();
    let s = answer(&d, o.link.clone()).await;
    let status = w.victim.client.devices().pairing_status(o.id.clone());
    let peer = status.await.unwrap().peer.unwrap();
    assert_eq!(peer.safety_number, s.safety_number);
    let (old, new) = both_confirm(&w, &d, o, s).await;
    old.unwrap();
    new.unwrap();
    assert_eq!(d.items().await, w.victim.items().await);
}

/// The server puts its own key into the new device's hello.
#[tokio::test(flavor = "multi_thread")]
async fn hello_with_an_exchanged_key() {
    let w = World::new().await;
    let o = offer(&w).await;
    let d = Device::new();
    answer(&d, o.link.clone()).await;
    w.attack("pairing-hello-keys");
    let devices = w.victim.client.devices();
    Refusal::Pairing.check(devices.pairing_status(o.id.clone()).await);
    assert!(w.evil.fired() > 0);
    // The pairing is over, also for an honest mailbox.
    w.evil.honest();
    let proof = AccessProof::Password(PW.into());
    let r = ends("pairing", devices.confirm_pairing(o.id, true, proof));
    assert!(r.await.is_err());
    assert_eq!(device_count(&w).await, 1);
}

/// The new device's user said "no"; the server reports "yes".
#[tokio::test(flavor = "multi_thread")]
async fn rejection_turned_into_consent() {
    let w = World::new().await;
    let o = offer(&w).await;
    let d = Device::new();
    let s = answer(&d, o.link.clone()).await;
    let r = d.client.onboarding().confirm_pairing(s.id, false).await;
    Refusal::Pairing.check(r);
    w.attack("pairing-confirm-flipped");
    let proof = AccessProof::Password(PW.into());
    let devices = w.victim.client.devices();
    let r = ends("pairing", devices.confirm_pairing(o.id, true, proof));
    Refusal::Pairing.check(r.await);
    assert!(w.evil.fired() > 0);
    assert_eq!(device_count(&w).await, 1);
    // Nothing was handed over.
    let seen = w.seen_since(0);
    assert!(!seen.iter().any(|s| s.ends_with("/payload")), "{seen:?}");
}

/// The server answers the waiting new device with keys of its own: the
/// device must not open a vault the server can read.
#[tokio::test(flavor = "multi_thread")]
async fn forged_handover() {
    let w = World::new().await;
    // Genesis and account id are known to the server.
    let o = offer(&w).await;
    let d = Device::new();
    let s = answer(&d, o.link.clone()).await;
    w.attack("pairing-handover-forged");
    let onboarding = d.client.onboarding();
    let r = ends("pairing", onboarding.confirm_pairing(s.id, true));
    Refusal::Pairing.check(r.await);
    assert!(w.evil.fired() > 0);
    assert!(!d.is_unlocked());
}

/// The genuine hand-over with another sender.
#[tokio::test(flavor = "multi_thread")]
async fn altered_handover() {
    let w = World::new().await;
    let o = offer(&w).await;
    let d = Device::new();
    let s = answer(&d, o.link.clone()).await;
    w.attack("pairing-handover-altered");
    let (_, new) = both_confirm(&w, &d, o, s).await;
    Refusal::Pairing.check(new);
    assert!(w.evil.fired() > 0);
    assert!(!d.is_unlocked());
}

/// The refusal of a state older than the hand-over names: `Rollback`, which
/// no other check of the pairing reports.
#[track_caller]
fn is_rollback(r: &ClientResult<()>) {
    let reason = UntrustedReason::Rollback;
    assert_eq!(r, &Err(ClientError::ServerUntrusted { reason }));
}

/// The server shows only the first commit of the personal vault, as if it
/// were the head.
pub fn serve_an_old_vault(w: &World) {
    w.evil.attack(attacks::on_commits(|req, p, _| {
        if attacks::after_param(req).is_some() || p.commits.len() < 2 {
            return None;
        }
        p.commits.truncate(1);
        p.records.clear();
        p.head = VaultHead {
            counter: 0,
            commit_hash: pr_crypto::h(p.commits[0].hash_input()),
        };
        Some(())
    }));
}

/// `spec/protocol.md` §9.1 step 5: the vaults are at least as new as the
/// heads in the hand-over. (That the device then keeps nothing open is in
/// `known_failures`.)
#[tokio::test(flavor = "multi_thread")]
async fn old_vault_shown_to_the_new_device() {
    let w = World::new().await;
    let o = offer(&w).await;
    let d = Device::new();
    let s = answer(&d, o.link.clone()).await;
    serve_an_old_vault(&w);
    let (_, new) = both_confirm(&w, &d, o, s).await;
    assert!(w.evil.fired() > 0);
    is_rollback(&new);
}

/// The server and a colluding device show the new device another branch of
/// the personal vault than the one the hand-over names: from the commit
/// `seen` on, which the existing device has, `branch` takes its place.
pub fn serve_a_forked_vault(w: &World, r: &Rogue, seen: &BuiltCommit, branch: &[&BuiltCommit]) {
    let vault = pr_sync::hex(&r.vault_id());
    let seen = seen.clone();
    let commits: Vec<_> = branch.iter().map(|b| b.commit.clone()).collect();
    let records: Vec<_> = branch.iter().flat_map(|b| b.records.clone()).collect();
    let head = branch.last().unwrap().head();
    w.evil.attack(attacks::on_commits(move |req, p, _| {
        if !req.path().contains(&vault) || p.commits.last()? != &seen.commit {
            return None;
        }
        p.commits.pop();
        p.records.retain(|x| !seen.records.contains(x));
        p.commits.extend(commits.iter().cloned());
        p.records.extend(records.iter().cloned());
        p.head = head.clone();
        Some(())
    }));
}

/// The entry with which the rogue adds the device of the last hello, on the
/// chain up to and including the rogue itself.
fn added_by_the_rogue(w: &World, r: &Rogue) -> Vec<SignedChainEntry> {
    let hello = w
        .evil
        .history()
        .iter()
        .rev()
        .find(|x| x.request.is("PUT", "/v1/pairing/", "/hello"))
        .map(|x| PairingHello::decode(&x.request.body).unwrap())
        .unwrap();
    let cert = DeviceCert {
        device_id: hello.device_id,
        sig_pub: hello.dk_sig_pub,
        kem_pub: hello.dk_kem_pub,
        name: hello.name,
        platform: hello.platform,
    };
    let signer = r.device.signer();
    let (entry, _) = pr_account::device_add(&r.chain, signer, cert, NOW, &Composite).unwrap();
    vec![entry]
}

/// The server and a colluding device show the new device a chain in which
/// it is a member, but which lacks `newer` entries the existing device has
/// seen: the hand-over names the head of the genuine chain.
async fn pairing_on_another_chain(newer: usize) {
    let w = World::new().await;
    let mut r = w.rogue().await;
    let mut chain = genuine_entries(&w).await;
    let old = r.chain.clone();
    for i in 0..newer {
        r.add_helper(&format!("helper {i}")).await;
    }
    r.chain = old;
    w.victim.sync().await.unwrap();
    let o = offer(&w).await;
    let d = Device::new();
    let s = answer(&d, o.link.clone()).await;
    chain.extend(added_by_the_rogue(&w, &r));
    w.evil.attack(attacks::on_bootstrap(move |b, _| {
        b.head_seq = chain.last()?.entry().seq;
        b.chain.clone_from(&chain);
        Some(())
    }));
    let (_, new) = both_confirm(&w, &d, o, s).await;
    assert!(w.evil.fired() > 0);
    is_rollback(&new);
    assert!(!d.is_unlocked());
}

async fn genuine_entries(w: &World) -> Vec<SignedChainEntry> {
    let account = *w.chain().await.account_id();
    let api = w.genuine_api().await;
    let b: BootstrapResponse = api.bootstrap(&account, None).await.unwrap();
    b.chain
}

/// The chain shown ends before the head of the hand-over.
#[tokio::test(flavor = "multi_thread")]
async fn older_chain_shown_to_the_new_device() {
    pairing_on_another_chain(2).await;
}

/// The chain shown has another entry at the head of the hand-over.
#[tokio::test(flavor = "multi_thread")]
async fn forked_chain_shown_to_the_new_device() {
    pairing_on_another_chain(1).await;
}

/// ADR 0124: someone stored another decision before the new device's. The
/// new device gets `AlreadySet` from the genuine server, aborts and does not
/// wait for a hand-over; the existing device refuses the foreign decision.
#[tokio::test(flavor = "multi_thread")]
async fn foreign_decision_in_the_mailbox() {
    let w = World::new().await;
    let o = offer(&w).await;
    let d = Device::new();
    let s = answer(&d, o.link.clone()).await;
    let foreign = PairingConfirm {
        accept: true,
        mac: [7; 64],
    };
    let api = w.genuine_api().await;
    let mailbox = o.id.to_bytes();
    api.pairing_confirm(&mailbox, &foreign).await.unwrap();
    let from = w.evil.history().len();
    let confirm = d.client.onboarding().confirm_pairing(s.id, true);
    let r = tokio::time::timeout(Duration::from_secs(20), confirm).await;
    Refusal::Answered.check(r.expect("it waits for a hand-over"));
    let seen = w.seen_since(from);
    assert_eq!(seen.len(), 1, "it went on after the refusal: {seen:?}");
    assert!(!d.is_unlocked());

    let proof = AccessProof::Password(PW.into());
    let devices = w.victim.client.devices();
    let r = ends("pairing", devices.confirm_pairing(o.id, true, proof));
    Refusal::Pairing.check(r.await);
    let seen = w.seen_since(from);
    assert!(!seen.iter().any(|s| s.ends_with("/payload")), "{seen:?}");
    assert_eq!(device_count(&w).await, 1);
}

/// Another device answered the link first: the honest one gets `AlreadySet`
/// for its hello.
#[tokio::test(flavor = "multi_thread")]
async fn foreign_hello_in_the_mailbox() {
    let w = World::new().await;
    let o = offer(&w).await;
    answer(&Device::new(), o.link.clone()).await;
    let d = Device::new();
    let onboarding = d.client.onboarding();
    let r = onboarding.pair_as_new_device(o.link, info("phone")).await;
    Refusal::Answered.check(r);
    assert!(!d.is_unlocked());
}
