// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Attacks on the account chain.

use pr_account::{DeviceKeys, EntrySigner, sign_entry};
use pr_client::ClientError;
use pr_evil_server::attacks;
use pr_format::{ChainHead, ChainPayload, SignedChainEntry};

use crate::rogue::NOW;
use crate::world::{Refusal, World, cases};

fn head_of(e: &SignedChainEntry) -> ChainHead {
    ChainHead {
        seq: e.entry().seq,
        entry_hash: pr_crypto::h(e.hash_input()),
    }
}

async fn refused_at_sync(name: &str, want: Refusal) {
    let w = World::new().await;
    w.rogue().await.be_busy().await;
    w.attack(name);
    w.sync_is_refused(want).await;
}

async fn refused_at_login(name: &str, want: Refusal) {
    let mut w = World::new().await;
    w.rogue().await.be_busy().await;
    w.attack(name);
    let (new, r) = w.kit_login().await;
    want.check(r);
    assert!(w.evil.fired() > 0);
    assert!(!new.is_unlocked());
    w.victim.restart();
    want.check(w.victim.load().await);
    assert!(!w.victim.is_unlocked());
}

cases! { refused_at_sync;
    entry_forged: "chain-entry-forged" => Refusal::Untrusted;
    entry_dropped: "chain-entry-dropped" => Refusal::Untrusted;
    entries_withheld: "chain-withheld" => Refusal::Untrusted;
    entries_reordered: "chain-reordered" => Refusal::Malformed;
    head_forged: "chain-head-forged" => Refusal::Untrusted;
    old_head: "chain-rollback" => Refusal::Untrusted;
}

cases! { refused_at_login;
    entry_forged_in_bootstrap: "bootstrap-entry-forged" => Refusal::Untrusted;
    entry_dropped_in_bootstrap: "bootstrap-entry-dropped" => Refusal::Malformed;
    entries_withheld_in_bootstrap: "bootstrap-withheld" => Refusal::Untrusted;
}

/// The server refuses the enrolment of a new device and keeps nothing.
#[tokio::test(flavor = "multi_thread")]
async fn enrolment_refused_with_a_conflict() {
    let w = World::new().await;
    w.attack("append-refused");
    let (new, r) = w.kit_login().await;
    assert!(w.evil.fired() > 0);
    assert!(
        matches!(&r, Err(ClientError::Server { code }) if code == "ChainConflict")
            || matches!(r, Err(ClientError::ServerUntrusted { .. })),
        "{r:?}"
    );
    assert!(!new.is_unlocked());
    assert_eq!(w.chain().await.devices().count(), 1);
}

/// The server stores the enrolment and denies it, or says nothing. The
/// client must not enrol a second device (`spec/api.md` §1.9). That it
/// should also find its entry and go on is in `known_failures`.
async fn no_second_device(name: &str) {
    let w = World::new().await;
    w.attack(name);
    let (new, r) = w.kit_login().await;
    assert!(w.evil.fired() > 0);
    assert_eq!(new.is_unlocked(), r.is_ok(), "{r:?}");
    assert_eq!(w.chain().await.devices().count(), 2, "{r:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn enrolment_stored_but_denied() {
    no_second_device("append-conflict").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn enrolment_stored_but_unanswered() {
    no_second_device("append-unanswered").await;
}

/// A restarted device remembers its chain head: an older bootstrap, valid in
/// itself, is a rollback.
#[tokio::test(flavor = "multi_thread")]
async fn old_bootstrap_after_a_restart() {
    let mut w = World::new().await;
    w.rogue().await;
    w.victim.restart();
    w.attack("chain-rollback");
    Refusal::Untrusted.check(w.victim.load().await);
    assert!(w.evil.fired() > 0);
    assert!(!w.victim.is_unlocked());
}

/// Serves `entries` as everything new after the victim's head.
fn serve(w: &World, entries: Vec<SignedChainEntry>) {
    w.evil.attack(attacks::on_chain(move |_, c, _| {
        c.head = head_of(entries.last()?);
        c.entries.clone_from(&entries);
        Some(())
    }));
}

/// The server signs a device of its own into the chain. It holds no key of
/// the account.
#[tokio::test(flavor = "multi_thread")]
async fn foreign_device_signed_by_itself() {
    let w = World::new().await;
    let chain = w.chain().await;
    let own = DeviceKeys::generate().unwrap();
    let cert = Box::new(own.cert("server", "cli").unwrap());
    let own_key: &dyn EntrySigner = &own.sig;

    // Named as its own signer, as the genuine device, and as an enrolment
    // with the kit (which the identity key must sign).
    let genuine = chain.active_devices()[0];
    for (payload, signer) in [
        (ChainPayload::DeviceAdd(cert.clone()), Some(own.device_id)),
        (ChainPayload::DeviceAdd(cert.clone()), Some(genuine)),
        (ChainPayload::DeviceAddRecovery(cert), None),
    ] {
        let entry = sign_entry(chain.next_entry(payload, signer, NOW), &[own_key]).unwrap();
        serve(&w, vec![entry]);
        w.sync_is_refused(Refusal::Untrusted).await;
    }
    let devices = pr_client::Client::devices(&*w.victim.client);
    assert_eq!(devices.list().await.unwrap().len(), 1);
}

/// Two entries at the same position, both validly signed by a colluding
/// device: the victim saw the first, the server now shows the second.
#[tokio::test(flavor = "multi_thread")]
async fn fork_of_the_chain() {
    let w = World::new().await;
    let mut rogue = w.rogue().await;
    let (other, other_chain) = rogue.helper(&rogue.chain, "other branch");
    let (next, _) = rogue.helper(&other_chain, "on the other branch");
    rogue.add_helper("seen by the victim").await;
    w.victim.sync().await.unwrap();

    // The branch goes on after the victim's head.
    serve(&w, vec![next.clone()]);
    w.sync_is_refused(Refusal::Untrusted).await;
    // The branch from the fork on.
    serve(&w, vec![other.clone(), next]);
    w.sync_is_refused(Refusal::Untrusted).await;
    // Only the head differs.
    w.evil.attack(attacks::on_chain(move |_, c, _| {
        c.entries.clear();
        c.head = head_of(&other);
        Some(())
    }));
    w.sync_is_refused(Refusal::Untrusted).await;
}

/// A revoked device signs another device into the chain.
#[tokio::test(flavor = "multi_thread")]
async fn entry_by_a_revoked_device() {
    let w = World::new().await;
    let rogue = w.rogue().await;
    let old_chain = rogue.chain.clone();
    crate::commits::revoke(&w, &rogue).await;
    let chain = w.chain().await;
    let helper = DeviceKeys::generate().unwrap();
    let cert = Box::new(helper.cert("helper", "cli").unwrap());
    let signer = Some(rogue.device.device_id);
    let entry = chain.next_entry(ChainPayload::DeviceAdd(cert), signer, NOW);
    serve(&w, vec![sign_entry(entry, &[&rogue.device.sig]).unwrap()]);
    w.sync_is_refused(Refusal::Untrusted).await;
    // Or on the chain before its revocation.
    let (entry, _) = rogue.helper(&old_chain, "helper");
    serve(&w, vec![entry]);
    w.sync_is_refused(Refusal::Untrusted).await;
}
