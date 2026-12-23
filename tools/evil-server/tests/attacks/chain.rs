// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Attacks on the account chain.

use pr_account::{DeviceKeys, EntrySigner, sign_entry};
use pr_client::{Client, ClientError, UntrustedReason, WasUnlocked};
use pr_evil_server::{Reply, attacks};
use pr_format::{ChainHead, ChainListResponse, ChainPayload, SignedChainEntry, Wire};

use crate::rogue::{NOW, parse_kit};
use crate::world::{Refusal, World, cases, login};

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
    w.opens_its_own_copy(want).await;
}

cases! { refused_at_sync;
    // A page the client has already must not keep it busy for ever
    // (`spec/api.md` §1.8).
    entry_repeated: "chain-loop" => Refusal::Untrusted;
    entry_forged: "chain-entry-forged" => Refusal::Untrusted;
    entry_dropped: "chain-entry-dropped" => Refusal::Untrusted;
    entries_withheld: "chain-withheld" => Refusal::Untrusted;
    entries_reordered: "chain-reordered" => Refusal::Malformed;
    head_forged: "chain-head-forged" => Refusal::Untrusted;
    old_head: "chain-rollback" => Refusal::Behind;
}

cases! { refused_at_login;
    entry_forged_in_bootstrap: "bootstrap-entry-forged" => Refusal::Untrusted;
    entry_dropped_in_bootstrap: "bootstrap-entry-dropped" => Refusal::Malformed;
    entries_withheld_in_bootstrap: "bootstrap-withheld" => Refusal::Untrusted;
    entry_repeated_in_bootstrap: "bootstrap-loop" => Refusal::Untrusted;
}

/// The recovery login reads the same pages.
#[tokio::test(flavor = "multi_thread")]
async fn entry_repeated_at_the_recovery_login() {
    let w = World::new().await;
    let code = w.recovery_code().await;
    w.attack("bootstrap-loop");
    let (new, r) = w.recovery_login(code).await;
    Refusal::Untrusted.check(r);
    // One page from the genesis and one repeated: no more is asked.
    assert_eq!(w.evil.fired(), 2);
    assert!(!new.is_unlocked());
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

/// The server stores the enrolment and denies it, or says nothing. The new
/// device finds its entry in the chain and goes on; it never enrols a second
/// one (`spec/api.md` §1.9).
async fn finds_its_enrolment(name: &str) {
    let w = World::new().await;
    let code = w.recovery_code().await;
    w.attack(name);
    let (new, r) = w.kit_login().await;
    r.expect("the device is in the chain");
    assert!(w.evil.fired() > 0);
    assert!(new.is_unlocked());
    assert_eq!(new.items().await.len(), 2);
    assert_eq!(w.chain().await.devices().count(), 2);

    // The recovery login enrols a device in the same way.
    w.attack(name);
    let (new, r) = w.recovery_login(code).await;
    r.expect("the device is in the chain");
    assert!(w.evil.fired() > 0);
    assert!(new.is_unlocked());
    assert_eq!(w.chain().await.devices().count(), 3);
}

#[tokio::test(flavor = "multi_thread")]
async fn enrolment_stored_but_denied() {
    finds_its_enrolment("append-conflict").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn enrolment_stored_but_unanswered() {
    finds_its_enrolment("append-unanswered").await;
}

/// The same for the entries of a device that is in already: what the server
/// stored is not reported as a failure, and is not sent twice.
#[tokio::test(flavor = "multi_thread")]
async fn own_entries_are_found_in_the_chain() {
    for name in ["append-conflict", "append-unanswered"] {
        let w = World::new().await;
        let old = w.recovery_code().await;
        w.rogue().await;
        w.victim.sync().await.unwrap();
        w.attack(name);
        let devices = w.victim.client.devices();
        devices.rename_this_device("renamed").await.expect(name);
        assert!(w.evil.fired() > 0);
        let list = devices.list().await.unwrap();
        assert!(list.iter().any(|d| d.this_device && d.name == "renamed"));
        let account = w.victim.client.account();
        let proof = pr_client::AccessProof::Password(crate::world::PW.into());
        account.remove_recovery_code(proof).await.expect(name);
        assert!(w.chain().await.recovery_envelope_hash().is_none());
        w.evil.honest();
        w.victim.sync().await.unwrap();
        // The removed code no longer opens anything.
        let (_, r) = w.recovery_login(old).await;
        assert_eq!(r, Err(ClientError::BadCredentials));
    }
}

/// A restarted device remembers its chain: an older bootstrap, valid in
/// itself, is a server that is behind (§6.9) and replaces nothing.
#[tokio::test(flavor = "multi_thread")]
async fn old_bootstrap_after_a_restart() {
    let mut w = World::new().await;
    w.rogue().await;
    w.attack("chain-rollback");
    w.opens_its_own_copy(Refusal::Behind).await;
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

/// The server tells a removed device of its removal, but still gives it the
/// chain. The device missed the last commit, so it cannot tell whether the
/// others have all it holds: it does not go on with that chain, stays
/// readable and says that it was removed (ADR 0799).
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_that_still_gets_the_chain() {
    let w = World::new().await;
    let (b, joined) = w.kit_login().await;
    joined.unwrap();
    b.sync().await.unwrap();
    let mine = b.items().await;
    let a = &w.victim;
    a.sync().await.unwrap();
    a.client.vault().create(login("later")).await.unwrap();
    a.sync().await.unwrap();
    let list = a.client.devices().list().await.unwrap();
    let id = list.into_iter().find(|d| d.name == "new").unwrap().id;
    crate::commits::remove(&w, id, WasUnlocked::No)
        .await
        .unwrap();

    let (_, boot) = w.bootstrap(&parse_kit(w.kit.expose())).await;
    let entries = boot.chain;
    w.evil.attack(attacks::before(move |req, _| {
        if !req.is("GET", "/v1/account/chain", "") {
            return None;
        }
        let after = attacks::after_param(req)?;
        let rest = entries.iter().filter(|e| e.entry().seq > after);
        let c = ChainListResponse {
            entries: rest.cloned().collect(),
            head: head_of(entries.last()?),
        };
        Some(Reply::new(200, c.encode().ok()?))
    }));
    let reason = UntrustedReason::DeviceRemoved;
    let removed = ClientError::ServerUntrusted { reason };
    assert_eq!(b.sync().await.err(), Some(removed));
    assert!(w.evil.fired() > 0);
    assert_eq!(b.items().await, mine);
}
