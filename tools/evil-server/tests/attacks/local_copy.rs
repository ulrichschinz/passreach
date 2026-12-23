// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What stays on the device under an attack: the local copy opens, nothing
//! of a refused answer is kept, and the user gets the right reason.

use core::time::Duration;

use pr_client::{Client, ClientError, UntrustedReason};
use pr_evil_server::{Reply, attacks};

use crate::pairing::{answer, both_confirm, offer, serve_a_forked_vault, serve_an_old_vault};
use crate::rogue::NOW;
use crate::world::{Device, Refusal, World};

/// The reasons the user sees are the sub-codes of `spec/errors.md` §2.
#[tokio::test(flavor = "multi_thread")]
async fn the_reason_names_the_attack() {
    let w = World::new().await;
    w.rogue().await.be_busy().await;
    let mut wrong = Vec::new();
    for (attack, want) in [
        ("chain-entry-forged", UntrustedReason::ChainSignature),
        ("chain-entry-dropped", UntrustedReason::ChainGap),
        ("chain-withheld", UntrustedReason::ChainGap),
        ("commit-dropped", UntrustedReason::CommitGap),
        ("commit-withheld", UntrustedReason::CommitGap),
        ("commit-head-forged", UntrustedReason::CommitFork),
        ("commit-behind-other-hash", UntrustedReason::Rollback),
        ("record-old-revision", UntrustedReason::RecordHashMismatch),
    ] {
        w.attack(attack);
        match w.victim.sync().await {
            Err(ClientError::ServerUntrusted { reason }) if reason == want => {}
            r => wrong.push((attack, want, r)),
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `spec/errors.md` §2: under `ServerUntrusted` the local state stays
/// usable. A device that starts or unlocks while the server misbehaves
/// must still open what it has.
#[tokio::test(flavor = "multi_thread")]
async fn the_local_vault_opens_under_attack() {
    for attack in ["commit-behind-other-hash", "chain-rollback"] {
        let mut w = World::new().await;
        w.rogue().await;
        w.victim.restart();
        w.attack(attack);
        let load = w.victim.load().await;
        let unlock = w.victim.unlock().await;
        assert!(w.evil.fired() > 0);
        assert!(w.victim.is_unlocked(), "{attack}: {load:?}, {unlock:?}");
        assert_eq!(w.victim.items().await.len(), 2);
    }
}

/// Nothing of a refused bootstrap may be kept.
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_bootstrap_is_not_stored() {
    let mut w = World::new().await;
    w.rogue().await;
    let offline = || {
        attacks::before(|_, _| {
            let mut r = Reply::new(200, Vec::new());
            r.hang_up = true;
            Some(r)
        })
    };
    // Offline works before the attack ...
    w.victim.restart();
    w.victim.load().await.unwrap();
    w.victim.unlock().await.unwrap();
    w.victim.restart();
    w.evil.attack(offline());
    w.victim.load().await.expect("offline start");
    w.victim.unlock().await.expect("offline unlock");
    // ... and after it.
    w.victim.restart();
    w.attack("chain-rollback");
    w.victim.load().await.expect("starts from its own copy");
    assert!(w.evil.fired() > 0);
    w.victim.restart();
    w.evil.attack(offline());
    w.victim
        .load()
        .await
        .expect("offline start after the attack");
    w.victim
        .unlock()
        .await
        .expect("offline unlock after the attack");
}

/// `spec/protocol.md` §9.1 step 5: the vaults are at least as new as the
/// heads in the hand-over. The new device notices the old vault
/// (`pairing::old_vault_shown_to_the_new_device`) and keeps nothing open.
#[tokio::test(flavor = "multi_thread")]
async fn pairing_with_an_old_vault_leaves_nothing_open() {
    let w = World::new().await;
    let o = offer(&w).await;
    let d = Device::new();
    let s = answer(&d, o.link.clone()).await;
    serve_an_old_vault(&w);
    let (_, new) = both_confirm(&w, &d, o, s).await;
    Refusal::Untrusted.check(new);
    assert!(w.evil.fired() > 0);
    assert!(!d.is_unlocked(), "unlocked with {:?}", d.items().await);
}

/// The same step for a fork: at the counter the hand-over names, the vault
/// must have the commit it names, whether another branch ends at this counter
/// or goes on after it. The refusal must also leave nothing open, as in the test above.
#[tokio::test(flavor = "multi_thread")]
async fn forked_vault_shown_to_the_new_device() {
    let mut wrong = Vec::new();
    for grown in [false, true] {
        let w = World::new().await;
        let r = w.rogue().await;
        let seen = r.build(vec![r.record([1; 16], 1, "Bank", None)]);
        let other = r.build(vec![r.record([2; 16], 1, "Mail", None)]);
        let next = vec![r.record([3; 16], 1, "Mail", None)];
        let next = r.build_on(&other.state, next, NOW);
        r.push(&seen).await;
        w.victim.sync().await.unwrap();
        let o = offer(&w).await;
        let d = Device::new();
        let s = answer(&d, o.link.clone()).await;
        let branch = [&other, &next];
        serve_a_forked_vault(&w, &r, &seen, &branch[..if grown { 2 } else { 1 }]);
        let (_, new) = both_confirm(&w, &d, o, s).await;
        assert!(w.evil.fired() > 0);
        if !matches!(new, Err(ClientError::ServerUntrusted { .. })) || d.is_unlocked() {
            wrong.push((grown, new, d.is_unlocked(), d.client.status().trust));
        }
    }
    assert!(
        wrong.is_empty(),
        "grown, result, unlocked, trust: {wrong:#?}"
    );
}

/// An answer that never ends must not hold the client for ever.
#[tokio::test(flavor = "multi_thread")]
async fn a_stalled_answer_times_out() {
    let w = World::new().await;
    w.evil.attack(attacks::after(|_, r, _| {
        let mut r = r.clone();
        r.stall = true;
        Some(r)
    }));
    let r = tokio::time::timeout(Duration::from_secs(45), w.victim.sync()).await;
    assert!(r.expect("still waiting after 45 s").is_err());
}
