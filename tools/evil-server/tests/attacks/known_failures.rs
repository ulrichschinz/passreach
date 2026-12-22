// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Bugs in product code that the attack tests found. Each test states the
//! right behaviour, fails today, and is ignored until the bug is fixed:
//! `just attack-known-failures` runs them.

use core::time::Duration;

use pr_client::{Client, ClientError, ClientResult, TrustState, UntrustedReason};
use pr_evil_server::{Reply, attacks};

use crate::pairing::{answer, both_confirm, offer, serve_a_forked_vault, serve_an_old_vault};
use crate::rogue::NOW;
use crate::world::{Device, Refusal, World};

/// The reasons the user sees are the sub-codes of `spec/errors.md` §2.
/// Today `sync_err` maps every one to `CommitSignature`.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: every ServerUntrusted is reported as CommitSignature"]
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

/// `spec/errors.md` §2: `EnvelopeNotAnchored` is treated as
/// `ServerUntrusted`, not as an internal error of the client.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: an exchanged envelope is reported as Internal"]
async fn an_exchanged_envelope_is_the_servers_fault() {
    let w = World::new().await;
    for attack in ["kdf-lowered", "pw-envelope-altered", "key-envelope-altered"] {
        w.attack(attack);
        Refusal::Untrusted.check(w.kit_login().await.1);
    }
}

/// The same for the recovery envelope: the code is right, the server is not.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: an exchanged recovery envelope is blamed on the recovery code"]
async fn an_exchanged_recovery_envelope_is_the_servers_fault() {
    let w = World::new().await;
    let code = w.recovery_code().await;
    w.attack("recovery-envelope-altered");
    let (_, r) = w.recovery_login(code).await;
    Refusal::Untrusted.check(r);
}

/// `spec/errors.md` §2: `ServerIdentityMismatch` is a state to show.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: status and sync state stay OK after an identity mismatch"]
async fn an_identity_mismatch_shows_in_the_status() {
    let w = World::new().await;
    w.attack("signature-other-key");
    Refusal::Identity.check(w.victim.sync().await);
    let state = w.victim.client.sync().state().await.unwrap();
    assert_eq!(state.status.trust, TrustState::ServerIdentityMismatch);
    assert!(!state.server_identity_ok);
}

/// `spec/errors.md` §2: under `ServerUntrusted` the local state stays
/// usable. A device that starts or unlocks while the server misbehaves
/// must still open what it has.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: a misbehaving server locks the user out of the local vault"]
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

/// Nothing of a refused bootstrap may be kept. `load` stores the pages
/// before it compares the chain with the remembered head.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: a refused bootstrap replaces the stored one, offline start is broken"]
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
    Refusal::Untrusted.check(w.victim.load().await);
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
/// (`pairing::old_vault_shown_to_the_new_device`), but stays unlocked on it.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: after a refused pairing the new device is unlocked on the old vault"]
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
/// must have the commit it names. The new device compares only the counter,
/// so that it is paired on another branch than the existing device, whether
/// that branch ends at this counter or goes on after it.
/// The refusal must also leave nothing open, as in the test above.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: pairing ignores the commit_hash of the vault heads in the hand-over"]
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

/// A server that repeats an entry the client has must not keep it busy
/// for ever (`spec/api.md` §1.8).
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: refresh_chain loops on a page without progress"]
async fn a_repeated_chain_page_ends_the_sync() {
    let w = World::new().await;
    w.rogue().await;
    w.attack("chain-loop");
    let r = tokio::time::timeout(Duration::from_secs(10), w.victim.sync()).await;
    let n = w.evil.fired();
    Refusal::Untrusted.check(r.unwrap_or_else(|_| panic!("still syncing after {n} requests")));
}

/// `r` must be a refusal within ten seconds.
async fn ends_untrusted<T: core::fmt::Debug>(w: &World, r: impl Future<Output = ClientResult<T>>) {
    let r = tokio::time::timeout(Duration::from_secs(10), r).await;
    let n = w.evil.fired();
    Refusal::Untrusted.check(r.unwrap_or_else(|_| panic!("still busy after {n} requests")));
    assert!(n > 0);
}

/// The same in the bootstrap: at the first login with the kit ...
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: the kit login loops on a bootstrap page without progress"]
async fn a_repeated_bootstrap_page_ends_the_kit_login() {
    let w = World::new().await;
    w.attack("bootstrap-loop");
    ends_untrusted(&w, async { w.kit_login().await.1 }).await;
}

/// ... at every start of an enrolled device ...
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: load loops on a bootstrap page without progress"]
async fn a_repeated_bootstrap_page_ends_the_start() {
    let mut w = World::new().await;
    w.victim.restart();
    w.attack("bootstrap-loop");
    ends_untrusted(&w, w.victim.load()).await;
}

/// ... and at the login with the recovery code.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: the recovery login loops on a bootstrap page without progress"]
async fn a_repeated_bootstrap_page_ends_the_recovery_login() {
    let w = World::new().await;
    let code = w.recovery_code().await;
    w.attack("bootstrap-loop");
    ends_untrusted(&w, async { w.recovery_login(code).await.1 }).await;
}

/// `spec/api.md` §1.9: after a lost or denied enrolment the client looks for
/// its own entry in the bootstrap and goes on with the device it has.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: a stored but denied enrolment leaves an orphaned device"]
async fn a_denied_enrolment_is_found_in_the_chain() {
    let mut wrong = Vec::new();
    for attack in ["append-conflict", "append-unanswered"] {
        let w = World::new().await;
        w.attack(attack);
        let (d, r) = w.kit_login().await;
        assert!(w.evil.fired() > 0);
        if r.is_err() || !d.is_unlocked() {
            wrong.push((attack, r));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// SCR-03: an unsigned error of the event stream is not the server's.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: unsigned errors of the event stream are believed"]
async fn an_unsigned_events_error_is_an_identity_mismatch() {
    let w = World::new().await;
    w.attack("events-error-unsigned");
    let r = w.victim.client.watch_once_impl().await;
    assert!(w.evil.fired() > 0);
    Refusal::Identity.check(r);
}

/// An answer far beyond every limit is not read to its end.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: the native transport buffers answers of any size"]
async fn an_endless_answer_is_cut_off() {
    const FLOOD: u64 = 256 * 1024 * 1024;
    let w = World::new().await;
    w.evil.attack(attacks::after(|_, r, _| {
        let mut r = r.clone();
        r.flood = FLOOD;
        Some(r)
    }));
    assert!(w.victim.sync().await.is_err());
    let taken = w.evil.flooded();
    assert!(taken < FLOOD / 2, "the client took {taken} bytes");
}

/// An answer that never ends must not hold the client for ever.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: the native transport has no time limit for the body"]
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

/// `spec/protocol.md` §6.4, `spec/errors.md` §2 `Damaged`: an unreadable
/// new revision marks the item, and its previous revision stays usable.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "known failure: an item with an unreadable new revision vanishes from the list"]
async fn a_damaged_item_stays_visible() {
    let w = World::new().await;
    let r = w.rogue().await;
    let wrong_key = pr_crypto::SymmetricKey::generate().unwrap();
    let (mail, _) = r.find("Mail");
    r.push(&r.build(vec![r.record(mail, 2, "Mail", Some(&wrong_key))]))
        .await;
    w.victim.sync().await.unwrap();
    let names: Vec<String> = w.victim.items().await.into_iter().map(|i| i.0).collect();
    assert_eq!(names, ["Bank", "Mail"]);
}
