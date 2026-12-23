// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Bugs in product code that the attack tests found. Each test states the
//! right behaviour, fails today, and is ignored until the bug is fixed:
//! `just attack-known-failures` runs them.

use core::time::Duration;

use pr_client::{Client, ClientResult, TrustState};
use pr_evil_server::attacks;

use crate::world::{Refusal, World};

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
#[ignore = "known failure: the sync state calls the identity right after a mismatch"]
async fn an_identity_mismatch_shows_in_the_status() {
    let w = World::new().await;
    w.attack("signature-other-key");
    Refusal::Identity.check(w.victim.sync().await);
    let state = w.victim.client.sync().state().await.unwrap();
    assert_eq!(state.status.trust, TrustState::ServerIdentityMismatch);
    assert!(!state.server_identity_ok);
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
    // It ends, and the device starts from its own copy (ADR 0726).
    let r = tokio::time::timeout(Duration::from_secs(10), w.victim.load()).await;
    let n = w.evil.fired();
    r.unwrap_or_else(|_| panic!("still starting after {n} requests"))
        .unwrap();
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
