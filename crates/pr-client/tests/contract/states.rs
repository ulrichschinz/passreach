// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The state machine: no account, locked, unlocked; events.

use pr_client::{
    ClientError, ClientEvent, ItemDraft, ListFilter, LockReason, LockState, SecretString, Status,
    TrustState,
};

use crate::{Scenario, block_on, fixture, unlocked};

#[test]
fn without_account_only_onboarding_works() {
    let c = fixture().fresh();
    let st = c.status();
    assert_eq!(st.lock, LockState::NoAccount);
    assert!(st.account.is_none());
    assert_eq!(st.pending_writes, 0);
    let pw = SecretString::from(fixture().password());
    assert_eq!(
        block_on(c.unlock_with_password(pw)).unwrap_err(),
        ClientError::NoAccount
    );
    assert_eq!(
        block_on(c.vault().list(ListFilter::default())).unwrap_err(),
        ClientError::NoAccount
    );
    assert_eq!(block_on(c.lock()).unwrap_err(), ClientError::NoAccount);
    assert_eq!(c.home_seal(64, false).unwrap_err(), ClientError::NoAccount);
    // Works in every state.
    assert!(!block_on(c.templates().list()).unwrap().is_empty());
    assert!(
        c.sigil(pr_client::SigilKind::Brand, "", 64)
            .unwrap()
            .starts_with("<svg")
    );
}

#[test]
fn locked_refuses_item_data() {
    let c = fixture().sample();
    let st = c.status();
    assert_eq!(st.lock, LockState::Locked);
    assert!(st.account.is_some());
    assert_eq!(st.pending_writes, 0, "counts are hidden while locked");
    assert_eq!(st.conflicts, 0);
    assert_eq!(
        block_on(c.vault().list(ListFilter::default())).unwrap_err(),
        ClientError::Locked
    );
    assert_eq!(
        block_on(c.vault().search("mail")).unwrap_err(),
        ClientError::Locked
    );
    assert_eq!(
        block_on(c.vault().create(ItemDraft::default())).unwrap_err(),
        ClientError::Locked
    );
    assert_eq!(
        block_on(c.health().report()).unwrap_err(),
        ClientError::Locked
    );
    assert_eq!(
        block_on(c.devices().list()).unwrap_err(),
        ClientError::Locked
    );
    // The lock screen needs these.
    assert!(block_on(c.account().unlock_methods()).is_ok());
    assert!(c.home_seal(96, true).unwrap().starts_with("<svg"));
    // Generating works while locked.
    assert!(block_on(c.generator().password(Default::default())).is_ok());
}

/// Wrong passwords are counted and lead to a pause; how many and how long
/// is the implementation's choice (the fake's numbers are in `fake.rs`).
#[test]
fn wrong_password_counts_then_pauses() {
    let c = fixture().sample();
    let mut last = 0;
    let paused = loop {
        match block_on(c.unlock_with_password(SecretString::from("nope"))).unwrap_err() {
            ClientError::WrongPassword { attempts } => {
                assert_eq!(attempts, last + 1, "attempts count up");
                last = attempts;
                assert!(attempts < 100, "a pause must come");
            }
            other => break other,
        }
    };
    assert!(
        matches!(paused, ClientError::TooManyAttempts { retry_after_secs } if retry_after_secs > 0)
    );
    // Even the right password waits for the pause.
    let right = SecretString::from(fixture().password());
    assert!(matches!(
        block_on(c.unlock_with_password(right)).unwrap_err(),
        ClientError::TooManyAttempts { .. }
    ));
    assert_eq!(c.status().lock, LockState::Locked);
}

#[test]
fn unlock_and_lock_are_idempotent_and_emit_events() {
    let c = fixture().sample();
    let mut events = c.events();
    let pw = || SecretString::from(fixture().password());
    let st = block_on(c.unlock_with_password(pw())).unwrap();
    assert!(st.is_unlocked());
    assert_eq!(block_on(c.unlock_with_password(pw())).unwrap(), st);
    assert_eq!(st.trust, TrustState::Ok);
    match block_on(events.next()) {
        Some(ClientEvent::StatusChanged { status }) => assert!(status.is_unlocked()),
        other => panic!("expected StatusChanged, got {other:?}"),
    }
    let locked = block_on(c.lock()).unwrap();
    assert_eq!(locked.lock, LockState::Locked);
    assert_eq!(block_on(c.lock()).unwrap(), locked);
    let mut seen_lock = false;
    while let Some(e) = events.try_next() {
        if e == (ClientEvent::Locked {
            reason: LockReason::User,
        }) {
            seen_lock = true;
        }
    }
    assert!(seen_lock);
}

#[test]
fn writes_raise_pending_and_item_events() {
    let c = unlocked();
    let before = c.status().pending_writes;
    let mut events = c.events();
    let draft = ItemDraft {
        template: "note".into(),
        name: "Event test".into(),
        ..ItemDraft::default()
    };
    let view = block_on(c.vault().create(draft)).unwrap();
    assert_eq!(c.status().pending_writes, before + 1);
    let mut changed = false;
    while let Some(e) = events.try_next() {
        if let ClientEvent::ItemsChanged { item_ids } = e {
            changed |= item_ids.contains(&view.summary.id);
        }
    }
    assert!(changed);
    assert!(view.summary.pending);
}

#[test]
fn every_subscription_gets_every_event() {
    let c = unlocked();
    let mut a = c.events();
    let mut b = c.events();
    block_on(c.lock()).unwrap();
    let count = |s: &mut Box<dyn pr_client::EventStream>| {
        let mut n = 0;
        while s.try_next().is_some() {
            n += 1;
        }
        n
    };
    let na = count(&mut a);
    assert!(na >= 2);
    assert_eq!(na, count(&mut b));
}

#[test]
fn counts_show_while_unlocked_only() {
    for (scenario, count) in [
        (
            Scenario::PendingWrite,
            (|s: &Status| s.pending_writes) as fn(&Status) -> u32,
        ),
        (Scenario::Conflict, |s: &Status| s.conflicts),
    ] {
        let c = fixture().seeded(scenario);
        assert!(count(&c.status()) > 0, "{scenario:?}");
        block_on(c.lock()).unwrap();
        assert_eq!(count(&c.status()), 0, "{scenario:?}: hidden while locked");
    }
}
