// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The fake's own promises (ADR 0576): sample vault, determinism and the
//! switches UI work relies on. Not part of the contract for the real client.

use std::collections::BTreeSet;

use pr_client::fake::FakeClient;
use pr_client::{
    Client, ClientError, ClientEvent, Connection, FieldKind, FieldValue, ListFilter, ListView,
    LockReason, LockState, SecretString, TrustState, UntrustedReason,
};

use crate::block_on;

fn all_items(c: &dyn Client) -> Vec<pr_client::ItemView> {
    let mut out = Vec::new();
    for view in [ListView::All, ListView::Archive, ListView::Trash] {
        for s in block_on(c.vault().list(ListFilter {
            view,
            ..ListFilter::default()
        }))
        .unwrap()
        {
            out.push(block_on(c.vault().get(s.id)).unwrap());
        }
    }
    out
}

#[test]
fn sample_vault_has_200_items_of_every_kind_and_state() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let items = all_items(&c);
    assert_eq!(items.len(), 200);
    let templates: BTreeSet<&str> = items.iter().map(|i| i.summary.template.as_str()).collect();
    assert_eq!(templates.len(), 11);
    let kinds: BTreeSet<String> = items
        .iter()
        .flat_map(|i| i.fields.iter().map(|f| f.kind.name().to_owned()))
        .collect();
    for k in FieldKind::KNOWN {
        assert!(kinds.contains(k.name()), "{}", k.name());
    }
    assert!(kinds.contains("recovery_codes"), "an unknown kind is kept");
    let any = |p: &dyn Fn(&pr_client::ItemView) -> bool| items.iter().any(p);
    assert!(any(&|i| i.summary.favorite));
    assert!(any(&|i| i.summary.archived));
    assert!(any(&|i| i.summary.trashed_at.is_some()));
    assert!(any(&|i| i.summary.reprompt));
    assert!(any(&|i| i.summary.has_totp));
    assert!(any(&|i| i.summary.has_passkey));
    assert!(any(&|i| i.summary.has_conflict));
    assert!(any(&|i| i.summary.pending));
    assert!(any(&|i| i.summary.damaged_by.is_some()));
    assert!(any(&|i| !i.attachments.is_empty()));
    assert!(any(&|i| !i.password_history.is_empty()));
    assert!(any(&|i| !i.app_links.is_empty()));
    assert!(any(&|i| i.fields.iter().any(|f| f.section.is_some())));
    assert!(any(&|i| i.fields.iter().any(|f| matches!(
        f.value,
        FieldValue::Linked { broken: true, .. }
    ))));
    assert!(any(&|i| i.fields.iter().any(|f| matches!(
        f.value,
        FieldValue::Linked { broken: false, .. }
    ))));
}

#[test]
fn same_seed_same_vault_other_seed_other_vault() {
    let a = all_items(&FakeClient::unlocked(7));
    let b = all_items(&FakeClient::unlocked(7));
    let c = all_items(&FakeClient::unlocked(8));
    assert_eq!(a, b);
    assert_ne!(a, c);
}

#[test]
fn every_status_can_be_shown() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let mut events = c.events();
    c.set_connection(Connection::Offline);
    assert_eq!(c.status().connection, Connection::Offline);
    assert_eq!(block_on(c.sync().now()).unwrap_err(), ClientError::Offline);
    c.set_connection(Connection::Syncing);
    c.set_connection(Connection::Online);
    let untrusted = TrustState::ServerUntrusted {
        reason: UntrustedReason::Rollback,
    };
    c.set_trust(untrusted);
    assert_eq!(c.status().trust, untrusted);
    assert_eq!(
        block_on(c.sync().now()).unwrap_err(),
        ClientError::ServerUntrusted {
            reason: UntrustedReason::Rollback
        }
    );
    assert!(
        block_on(c.vault().list(ListFilter::default())).is_ok(),
        "local data stays usable"
    );
    c.set_trust(TrustState::ServerIdentityMismatch);
    assert!(matches!(
        block_on(c.sync().now()).unwrap_err(),
        ClientError::ServerIdentityMismatch { .. }
    ));
    assert!(!block_on(c.sync().state()).unwrap().server_identity_ok);
    c.set_trust(TrustState::ServerBehind);
    block_on(c.sync().now()).unwrap();
    assert_eq!(
        c.status().trust,
        TrustState::Ok,
        "re-upload clears ServerBehind"
    );
    c.set_trust(TrustState::Restoring);
    assert_eq!(c.status().trust, TrustState::Restoring);
    let changes = std::iter::from_fn(|| events.try_next())
        .filter(|e| matches!(e, ClientEvent::StatusChanged { .. }))
        .count();
    assert!(changes >= 6);
}

#[test]
fn idle_timeout_and_system_lock() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let mut events = c.events();
    c.advance(899);
    assert!(c.status().is_unlocked());
    c.advance(1);
    assert_eq!(c.status().lock, LockState::Locked);
    assert!(std::iter::from_fn(|| events.try_next()).any(|e| e
        == ClientEvent::Locked {
            reason: LockReason::Idle
        }));
    block_on(c.unlock_with_password(SecretString::from(FakeClient::PASSWORD))).unwrap();
    c.lock_for(LockReason::System);
    assert_eq!(c.status().lock, LockState::Locked);
}

#[test]
fn pause_ends_and_trash_expires() {
    let c = FakeClient::new(FakeClient::DEFAULT_SEED);
    for _ in 0..5 {
        let _ = block_on(c.unlock_with_password(SecretString::from("x")));
    }
    c.advance(31);
    block_on(c.unlock_with_password(SecretString::from(FakeClient::PASSWORD))).unwrap();
    let trash = |c: &FakeClient| {
        block_on(c.vault().list(ListFilter {
            view: ListView::Trash,
            ..ListFilter::default()
        }))
        .unwrap()
        .len()
    };
    let before = trash(&c);
    // One sample item has been in the trash for 29 days.
    block_on(c.settings().set(pr_client::Settings {
        lock_timeout_secs: 604_800,
        ..block_on(c.settings().get()).unwrap()
    }))
    .unwrap();
    c.advance(86_400 + 60);
    assert_eq!(trash(&c), before - 1);
}

#[test]
fn pending_saves_expire_after_five_minutes() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let login = pr_client::CapturedLogin {
        origin: pr_client::Origin::parse("https://new.test").unwrap(),
        username: None,
        password: SecretString::from("pw-12345678"),
    };
    block_on(c.pending_save().offer(login)).unwrap();
    c.advance(299);
    assert_eq!(block_on(c.pending_save().list()).unwrap().len(), 1);
    c.advance(1);
    assert!(block_on(c.pending_save().list()).unwrap().is_empty());
}

#[test]
fn fail_next_injects_one_error() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    c.fail_next(ClientError::Offline);
    assert_eq!(
        block_on(c.vault().tags()).unwrap_err(),
        ClientError::Offline
    );
    assert!(block_on(c.vault().tags()).is_ok());
}

#[test]
fn pin_builder_and_pairing_expiry() {
    let c = FakeClient::new(FakeClient::DEFAULT_SEED).with_pin();
    assert!(
        block_on(c.unlock_with_pin(SecretString::from(FakeClient::PIN)))
            .unwrap()
            .is_unlocked()
    );
    let fresh = FakeClient::without_account(1);
    let s = block_on(
        fresh
            .onboarding()
            .pair_as_new_device(SecretString::from(FakeClient::PAIRING_CODE)),
    )
    .unwrap();
    fresh.advance(600);
    assert_eq!(
        block_on(fresh.onboarding().confirm_pairing(s.id, true)).unwrap_err(),
        ClientError::PairingExpired
    );
}

#[test]
fn passkeys_follow_the_origin_rules() {
    use pr_client::{PasskeyCreateRequest, PasskeyGetRequest};
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let req = |rp: &str| PasskeyCreateRequest {
        rp_id: rp.into(),
        rp_name: "Site".into(),
        user_name: "me".into(),
        user_handle: vec![1, 2, 3],
        challenge: vec![9; 32],
        item_id: None,
        user_verified: true,
    };
    let origin = |s: &str| pr_client::Origin::parse(s).unwrap();
    assert!(
        block_on(
            c.passkeys()
                .create(req("site.test"), origin("http://login.site.test"))
        )
        .is_err(),
        "https only"
    );
    assert!(
        block_on(
            c.passkeys()
                .create(req("other.test"), origin("https://login.site.test"))
        )
        .is_err()
    );
    assert!(
        block_on(
            c.passkeys()
                .create(req("test"), origin("https://site.test"))
        )
        .is_err(),
        "no public suffix"
    );
    let made = block_on(
        c.passkeys()
            .create(req("site.test"), origin("https://login.site.test")),
    )
    .unwrap();
    let listed = block_on(c.passkeys().list("site.test")).unwrap();
    assert!(listed.iter().any(|p| p.credential_id == made.credential_id));
    let get = PasskeyGetRequest {
        rp_id: "site.test".into(),
        challenge: vec![1; 32],
        credential_id: made.credential_id.clone(),
        user_verified: false,
    };
    let a = block_on(c.passkeys().get(get.clone(), origin("https://site.test"))).unwrap();
    assert_eq!(
        a.authenticator_data[33..37],
        [0, 0, 0, 0],
        "signature counter is always 0"
    );
    assert!(block_on(c.passkeys().get(get, origin("https://evil.test"))).is_err());
}
