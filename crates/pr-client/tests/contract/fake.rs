// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The fake's own promises (ADR 0576): sample vault, determinism, the
//! switches UI work relies on, and the rules the spec leaves open that the
//! fake fixes (attempt counts, pause, minimum lengths). FAKE
//! ONLY: not part of the contract for the real client.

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
    // Fake-only numbers (ADR 0576): four counted failures, then a 30 s pause.
    for n in 1..5 {
        assert_eq!(
            block_on(c.unlock_with_password(SecretString::from("x"))).unwrap_err(),
            ClientError::WrongPassword { attempts: n }
        );
    }
    assert_eq!(
        block_on(c.unlock_with_password(SecretString::from("x"))).unwrap_err(),
        ClientError::TooManyAttempts {
            retry_after_secs: 30
        }
    );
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
    let s = block_on(fresh.onboarding().pair_as_new_device(
        SecretString::from(FakeClient::PAIRING_LINK),
        FakeClient::this_device_info(),
    ))
    .unwrap();
    assert_eq!(s.safety_number, FakeClient::SAFETY_NUMBER);
    fresh.advance(600);
    assert_eq!(
        block_on(fresh.onboarding().confirm_pairing(s.id, true)).unwrap_err(),
        ClientError::PairingExpired
    );
    // The simulated existing device confirms at once.
    let s = block_on(fresh.onboarding().pair_as_new_device(
        SecretString::from(FakeClient::PAIRING_LINK),
        FakeClient::this_device_info(),
    ))
    .unwrap();
    assert!(
        block_on(fresh.onboarding().confirm_pairing(s.id, true))
            .unwrap()
            .is_unlocked()
    );
}

#[test]
fn a_simulated_new_device_answers_a_pairing() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let offer = block_on(c.devices().start_pairing()).unwrap();
    c.simulate_new_device(&offer.id);
    let peer = block_on(c.devices().pairing_status(offer.id.clone()))
        .unwrap()
        .peer
        .unwrap();
    assert_eq!(peer.name, "Phone (new)");
    let device = block_on(
        c.devices()
            .confirm_pairing(offer.id.clone(), true, crate::pw()),
    )
    .unwrap();
    assert_eq!(device.platform, pr_client::DevicePlatform::Android);
    let offer = block_on(c.devices().start_pairing()).unwrap();
    c.advance(600);
    assert_eq!(
        block_on(c.devices().pairing_status(offer.id)).unwrap_err(),
        ClientError::PairingExpired
    );
}

/// The fixture hook behind `Fixture::foreign_pairing_decision`: a
/// decision answers a hello in an open mailbox, like
/// `PUT /v1/pairing/{id}/confirm` (`spec/api.md` §2.3).
#[test]
fn a_foreign_pairing_decision_needs_an_open_answered_mailbox() {
    assert_eq!(
        FakeClient::foreign_pairing_decision("https://x.test", true).unwrap_err(),
        ClientError::invalid("link", pr_client::InvalidReason::Malformed)
    );
    assert_eq!(
        FakeClient::foreign_pairing_decision("passreach:pair?s=UNKNOWN", true).unwrap_err(),
        ClientError::PairingExpired
    );
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let offer = block_on(c.devices().start_pairing()).unwrap();
    assert!(matches!(
        FakeClient::foreign_pairing_decision(offer.link.expose(), true),
        Err(ClientError::InvalidState { .. })
    ));
    c.simulate_new_device(&offer.id);
    // The simulated new device accepted; the same decision is a repeat,
    // another one is refused (`AlreadySet`).
    FakeClient::foreign_pairing_decision(offer.link.expose(), true).unwrap();
    assert_eq!(
        FakeClient::foreign_pairing_decision(offer.link.expose(), false).unwrap_err(),
        ClientError::PairingAlreadyAnswered
    );
}

#[test]
fn fake_only_rules_for_passwords_and_pins() {
    // ADR 0576: the spec leaves these open; C-07 decides its own.
    let c = FakeClient::without_account(1);
    assert_eq!(
        block_on(c.onboarding().create_account(
            FakeClient::INVITE_LINK,
            SecretString::from("elevenchars"),
            FakeClient::this_device_info(),
        ))
        .unwrap_err(),
        ClientError::PasswordTooShort {
            min: FakeClient::MIN_PASSWORD_LEN
        }
    );
    assert_eq!(FakeClient::MIN_PASSWORD_LEN, 12);
    // The PIN rule is the spec's now (`spec/protocol.md` §11.2, SCR-08)
    // and part of the contract (`misc.rs`, `quick_unlock_methods`).
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    // Five wrong PINs; the fifth deletes the slot.
    block_on(
        c.account()
            .set_pin(SecretString::from("13579024"), crate::pw()),
    )
    .unwrap();
    block_on(c.lock()).unwrap();
    for remaining in (1..5).rev() {
        assert_eq!(
            block_on(c.unlock_with_pin(SecretString::from("000000"))).unwrap_err(),
            ClientError::WrongPin { remaining }
        );
    }
    assert_eq!(
        block_on(c.unlock_with_pin(SecretString::from("000000"))).unwrap_err(),
        ClientError::PinUnavailable
    );
}

/// The fake's 120-second token lifetime and its 64-token store.
#[test]
fn confirmation_tokens_expire() {
    use pr_client::{FillMode, FillRequest, FillTarget, Origin};
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let shop = block_on(c.vault().search("Shop")).unwrap()[0].id.clone();
    let mut r = FillRequest {
        item_id: shop,
        target: FillTarget::Web {
            frame: Origin::parse("https://shop.test").unwrap(),
            top: None,
            form_action: None,
            url: None,
        },
        mode: FillMode::Login,
        fields: vec![FieldKind::Password],
        confirmations: Vec::new(),
    };
    let Err(ClientError::ConfirmationRequired { confirmations }) =
        block_on(c.autofill().fill_payload(r.clone()))
    else {
        panic!("a related site needs a confirmation")
    };
    assert_eq!(confirmations[0].expires_at, c.now() + 120);
    r.confirmations = confirmations.iter().map(|x| x.token.clone()).collect();
    c.advance(121);
    assert!(matches!(
        block_on(c.autofill().fill_payload(r.clone())),
        Err(ClientError::ConfirmationRequired { .. })
    ));
    // The store keeps at most 64 tokens: the oldest go first.
    let Err(ClientError::ConfirmationRequired { confirmations }) =
        block_on(c.autofill().fill_payload(r.clone()))
    else {
        panic!("a related site needs a confirmation")
    };
    let oldest: Vec<_> = confirmations.iter().map(|x| x.token.clone()).collect();
    for n in 0..64 {
        let mut other = r.clone();
        if let FillTarget::Web { top, .. } = &mut other.target {
            *top = Some(Origin::parse(&format!("https://t{n}.test")).unwrap());
        }
        other.confirmations = Vec::new();
        let _ = block_on(c.autofill().fill_payload(other));
    }
    r.confirmations = oldest;
    assert!(matches!(
        block_on(c.autofill().fill_payload(r)),
        Err(ClientError::ConfirmationRequired { .. })
    ));
}

#[test]
fn the_nearly_expired_trash_item_goes_after_an_hour() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    c.seed(pr_client::fake::Scenario::TrashNearlyExpired);
    let in_trash = |c: &FakeClient| {
        block_on(c.vault().list(ListFilter {
            view: ListView::Trash,
            ..ListFilter::default()
        }))
        .unwrap()
        .iter()
        .any(|i| i.name == "Atlas")
    };
    assert!(in_trash(&c));
    let mut s = block_on(c.settings().get()).unwrap();
    s.lock_timeout_secs = 604_800;
    block_on(c.settings().set(s)).unwrap();
    c.advance(3601);
    assert!(!in_trash(&c));
}

#[test]
fn debug_output_holds_no_secret() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let text = format!("{c:?}");
    assert!(!text.contains(FakeClient::PASSWORD));
    assert!(text.len() < 200, "only a summary: {text}");
}

#[test]
fn the_health_report_finds_old_passwords_in_the_sample() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let r = block_on(c.health().report()).unwrap();
    assert!(!r.old.is_empty() && !r.weak.is_empty() && !r.reused.is_empty());
}

#[test]
fn the_published_sample_vault_is_the_fakes() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/contract/sample-vault.json"
    );
    let json = FakeClient::sample_vault_json(FakeClient::DEFAULT_SEED);
    if std::env::var_os("PASSREACH_UPDATE_SAMPLE").is_some() {
        std::fs::write(path, &json).unwrap();
    }
    let published = std::fs::read_to_string(path).unwrap();
    assert!(
        published == json,
        "tests/contract/sample-vault.json is out of date; regenerate with \
         PASSREACH_UPDATE_SAMPLE=1 cargo test -p pr-client --features fake --test contract"
    );
}

#[test]
fn passkey_counters_are_zero() {
    use pr_client::{PasskeyCreateRequest, PasskeyGetRequest, UserVerification};
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let origin = pr_client::Origin::parse("https://login.site.test").unwrap();
    let made = block_on(c.passkeys().create(
        PasskeyCreateRequest {
            rp_id: "site.test".into(),
            rp_name: "Site".into(),
            user_name: "me".into(),
            user_handle: vec![1, 2, 3],
            challenge: vec![9; 32],
            item_id: None,
            user_verification: UserVerification::Discouraged,
            proof: None,
            replace: Vec::new(),
        },
        origin.clone(),
    ))
    .unwrap();
    let a = block_on(c.passkeys().get(
        PasskeyGetRequest {
            rp_id: "site.test".into(),
            challenge: vec![1; 32],
            credential_id: made.credential_id,
            user_verification: UserVerification::Discouraged,
            proof: None,
        },
        origin,
    ))
    .unwrap();
    assert_eq!(
        a.authenticator_data[33..37],
        [0, 0, 0, 0],
        "signature counter is always 0"
    );
}

#[test]
fn at_most_eight_import_plans_stay_open() {
    use pr_client::{AccessProof, ExportFormat, ExportRequest, ImportChoice, ImportRequest};
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let csv = block_on(c.transfer().export(ExportRequest {
        format: ExportFormat::BitwardenCsv,
        proof: AccessProof::Password(SecretString::from(FakeClient::PASSWORD)),
        export_password: None,
    }))
    .unwrap();
    let plan = || {
        block_on(c.transfer().plan_import(ImportRequest {
            content: csv.content.clone(),
            format: None,
            password: None,
        }))
        .unwrap()
        .id
    };
    let first = plan();
    let second = plan();
    for _ in 0..7 {
        plan();
    }
    assert!(matches!(
        block_on(c.transfer().apply_import(first, ImportChoice::default())),
        Err(ClientError::NotFound { .. })
    ));
    assert!(block_on(c.transfer().discard_import(second)).is_ok());
}

/// Offline the contract fixture cannot express: a sync that never reached
/// the server re-checks nothing, so a `SnapshotUnexpected` warning stays.
#[test]
fn an_offline_sync_keeps_the_snapshot_warning() {
    use pr_client::fake::{FakeServer, ServerCondition};
    let server = FakeServer::new();
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED).with_server(server.clone());
    block_on(c.sync().now()).unwrap();
    server.set(ServerCondition::SnapshotRequired);
    let warned = TrustState::ServerUntrusted {
        reason: UntrustedReason::SnapshotUnexpected,
    };
    block_on(c.sync().now()).unwrap_err();
    assert_eq!(c.status().trust, warned);
    c.set_connection(Connection::Offline);
    assert_eq!(block_on(c.sync().now()).unwrap_err(), ClientError::Offline);
    assert_eq!(c.status().trust, warned, "nothing was checked again");
    c.set_connection(Connection::Online);
    block_on(c.sync().now()).unwrap_err();
    assert_eq!(c.status().trust, warned, "the server still says so");
}

/// A recovery login needs the server: offline it fails before the code
/// is tried, on a new device as on a locked one.
#[test]
fn a_recovery_login_offline_fails_before_the_code_is_tried() {
    use pr_client::{DeviceInfo, DevicePlatform, NewDevice};
    let pw = || SecretString::from("a brand new master password");
    let locked = FakeClient::new(FakeClient::DEFAULT_SEED);
    locked.set_connection(Connection::Offline);
    assert_eq!(
        block_on(locked.onboarding().login_with_recovery_code(
            None,
            SecretString::from(FakeClient::RECOVERY_CODE),
            pw(),
        ))
        .unwrap_err(),
        ClientError::Offline
    );
    let fresh = FakeClient::without_account(FakeClient::DEFAULT_SEED);
    fresh.set_connection(Connection::Offline);
    assert_eq!(
        block_on(fresh.onboarding().login_with_recovery_code(
            Some(NewDevice {
                kit: SecretString::from(FakeClient::EMERGENCY_KIT),
                device: DeviceInfo {
                    name: "Borrowed laptop".into(),
                    platform: DevicePlatform::Chromium,
                },
            }),
            SecretString::from(FakeClient::RECOVERY_CODE),
            pw(),
        ))
        .unwrap_err(),
        ClientError::Offline
    );
    assert_eq!(fresh.status().lock, LockState::NoAccount);
}

#[test]
fn items_with_password_names_the_holders_only_while_unlocked() {
    let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let draft = |name: &str, reprompt: bool| pr_client::ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![pr_client::FieldDraft::new(
            FieldKind::Password,
            "Password",
            "only-here-1",
        )],
        reprompt,
        ..pr_client::ItemDraft::default()
    };
    block_on(c.vault().create(draft("One", false))).unwrap();
    block_on(c.vault().create(draft("Asks again", true))).unwrap();
    let gone = block_on(c.vault().create(draft("Trashed", false))).unwrap();
    block_on(c.vault().trash(gone.summary.id)).unwrap();
    let mut names: Vec<String> = c
        .items_with_password("only-here-1")
        .unwrap()
        .into_iter()
        .map(|s| s.name)
        .collect();
    names.sort();
    assert_eq!(names, ["Asks again", "One"]);
    assert!(c.items_with_password("").unwrap().is_empty());
    block_on(c.lock()).unwrap();
    assert!(c.items_with_password("only-here-1").is_err());
}
