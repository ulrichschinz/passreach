// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Everything the clock decides: idle lock, the timeout action, token,
//! capture and plan lifetimes. The fixture moves the clock of all its
//! clients ([`crate::Fixture::advance`]).

use pr_client::{
    AccessProof, CapturedLogin, Client, ClientError, ClientEvent, ExportFormat, ExportRequest,
    FieldKind, FillMode, FillRequest, FillTarget, ImportChoice, ImportRequest, LockReason,
    LockState, Origin, PlatformKeyAssertion, SecretBytes, SecretString, TimeoutAction,
};

use crate::{Fixture, block_on, fixture, item, pw};

/// An unlocked sample client of `f`.
fn unlocked_on(f: &dyn Fixture) -> Box<dyn Client> {
    let c = f.sample();
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    c
}

/// A fill of `Shop` on a related site: it always needs a confirmation.
fn related_fill(c: &dyn Client) -> FillRequest {
    FillRequest {
        item_id: item(c, "Shop").id,
        target: FillTarget::Web {
            frame: Origin::parse("https://shop.test").unwrap(),
            top: None,
            form_action: None,
            url: None,
        },
        mode: FillMode::Login,
        fields: vec![FieldKind::Password],
        confirmations: Vec::new(),
    }
}

/// The tokens of the confirmations `r` asks for.
fn tokens(c: &dyn Client, r: &FillRequest) -> Vec<pr_client::ConfirmationToken> {
    match block_on(c.autofill().fill_payload(r.clone())) {
        Err(ClientError::ConfirmationRequired { confirmations }) => {
            confirmations.into_iter().map(|x| x.token).collect()
        }
        other => panic!("expected ConfirmationRequired, got {other:?}"),
    }
}

fn needs_confirmation(c: &dyn Client, r: &FillRequest) -> bool {
    matches!(
        block_on(c.autofill().fill_payload(r.clone())),
        Err(ClientError::ConfirmationRequired { .. })
    )
}

#[test]
fn confirmation_tokens_expire() {
    let f = fixture();
    let c = unlocked_on(&*f);
    let c = &*c;
    let mut r = related_fill(c);
    r.confirmations = tokens(c, &r);
    // Well within the 15-minute idle time, far beyond a dialog's life.
    f.advance(601);
    assert!(c.status().is_unlocked());
    assert!(needs_confirmation(c, &r));
    r.confirmations = Vec::new();
    r.confirmations = tokens(c, &r);
    assert!(block_on(c.autofill().fill_payload(r)).is_ok());
}

#[test]
fn captured_logins_expire_after_five_minutes() {
    let f = fixture();
    let c = unlocked_on(&*f);
    let login = CapturedLogin {
        origin: Origin::parse("https://new.test").unwrap(),
        username: None,
        password: SecretString::from("pw-12345678"),
    };
    let save = block_on(c.pending_save().offer(login)).unwrap().unwrap();
    f.advance(299);
    assert_eq!(block_on(c.pending_save().list()).unwrap().len(), 1);
    f.advance(1);
    assert!(block_on(c.pending_save().list()).unwrap().is_empty());
    assert!(matches!(
        block_on(c.pending_save().accept(save.id)),
        Err(ClientError::NotFound { .. })
    ));
}

#[test]
fn idle_lock_drops_tokens_plans_and_captures() {
    let f = fixture();
    let c = unlocked_on(&*f);
    let c = &*c;
    let mut events = c.events();
    let timeout = u64::from(block_on(c.settings().get()).unwrap().lock_timeout_secs);
    let mut r = related_fill(c);
    r.confirmations = tokens(c, &r);
    let csv = block_on(c.transfer().export(ExportRequest {
        format: ExportFormat::BitwardenCsv,
        proof: AccessProof::Password(SecretString::from(f.password())),
        export_password: None,
    }))
    .unwrap();
    let plan = block_on(c.transfer().plan_import(ImportRequest {
        content: csv.content,
        format: None,
        password: None,
    }))
    .unwrap();
    block_on(c.pending_save().offer(CapturedLogin {
        origin: Origin::parse("https://new.test").unwrap(),
        username: Some("me".into()),
        password: SecretString::from("pw-12345678"),
    }))
    .unwrap();

    f.advance(timeout - 1);
    assert!(c.status().is_unlocked(), "not yet");
    f.advance(1);
    assert_eq!(c.status().lock, LockState::Locked);
    assert!(
        std::iter::from_fn(|| events.try_next()).any(|e| e
            == ClientEvent::Locked {
                reason: LockReason::Idle
            }),
        "the UI learns why"
    );
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    assert!(needs_confirmation(c, &r), "tokens are gone");
    assert!(matches!(
        block_on(c.transfer().apply_import(plan.id, ImportChoice::default())),
        Err(ClientError::NotFound { .. })
    ));
    assert!(block_on(c.pending_save().list()).unwrap().is_empty());
}

#[test]
fn activity_postpones_the_idle_lock() {
    let f = fixture();
    let c = unlocked_on(&*f);
    let timeout = u64::from(block_on(c.settings().get()).unwrap().lock_timeout_secs);
    f.advance(timeout - 10);
    block_on(c.vault().tags()).unwrap();
    f.advance(timeout - 10);
    assert!(c.status().is_unlocked());
}

/// `07` §1.2 "Aktion bei Timeout": PIN and passkey unlock are off until
/// the next password unlock.
#[test]
fn the_timeout_action_can_require_the_password() {
    let f = fixture();
    let c = unlocked_on(&*f);
    let c = &*c;
    let key = || PlatformKeyAssertion {
        credential_id: "cred-1".into(),
        prf_output: SecretBytes::from(vec![7; 32]),
    };
    block_on(c.account().set_pin(SecretString::from("13579024"), pw())).unwrap();
    block_on(c.account().register_platform_key(key(), pw())).unwrap();
    let mut s = block_on(c.settings().get()).unwrap();
    s.timeout_action = TimeoutAction::LockRequirePassword;
    let timeout = u64::from(s.lock_timeout_secs);
    block_on(c.settings().set(s)).unwrap();

    // A lock by the user keeps quick unlock.
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_pin(SecretString::from("13579024"))).unwrap();

    f.advance(timeout);
    assert_eq!(c.status().lock, LockState::Locked);
    let m = block_on(c.account().unlock_methods()).unwrap();
    assert!(!m.pin && !m.platform_key);
    assert_eq!(
        block_on(c.unlock_with_pin(SecretString::from("13579024"))).unwrap_err(),
        ClientError::PinUnavailable
    );
    assert_eq!(
        block_on(c.unlock_with_platform_key(key())).unwrap_err(),
        ClientError::PlatformKeyUnavailable
    );
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let m = block_on(c.account().unlock_methods()).unwrap();
    assert!(m.pin && m.platform_key, "back after the password unlock");
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_platform_key(key())).unwrap();
}
