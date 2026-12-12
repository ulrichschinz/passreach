// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Account setup, pairing (both devices), emergency-kit and recovery-code
//! login.

use pr_client::{
    AccessProof, ClientError, ClientEvent, ListFilter, LockState, SecretString, SecurityEventKind,
};

use crate::{block_on, fixture, unlocked};

#[test]
fn invitations_are_checked_before_anything_is_sent() {
    let c = fixture().fresh();
    let [valid, expired, used] = fixture().invites();
    let info = block_on(c.onboarding().inspect_invite(valid)).unwrap();
    assert!(!info.server_urls.is_empty());
    assert!(info.server_urls.iter().all(|u| u.starts_with("https://")));
    assert_eq!(info.fingerprint.len(), 4);
    assert_eq!(
        block_on(c.onboarding().inspect_invite(expired)).unwrap_err(),
        ClientError::InviteExpired
    );
    assert_eq!(
        block_on(c.onboarding().inspect_invite(used)).unwrap_err(),
        ClientError::InviteUsed
    );
    assert_eq!(
        block_on(c.onboarding().inspect_invite("https://x.test/nope")).unwrap_err(),
        ClientError::InviteInvalid
    );
}

#[test]
fn create_account_gives_kit_and_an_empty_unlocked_vault() {
    let c = fixture().fresh();
    let [valid, ..] = fixture().invites();
    let short = block_on(
        c.onboarding()
            .create_account(valid, SecretString::from("short")),
    )
    .unwrap_err();
    assert!(matches!(short, ClientError::PasswordTooShort { min } if min >= 8));
    assert_eq!(c.status().lock, LockState::NoAccount);
    let info = block_on(c.onboarding().inspect_invite(valid)).unwrap();
    let kit = block_on(
        c.onboarding()
            .create_account(valid, SecretString::from("a long enough master password")),
    )
    .unwrap();
    // `08` §11: server addresses, fingerprint, account id, key, Genesis hash.
    assert!(!kit.secret_key.is_empty());
    assert_eq!(kit.server_urls, info.server_urls);
    assert_eq!(kit.server_fingerprint, info.fingerprint);
    assert_eq!(kit.genesis_hash.len(), 64);
    assert!(kit.genesis_hash.bytes().all(|b| b.is_ascii_hexdigit()));
    assert!(kit.link.expose().starts_with("passreach:kit?"));
    assert!(
        format!("{kit:?}").contains("hidden"),
        "the kit's key never shows in Debug"
    );
    let st = c.status();
    assert!(st.is_unlocked());
    let account = st.account.as_ref().unwrap();
    assert_eq!(account.account_id, kit.account_id);
    assert_eq!(account.server_urls, kit.server_urls);
    assert!(
        block_on(c.vault().list(ListFilter::default()))
            .unwrap()
            .is_empty()
    );
    block_on(c.onboarding().confirm_kit_stored()).unwrap();
    assert_eq!(
        block_on(
            c.onboarding()
                .create_account(valid, SecretString::from("another long password"))
        )
        .unwrap_err(),
        ClientError::AccountExists
    );
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_password(SecretString::from("a long enough master password"))).unwrap();
}

/// `08` §7.1 with two devices: the existing one starts, the new one
/// answers, both show the same safety number and both confirm.
#[test]
fn pairing_is_confirmed_on_both_devices() {
    let existing = unlocked();
    let new = fixture().fresh();
    let mut events = existing.events();
    assert!(
        block_on(
            new.onboarding()
                .pair_as_new_device(SecretString::from("garbage"))
        )
        .is_err()
    );
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    assert!(
        format!("{offer:?}").contains("hidden"),
        "the link is a secret"
    );
    let waiting = block_on(existing.devices().pairing_status(offer.id.clone())).unwrap();
    assert!(waiting.peer.is_none());
    assert!(matches!(
        block_on(existing.devices().confirm_pairing(offer.id.clone(), true)),
        Err(ClientError::InvalidState { .. })
    ));

    let session = block_on(new.onboarding().pair_as_new_device(offer.link.clone())).unwrap();
    assert_eq!(session.id, offer.id);
    assert_eq!(session.safety_number.split(' ').count(), 6, "six words");
    let mut ready = false;
    while let Some(e) = events.try_next() {
        ready |= e
            == ClientEvent::PairingReady {
                id: offer.id.clone(),
            };
    }
    assert!(
        ready,
        "the existing device learns that the new one answered"
    );
    let status = block_on(existing.devices().pairing_status(offer.id.clone())).unwrap();
    let peer = status.peer.unwrap();
    assert_eq!(peer.safety_number, session.safety_number);
    assert!(!peer.name.is_empty());

    let added = block_on(existing.devices().confirm_pairing(offer.id.clone(), true)).unwrap();
    assert_eq!(added.name, peer.name);
    assert_eq!(added.platform, peer.platform);
    assert!(!added.this_device);
    let devices = block_on(existing.devices().list()).unwrap();
    assert!(devices.iter().any(|d| d.id == added.id));
    let log = block_on(existing.account().security_log()).unwrap();
    assert_eq!(log[0].kind, SecurityEventKind::DeviceAdded);

    let st = block_on(new.onboarding().confirm_pairing(session.id, true)).unwrap();
    assert!(st.is_unlocked());
    assert_eq!(st.account.as_ref().unwrap().device_id, added.id);
    assert_eq!(
        st.account.as_ref().unwrap().account_id,
        existing.status().account.unwrap().account_id
    );
    assert_eq!(
        block_on(new.vault().list(ListFilter::default()))
            .unwrap()
            .len(),
        block_on(existing.vault().list(ListFilter::default()))
            .unwrap()
            .len()
    );
}

#[test]
fn a_mismatch_on_either_device_aborts_the_pairing() {
    // Rejected on the existing device.
    let existing = unlocked();
    let new = fixture().fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = block_on(new.onboarding().pair_as_new_device(offer.link.clone())).unwrap();
    assert_eq!(
        block_on(existing.devices().confirm_pairing(offer.id.clone(), false)).unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(
        block_on(new.onboarding().confirm_pairing(session.id, true)).unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(new.status().lock, LockState::NoAccount);

    // Rejected on the new device.
    let new = fixture().fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = block_on(new.onboarding().pair_as_new_device(offer.link.clone())).unwrap();
    assert_eq!(
        block_on(new.onboarding().confirm_pairing(session.id.clone(), false)).unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(new.status().lock, LockState::NoAccount);
    assert!(
        block_on(new.onboarding().confirm_pairing(session.id, true)).is_err(),
        "a rejected session is gone"
    );
    assert_eq!(
        block_on(existing.devices().confirm_pairing(offer.id, true)).unwrap_err(),
        ClientError::PairingMismatch
    );
    // A link answers once.
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    block_on(
        fixture()
            .fresh()
            .onboarding()
            .pair_as_new_device(offer.link.clone()),
    )
    .unwrap();
    assert!(
        block_on(
            fixture()
                .fresh()
                .onboarding()
                .pair_as_new_device(offer.link)
        )
        .is_err()
    );
}

#[test]
fn emergency_kit_login() {
    let f = fixture();
    let c = f.fresh();
    let bad = block_on(c.onboarding().login_with_emergency_kit(
        SecretString::from(f.kit()),
        SecretString::from("wrong password!"),
    ))
    .unwrap_err();
    assert!(matches!(bad, ClientError::WrongPassword { .. }));
    let st = block_on(c.onboarding().login_with_emergency_kit(
        SecretString::from(f.kit()),
        SecretString::from(f.password()),
    ))
    .unwrap();
    assert!(st.is_unlocked());
}

#[test]
fn recovery_code_login_sets_a_new_password() {
    let f = fixture();
    // A new device: the account comes from the kit.
    let c = f.fresh();
    let new_pw = "a brand new master password";
    assert!(matches!(
        block_on(c.onboarding().login_with_recovery_code(
            None,
            SecretString::from(f.recovery_code()),
            SecretString::from(new_pw),
        )),
        Err(ClientError::InvalidInput { .. })
    ));
    assert_eq!(
        block_on(c.onboarding().login_with_recovery_code(
            Some(SecretString::from(f.kit())),
            SecretString::from("WRONG-CODE"),
            SecretString::from(new_pw),
        ))
        .unwrap_err(),
        ClientError::BadCredentials
    );
    let st = block_on(c.onboarding().login_with_recovery_code(
        Some(SecretString::from(f.kit())),
        SecretString::from(f.recovery_code()),
        SecretString::from(new_pw),
    ))
    .unwrap();
    assert!(st.is_unlocked());
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_password(SecretString::from(new_pw))).unwrap();

    // This device, locked, password forgotten.
    let c = f.sample();
    let st = block_on(c.onboarding().login_with_recovery_code(
        None,
        SecretString::from(f.recovery_code()),
        SecretString::from(new_pw),
    ))
    .unwrap();
    assert!(st.is_unlocked());
    let log = block_on(c.account().security_log()).unwrap();
    assert!(
        log.iter()
            .any(|e| e.kind == SecurityEventKind::RecoveryCodeUsed)
    );
}

#[test]
fn recovery_codes_can_be_replaced_and_removed() {
    let f = fixture();
    let c = unlocked();
    let proof = || AccessProof::Password(SecretString::from(f.password()));
    assert!(block_on(c.account().has_recovery_code()).unwrap());
    let code = block_on(c.account().create_recovery_code(proof())).unwrap();
    assert_ne!(code.expose(), f.recovery_code(), "the old code is replaced");
    block_on(c.account().remove_recovery_code(proof())).unwrap();
    assert!(!block_on(c.account().has_recovery_code()).unwrap());
    let log = block_on(c.account().security_log()).unwrap();
    assert_eq!(log[0].kind, SecurityEventKind::RecoveryCodeRemoved);
    block_on(c.lock()).unwrap();
    assert_eq!(
        block_on(c.onboarding().login_with_recovery_code(
            None,
            code,
            SecretString::from("a brand new master password"),
        ))
        .unwrap_err(),
        ClientError::BadCredentials,
        "a removed code no longer works"
    );
}
