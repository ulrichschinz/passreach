// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Account setup, pairing, emergency-kit login.

use pr_client::{ClientError, ListFilter, LockState, SecretString};

use crate::{block_on, fixture, unlocked};

#[test]
fn invitations_are_checked_before_anything_is_sent() {
    let c = fixture().fresh();
    let [valid, expired, used] = fixture().invites();
    let info = block_on(c.onboarding().inspect_invite(valid)).unwrap();
    assert!(info.server_url.starts_with("https://"));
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
    let kit = block_on(
        c.onboarding()
            .create_account(valid, SecretString::from("a long enough master password")),
    )
    .unwrap();
    assert!(!kit.secret_key.is_empty());
    assert!(
        format!("{kit:?}").contains("hidden"),
        "the kit's key never shows in Debug"
    );
    let st = c.status();
    assert!(st.is_unlocked());
    assert_eq!(
        st.account.as_ref().map(|a| &a.account_id),
        Some(&kit.account_id)
    );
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

#[test]
fn pairing_needs_matching_safety_numbers() {
    let f = fixture();
    let c = f.fresh();
    assert!(
        block_on(
            c.onboarding()
                .pair_as_new_device(SecretString::from("garbage"))
        )
        .is_err()
    );
    let session = block_on(
        c.onboarding()
            .pair_as_new_device(SecretString::from(f.pairing_code())),
    )
    .unwrap();
    assert!(!session.safety_number.is_empty());
    assert_eq!(
        block_on(c.onboarding().confirm_pairing(session.id.clone(), false)).unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(c.status().lock, LockState::NoAccount);
    // A rejected session is gone.
    assert!(block_on(c.onboarding().confirm_pairing(session.id, true)).is_err());
    let session = block_on(
        c.onboarding()
            .pair_as_new_device(SecretString::from(f.pairing_code())),
    )
    .unwrap();
    let st = block_on(c.onboarding().confirm_pairing(session.id, true)).unwrap();
    assert!(st.is_unlocked());
    assert!(
        !block_on(c.vault().list(ListFilter::default()))
            .unwrap()
            .is_empty()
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
fn an_existing_device_offers_pairing() {
    let c = unlocked();
    let offer = block_on(c.devices().start_pairing()).unwrap();
    assert!(!offer.link.is_empty());
    assert!(format!("{offer:?}").contains("hidden"));
}
