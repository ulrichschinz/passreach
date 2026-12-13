// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Account setup, pairing (both devices), emergency-kit and recovery-code
//! login.

use pr_client::{
    AccessProof, Client, ClientError, ClientEvent, DeviceInfo, DevicePlatform, ListFilter,
    LockState, NewDevice, PairingSession, SecretString, SecurityEventKind,
};

use crate::{block_on, device, fixture, unlocked};

#[test]
fn invitations_are_read_before_anything_is_sent() {
    let c = fixture().fresh();
    let [valid, expired, used] = fixture().invites();
    // Reading only parses: validity is the server's to say.
    for link in [valid, expired, used] {
        assert!(link.starts_with("passreach:invite?u="), "{link}");
        let info = block_on(c.onboarding().inspect_invite(link)).unwrap();
        assert!(!info.server_urls.is_empty());
        assert!(info.server_urls.iter().all(|u| u.starts_with("https://")));
        assert_eq!(info.fingerprint.len(), 4);
    }
    let query = valid.split_once('?').unwrap().1;
    let params: Vec<&str> = query.split('&').collect();
    for bad in [
        "https://x.test/nope".to_owned(),
        "passreach:invite?u=x".to_owned(),
        format!("passreach:invite?{}&{}&{}", params[1], params[0], params[2]),
        format!("passreach:invite?{}&{}", params[0], params[1]),
        valid.replace("https%3A%2F%2F", "http%3A%2F%2F"),
        format!("{valid}A"),
    ] {
        assert_eq!(
            block_on(c.onboarding().inspect_invite(&bad)).unwrap_err(),
            ClientError::InviteInvalid,
            "{bad}"
        );
    }
}

#[test]
fn create_account_gives_kit_and_an_empty_unlocked_vault() {
    let c = fixture().fresh();
    let [valid, expired, used] = fixture().invites();
    let pw = || SecretString::from("a long enough master password");
    let me = device("Work laptop");
    let short = block_on(c.onboarding().create_account(
        valid,
        SecretString::from("short"),
        me.clone(),
    ))
    .unwrap_err();
    assert!(matches!(short, ClientError::PasswordTooShort { min } if min >= 8));
    for bad in [
        device(""),
        device("   "),
        device(&"x".repeat(65)),
        device("tab\tname"),
    ] {
        assert!(
            matches!(
                block_on(c.onboarding().create_account(valid, pw(), bad.clone())),
                Err(ClientError::InvalidInput { .. })
            ),
            "{bad:?}"
        );
    }
    // Expired and used invitations come back from the server.
    assert_eq!(
        block_on(c.onboarding().create_account(expired, pw(), me.clone())).unwrap_err(),
        ClientError::InviteInvalid
    );
    assert_eq!(
        block_on(c.onboarding().create_account(used, pw(), me.clone())).unwrap_err(),
        ClientError::InviteUsed
    );
    assert_eq!(c.status().lock, LockState::NoAccount);
    let info = block_on(c.onboarding().inspect_invite(valid)).unwrap();
    let kit = block_on(c.onboarding().create_account(valid, pw(), me.clone())).unwrap();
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
    assert_this_device(&*c, &me);
    block_on(c.onboarding().confirm_kit_stored()).unwrap();
    assert_eq!(
        block_on(c.onboarding().create_account(
            valid,
            SecretString::from("another long password"),
            me
        ))
        .unwrap_err(),
        ClientError::AccountExists
    );
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_password(pw())).unwrap();
}

/// The device list holds this device exactly as it introduced itself.
fn assert_this_device(c: &dyn Client, me: &DeviceInfo) {
    let devices = block_on(c.devices().list()).unwrap();
    let this: Vec<_> = devices.iter().filter(|d| d.this_device).collect();
    assert_eq!(this.len(), 1);
    assert_eq!(
        (this[0].name.as_str(), this[0].platform),
        (me.name.as_str(), me.platform)
    );
}

/// `08` §7.1 with two devices: the existing one starts, the new one
/// answers, both show the same safety number and both confirm.
#[test]
fn pairing_is_confirmed_on_both_devices() {
    let existing = unlocked();
    let new = fixture().fresh();
    let me = DeviceInfo {
        name: "Kitchen tablet".into(),
        platform: DevicePlatform::Android,
    };
    let mut events = existing.events();
    assert!(
        block_on(
            new.onboarding()
                .pair_as_new_device(SecretString::from("garbage"), me.clone())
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

    assert!(matches!(
        block_on(
            new.onboarding()
                .pair_as_new_device(offer.link.clone(), device(""))
        ),
        Err(ClientError::InvalidInput { .. })
    ));
    let session = block_on(
        new.onboarding()
            .pair_as_new_device(offer.link.clone(), me.clone()),
    )
    .unwrap();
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
    assert_eq!(
        (peer.name.as_str(), peer.platform),
        (me.name.as_str(), me.platform),
        "the existing device sees the name and platform the new one gave"
    );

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
    assert_this_device(&*new, &me);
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

/// The new device's answer to a pairing link.
fn answer(new: &dyn Client, link: &SecretString) -> Result<PairingSession, ClientError> {
    block_on(
        new.onboarding()
            .pair_as_new_device(link.clone(), device("New phone")),
    )
}

#[test]
fn a_mismatch_on_either_device_aborts_the_pairing() {
    // Rejected on the existing device.
    let existing = unlocked();
    let new = fixture().fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
    assert_eq!(
        block_on(existing.devices().confirm_pairing(offer.id.clone(), false)).unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(
        block_on(new.onboarding().confirm_pairing(session.id, true)).unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(new.status().lock, LockState::NoAccount);

    // Rejected on the new device first.
    let new = fixture().fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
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

    // A link answers once; a second device is told to start again.
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    answer(&*fixture().fresh(), &offer.link).unwrap();
    assert_eq!(
        answer(&*fixture().fresh(), &offer.link).unwrap_err(),
        ClientError::PairingAlreadyAnswered
    );
}

/// The existing device confirmed first; then the new device says no.
#[test]
fn a_late_no_on_the_new_device_removes_the_added_device() {
    let existing = unlocked();
    let new = fixture().fresh();
    let mut events = existing.events();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
    let added = block_on(existing.devices().confirm_pairing(offer.id.clone(), true)).unwrap();
    assert!(
        block_on(existing.devices().list())
            .unwrap()
            .iter()
            .any(|d| d.id == added.id)
    );
    assert_eq!(
        block_on(new.onboarding().confirm_pairing(session.id, false)).unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(new.status().lock, LockState::NoAccount);
    let rejected = std::iter::from_fn(|| events.try_next()).any(|e| {
        e == ClientEvent::PairingRejected {
            id: offer.id.clone(),
            device_id: added.id.clone(),
        }
    });
    assert!(rejected, "the existing device learns of the rejection");
    assert!(
        block_on(existing.devices().list())
            .unwrap()
            .iter()
            .all(|d| d.id != added.id),
        "and does not keep the device"
    );
}

#[test]
fn a_pairing_ends_with_lock_and_after_ten_minutes() {
    let f = fixture();
    let existing = f.sample();
    block_on(existing.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let new = f.fresh();

    // Lock of the existing device drops an open pairing.
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    block_on(existing.lock()).unwrap();
    block_on(existing.unlock_with_password(SecretString::from(f.password()))).unwrap();
    assert!(block_on(existing.devices().pairing_status(offer.id)).is_err());
    assert_eq!(
        answer(&*new, &offer.link).unwrap_err(),
        ClientError::PairingExpired
    );

    // Ten minutes after the start the link is dead on both sides.
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    f.advance(601);
    assert_eq!(
        block_on(existing.devices().pairing_status(offer.id)).unwrap_err(),
        ClientError::PairingExpired
    );
    assert_eq!(
        answer(&*new, &offer.link).unwrap_err(),
        ClientError::PairingExpired
    );

    // An answered pairing expires on the new device too.
    block_on(existing.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
    f.advance(601);
    assert_eq!(
        block_on(new.onboarding().confirm_pairing(session.id, true)).unwrap_err(),
        ClientError::PairingExpired
    );
    assert_eq!(new.status().lock, LockState::NoAccount);
}

#[test]
fn emergency_kit_login() {
    let f = fixture();
    let c = f.fresh();
    let me = device("Spare laptop");
    let bad = block_on(c.onboarding().login_with_emergency_kit(
        SecretString::from(f.kit()),
        SecretString::from("wrong password!"),
        me.clone(),
    ))
    .unwrap_err();
    assert!(matches!(bad, ClientError::WrongPassword { .. }));
    assert!(matches!(
        block_on(c.onboarding().login_with_emergency_kit(
            SecretString::from(f.kit()),
            SecretString::from(f.password()),
            device(""),
        )),
        Err(ClientError::InvalidInput { .. })
    ));
    let st = block_on(c.onboarding().login_with_emergency_kit(
        SecretString::from(f.kit()),
        SecretString::from(f.password()),
        me.clone(),
    ))
    .unwrap();
    assert!(st.is_unlocked());
    assert_this_device(&*c, &me);
}

#[test]
fn recovery_code_login_sets_a_new_password() {
    let f = fixture();
    // A new device: the account comes from the kit.
    let c = f.fresh();
    let new_pw = "a brand new master password";
    let me = device("Borrowed laptop");
    let with_kit = |me: DeviceInfo| {
        Some(NewDevice {
            kit: SecretString::from(f.kit()),
            device: me,
        })
    };
    assert!(matches!(
        block_on(c.onboarding().login_with_recovery_code(
            None,
            SecretString::from(f.recovery_code()),
            SecretString::from(new_pw),
        )),
        Err(ClientError::InvalidInput { .. })
    ));
    assert!(matches!(
        block_on(c.onboarding().login_with_recovery_code(
            with_kit(device(" ")),
            SecretString::from(f.recovery_code()),
            SecretString::from(new_pw),
        )),
        Err(ClientError::InvalidInput { .. })
    ));
    assert_eq!(
        block_on(c.onboarding().login_with_recovery_code(
            with_kit(me.clone()),
            SecretString::from("WRONG-CODE"),
            SecretString::from(new_pw),
        ))
        .unwrap_err(),
        ClientError::BadCredentials
    );
    let st = block_on(c.onboarding().login_with_recovery_code(
        with_kit(me.clone()),
        SecretString::from(f.recovery_code()),
        SecretString::from(new_pw),
    ))
    .unwrap();
    assert!(st.is_unlocked());
    assert_this_device(&*c, &me);
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_password(SecretString::from(new_pw))).unwrap();

    // This device, locked, password forgotten. A kit of another account is
    // refused, not ignored.
    let c = f.sample();
    let other = f.fresh();
    let [valid, ..] = f.invites();
    let other_kit = block_on(other.onboarding().create_account(
        valid,
        SecretString::from("another account's password"),
        device("Other"),
    ))
    .unwrap();
    assert!(matches!(
        block_on(c.onboarding().login_with_recovery_code(
            Some(NewDevice {
                kit: other_kit.secret_key.clone(),
                device: me.clone(),
            }),
            SecretString::from(f.recovery_code()),
            SecretString::from(new_pw),
        )),
        Err(ClientError::InvalidInput { .. })
    ));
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
    let wrong = || AccessProof::Password(SecretString::from("not the password"));
    assert!(matches!(
        block_on(c.account().create_recovery_code(wrong())),
        Err(ClientError::WrongPassword { .. })
    ));
    let code = block_on(c.account().create_recovery_code(proof())).unwrap();
    assert_ne!(code.expose(), f.recovery_code(), "the old code is replaced");
    assert!(matches!(
        block_on(c.account().remove_recovery_code(wrong())),
        Err(ClientError::WrongPassword { .. })
    ));
    assert!(
        block_on(c.account().has_recovery_code()).unwrap(),
        "a refused proof removes nothing"
    );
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

#[test]
fn a_recovery_code_stays_valid_after_use_until_a_rotation() {
    // `spec/protocol.md` §4.4: the code opens the recovery envelope, which
    // stays valid (same URK) until a new `recovery_set`, a
    // `recovery_revoke` or an `identity_rotate`. Using it is no such step.
    let f = fixture();
    let c = f.sample();
    let code = || SecretString::from(f.recovery_code());
    let login = |pw: &str| {
        block_on(
            c.onboarding()
                .login_with_recovery_code(None, code(), SecretString::from(pw)),
        )
    };
    login("a first new master password").unwrap();
    block_on(c.lock()).unwrap();
    login("a second new master password").unwrap();
    assert!(block_on(c.account().has_recovery_code()).unwrap());
    // A rotation invalidates it: the URK changes.
    let proof = AccessProof::Password(SecretString::from("a second new master password"));
    block_on(c.account().rotate_keys(proof)).unwrap();
    assert!(!block_on(c.account().has_recovery_code()).unwrap());
    block_on(c.lock()).unwrap();
    assert_eq!(
        login("a third new master password").unwrap_err(),
        ClientError::BadCredentials
    );
}

/// What decides whether a recovery code still works is the server's
/// account state (`spec/protocol.md` §4.4: the envelope's hash in the
/// latest `recovery_set` after the latest `identity_rotate`, no later
/// `recovery_revoke`; ADR 0118 gate), not the device that made the code.
/// An old code must not open the account on a new device, the path an
/// attacker holding it would take.
#[test]
fn an_old_recovery_code_does_not_open_the_account_on_a_new_device() {
    let new_pw = "a brand new master password";
    let on_new_device = |f: &dyn crate::Fixture, code: &str| {
        block_on(f.fresh().onboarding().login_with_recovery_code(
            Some(NewDevice {
                kit: SecretString::from(f.kit()),
                device: device("Borrowed laptop"),
            }),
            SecretString::from(code),
            SecretString::from(new_pw),
        ))
    };
    let device_a = |f: &dyn crate::Fixture| {
        let a = f.sample();
        block_on(a.unlock_with_password(SecretString::from(f.password()))).unwrap();
        a
    };
    let proof = |f: &dyn crate::Fixture| AccessProof::Password(SecretString::from(f.password()));

    // Untouched, the current code works on a new device.
    let f = fixture();
    assert!(on_new_device(&*f, f.recovery_code()).unwrap().is_unlocked());

    // Removed on device A.
    let f = fixture();
    let a = device_a(&*f);
    block_on(a.account().remove_recovery_code(proof(&*f))).unwrap();
    assert_eq!(
        on_new_device(&*f, f.recovery_code()).unwrap_err(),
        ClientError::BadCredentials,
        "a removed code"
    );

    // Rotated out on device A.
    let f = fixture();
    let a = device_a(&*f);
    block_on(a.account().rotate_keys(proof(&*f))).unwrap();
    assert_eq!(
        on_new_device(&*f, f.recovery_code()).unwrap_err(),
        ClientError::BadCredentials,
        "a code from before a rotation"
    );

    // Replaced on device A: the old code is dead, the new one works, also
    // on device B of the same account, which is locked.
    let f = fixture();
    let a = device_a(&*f);
    let b = f.sample();
    let code = block_on(a.account().create_recovery_code(proof(&*f))).unwrap();
    assert_eq!(
        on_new_device(&*f, f.recovery_code()).unwrap_err(),
        ClientError::BadCredentials,
        "a replaced code"
    );
    assert_eq!(
        block_on(b.onboarding().login_with_recovery_code(
            None,
            SecretString::from(f.recovery_code()),
            SecretString::from(new_pw),
        ))
        .unwrap_err(),
        ClientError::BadCredentials,
        "a replaced code on another device of the account"
    );
    assert!(on_new_device(&*f, code.expose()).unwrap().is_unlocked());
    let st = block_on(b.onboarding().login_with_recovery_code(
        None,
        SecretString::from(code.expose()),
        SecretString::from(new_pw),
    ))
    .unwrap();
    assert!(st.is_unlocked());
    assert!(block_on(b.account().has_recovery_code()).unwrap());
}
