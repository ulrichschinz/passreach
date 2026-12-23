// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Account setup, pairing (both devices), emergency-kit and recovery-code
//! login.

use pr_client::{
    AccessProof, Client, ClientError, ClientEvent, DeviceInfo, DevicePlatform, ListFilter,
    LockState, NewDevice, PairingSession, PlatformKeyAssertion, SecretBytes, SecretString,
    SecurityEventKind, TimeoutAction, WasUnlocked,
};

use core::pin::pin;

use crate::{block_on, device, fixture, join, pw, stay, still_waiting, unlocked};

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
        block_on(
            existing
                .devices()
                .confirm_pairing(offer.id.clone(), true, pw())
        ),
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

    // The approval waits for the new device's decision (ADR 0124): until
    // it arrives nothing is handed over.
    let before = block_on(existing.devices().list()).unwrap().len();
    let mut approve = pin!(
        existing
            .devices()
            .confirm_pairing(offer.id.clone(), true, pw())
    );
    assert!(still_waiting(approve.as_mut()), "waits for the new device");
    assert_eq!(block_on(existing.devices().list()).unwrap().len(), before);
    assert_eq!(new.status().lock, LockState::NoAccount);

    let (added, st) = join(approve, new.onboarding().confirm_pairing(session.id, true));
    let (added, st) = (added.unwrap(), st.unwrap());
    assert_eq!(added.name, peer.name);
    assert_eq!(added.platform, peer.platform);
    assert!(!added.this_device);
    let devices = block_on(existing.devices().list()).unwrap();
    assert!(devices.iter().any(|d| d.id == added.id));
    let log = block_on(existing.account().security_log()).unwrap();
    assert_eq!(log[0].kind, SecurityEventKind::DeviceAdded);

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

/// Approving a pairing hands URK and Account Secret Key to the new device
/// (`08` §7.1 step 4), and with them lasting access to future data. A PIN
/// or passkey only guards access at the running browser (`08` §10.1), so
/// only the master password approves it (ADR 0572; pre-merge check of
/// F-04). A refused or wrong proof hands nothing over and leaves the
/// pairing open.
#[test]
fn only_the_master_password_approves_a_pairing() {
    let f = fixture();
    let existing = f.sample();
    block_on(existing.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let key = || PlatformKeyAssertion {
        credential_id: "cred-1".into(),
        prf_output: SecretBytes::from(vec![7; 32]),
    };
    block_on(
        existing
            .account()
            .set_pin(SecretString::from("48291357"), pw()),
    )
    .unwrap();
    block_on(existing.account().register_platform_key(key(), pw())).unwrap();
    block_on(existing.lock()).unwrap();
    // Someone who knows only the PIN pairs a device of their own.
    assert!(
        block_on(existing.unlock_with_pin(SecretString::from("48291357")))
            .unwrap()
            .is_unlocked()
    );
    let new = f.fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
    let before = block_on(existing.devices().list()).unwrap().len();
    let refused = ClientError::invalid("proof", pr_client::InvalidReason::NotAllowed);
    for _ in 0..3 {
        assert_eq!(
            block_on(existing.devices().confirm_pairing(
                offer.id.clone(),
                true,
                AccessProof::Pin(SecretString::from("48291357"))
            ))
            .unwrap_err(),
            refused,
            "PIN"
        );
        assert_eq!(
            block_on(existing.devices().confirm_pairing(
                offer.id.clone(),
                true,
                AccessProof::PlatformKey(key())
            ))
            .unwrap_err(),
            refused,
            "passkey"
        );
    }
    assert_eq!(
        block_on(existing.devices().confirm_pairing(
            offer.id.clone(),
            true,
            AccessProof::Password(SecretString::from("wrong"))
        ))
        .unwrap_err(),
        ClientError::WrongPassword { attempts: 1 }
    );
    // Nothing was handed over and the pairing is still open; the refusals
    // used up no PIN attempt (six calls with the PIN).
    assert_eq!(block_on(existing.devices().list()).unwrap().len(), before);
    let status = block_on(existing.devices().pairing_status(offer.id.clone())).unwrap();
    assert_eq!(status.peer.unwrap().safety_number, session.safety_number);
    assert_eq!(new.status().lock, LockState::NoAccount);
    block_on(
        existing
            .account()
            .confirm_access(AccessProof::Pin(SecretString::from("48291357"))),
    )
    .unwrap();

    // The master password approves it.
    let (added, st) = join(
        existing
            .devices()
            .confirm_pairing(offer.id.clone(), true, pw()),
        new.onboarding().confirm_pairing(session.id, true),
    );
    let (added, st) = (added.unwrap(), st.unwrap());
    assert!(st.is_unlocked());
    assert_eq!(st.account.unwrap().device_id, added.id);

    // An abort needs no proof.
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    answer(&*f.fresh(), &offer.link).unwrap();
    assert_eq!(
        block_on(existing.devices().confirm_pairing(
            offer.id,
            false,
            AccessProof::Pin(SecretString::from("000000"))
        ))
        .unwrap_err(),
        ClientError::PairingMismatch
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
    let f = fixture();
    let existing = f.sample();
    block_on(existing.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let before = block_on(existing.devices().list()).unwrap().len();

    // Rejected on the existing device. No message travels to the new
    // device (`spec/protocol.md` §9.1): it is never handed anything, and
    // its wait ends with the mailbox, at the latest after ten minutes.
    let new = f.fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
    assert_eq!(
        block_on(
            existing
                .devices()
                .confirm_pairing(offer.id.clone(), false, pw())
        )
        .unwrap_err(),
        ClientError::PairingMismatch
    );
    f.advance(601);
    assert_eq!(
        block_on(new.onboarding().confirm_pairing(session.id, true)).unwrap_err(),
        ClientError::PairingExpired
    );
    assert_eq!(new.status().lock, LockState::NoAccount);

    // Rejected on the new device first: its "no" is in the mailbox before
    // the existing device approves, so the approval aborts without asking
    // for the proof, and nothing is handed over.
    let new = f.fresh();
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
        block_on(existing.devices().confirm_pairing(
            offer.id,
            true,
            AccessProof::Password(SecretString::from("not even checked"))
        ))
        .unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(block_on(existing.devices().list()).unwrap().len(), before);

    // A link answers once; a second device is told to start again.
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    answer(&*f.fresh(), &offer.link).unwrap();
    let taken = answer(&*f.fresh(), &offer.link).unwrap_err();
    assert_eq!(taken, ClientError::PairingAlreadyAnswered);
}

/// The existing device approved first; then the new device says no. The
/// hand-over waits for the new device's decision (ADR 0124,
/// `spec/protocol.md` §9.1 step 3), so the "no" stops it: the existing
/// device hands nothing over and lists no new device. (Before SCR-08 the
/// keys left with the approval and a late "no" left a device to revoke.)
#[test]
fn a_no_on_the_new_device_after_the_approval_hands_nothing_over() {
    let f = fixture();
    let existing = f.sample();
    block_on(existing.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let new = f.fresh();
    let before: Vec<_> = block_on(existing.devices().list())
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    let log_before = block_on(existing.account().security_log()).unwrap().len();
    let mut events = existing.events();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();

    let mut approve = pin!(
        existing
            .devices()
            .confirm_pairing(offer.id.clone(), true, pw())
    );
    assert!(still_waiting(approve.as_mut()), "waits for the new device");
    let (approved, rejected) = join(approve, new.onboarding().confirm_pairing(session.id, false));
    assert_eq!(approved.unwrap_err(), ClientError::PairingMismatch);
    assert_eq!(rejected.unwrap_err(), ClientError::PairingMismatch);

    assert_eq!(new.status().lock, LockState::NoAccount);
    let after: Vec<_> = block_on(existing.devices().list())
        .unwrap()
        .into_iter()
        .map(|d| d.id)
        .collect();
    assert_eq!(after, before, "no device entry for the rejected hello");
    let log = block_on(existing.account().security_log()).unwrap();
    assert_eq!(log.len(), log_before, "nothing was added: {log:?}");
    assert!(
        !std::iter::from_fn(|| events.try_next())
            .any(|e| matches!(e, ClientEvent::PairingCompleted { .. })),
        "the pairing did not complete"
    );
    assert!(
        block_on(existing.devices().pairing_status(offer.id)).is_err(),
        "the pairing is over"
    );
}

/// `AlreadySet` on the new device's own decision (`spec/protocol.md`
/// §9.1 step 3, ADR 0124): someone else who holds the link stored a
/// different decision first. The new device aborts with
/// `PairingAlreadyAnswered`, waits for no hand-over, and its text tells
/// the user to cancel on the existing device. An identical decision is a
/// repeat, not a conflict.
#[test]
fn a_decision_someone_else_stored_first_aborts_the_new_device() {
    let f = fixture();
    let existing = f.sample();
    block_on(existing.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let before = block_on(existing.devices().list()).unwrap().len();

    // Someone stored "yes"; the user says no here.
    let new = f.fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
    f.foreign_pairing_decision(&offer.link, true);
    let err = block_on(new.onboarding().confirm_pairing(session.id.clone(), false)).unwrap_err();
    assert_eq!(err, ClientError::PairingAlreadyAnswered);
    assert_eq!(err.message().unwrap().id, "pair-taken");
    assert_eq!(new.status().lock, LockState::NoAccount);
    assert!(
        block_on(new.onboarding().confirm_pairing(session.id, true)).is_err(),
        "the new device dropped the pairing"
    );
    // The user cancels on the existing device, as the text says.
    assert_eq!(
        block_on(existing.devices().confirm_pairing(offer.id, false, pw())).unwrap_err(),
        ClientError::PairingMismatch
    );

    // Someone stored "no"; the user says yes here: abort here, and the
    // existing device's approval hands nothing over.
    let new = f.fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
    f.foreign_pairing_decision(&offer.link, false);
    assert_eq!(
        block_on(new.onboarding().confirm_pairing(session.id, true)).unwrap_err(),
        ClientError::PairingAlreadyAnswered
    );
    assert_eq!(new.status().lock, LockState::NoAccount);
    assert_eq!(
        block_on(existing.devices().confirm_pairing(offer.id, true, pw())).unwrap_err(),
        ClientError::PairingMismatch
    );
    assert_eq!(block_on(existing.devices().list()).unwrap().len(), before);

    // The same decision stored before is a repeat: the pairing goes on.
    let new = f.fresh();
    let offer = block_on(existing.devices().start_pairing()).unwrap();
    let session = answer(&*new, &offer.link).unwrap();
    f.foreign_pairing_decision(&offer.link, true);
    let (added, st) = join(
        existing
            .devices()
            .confirm_pairing(offer.id.clone(), true, pw()),
        new.onboarding().confirm_pairing(session.id, true),
    );
    assert_eq!(st.unwrap().account.unwrap().device_id, added.unwrap().id);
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
    block_on(c.account().rotate_keys(stay(&*c, None), proof)).unwrap();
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
    let with_kit = |f: &dyn crate::Fixture, kit: &str, code: &str| {
        block_on(f.fresh().onboarding().login_with_recovery_code(
            Some(NewDevice {
                kit: SecretString::from(kit),
                device: device("Borrowed laptop"),
            }),
            SecretString::from(code),
            SecretString::from(new_pw),
        ))
    };
    let on_new_device = |f: &dyn crate::Fixture, code: &str| with_kit(f, f.kit(), code);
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

    // Rotated out on device A. The new kit names the account; the code
    // from before the rotation does not open it.
    let f = fixture();
    let a = device_a(&*f);
    block_on(a.account().rotate_keys(stay(&*a, None), proof(&*f))).unwrap();
    let kit = block_on(a.account().emergency_kit(proof(&*f))).unwrap();
    assert_eq!(
        with_kit(&*f, kit.secret_key.expose(), f.recovery_code()).unwrap_err(),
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

/// Every showing of the emergency kit is logged (`spec/protocol.md` §9.4,
/// ADR 0126): each call that hands the kit out writes one
/// `EmergencyKitShown` entry, also the kit that setup shows; a refused
/// proof hands nothing out and writes nothing.
#[test]
fn every_showing_of_the_emergency_kit_is_logged() {
    let f = fixture();
    let c = f.sample();
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let shown = |c: &dyn Client| {
        block_on(c.account().security_log())
            .unwrap()
            .iter()
            .filter(|e| e.kind == SecurityEventKind::EmergencyKitShown)
            .count()
    };
    assert_eq!(shown(&*c), 0);
    block_on(c.account().emergency_kit(pw())).unwrap();
    let log = block_on(c.account().security_log()).unwrap();
    assert_eq!(log[0].kind, SecurityEventKind::EmergencyKitShown);
    assert_eq!(log[0].device_id, c.status().account.unwrap().device_id);
    assert_eq!(log[0].item_id, None);
    for refused in [
        AccessProof::Password(SecretString::from("not the password")),
        AccessProof::Pin(SecretString::from("13579246")),
    ] {
        assert!(block_on(c.account().emergency_kit(refused)).is_err());
    }
    assert_eq!(shown(&*c), 1, "a refused proof shows nothing");
    block_on(c.account().emergency_kit(pw())).unwrap();
    assert_eq!(shown(&*c), 2, "every showing counts");

    let n = f.fresh();
    let [valid, ..] = f.invites();
    block_on(n.onboarding().create_account(
        valid,
        SecretString::from("a long enough master password"),
        device("Work laptop"),
    ))
    .unwrap();
    assert_eq!(shown(&*n), 1, "the kit of the setup is shown too");
}

/// A kit key without dashes, upper case: kits compare by key.
fn key_of(kit: &str) -> String {
    kit.replace('-', "").to_ascii_uppercase()
}

/// `spec/protocol.md` §8.1 and §9.2: every rotation makes a new Account
/// Secret Key, so the old kit stops opening the account; the rotation
/// stays open until the user confirmed the new kit, which they must see
/// first.
/// With another list of devices a new rotation takes the place of the open
/// one, so a device that began one cannot keep itself from being removed
/// (ADR 0803).
#[test]
fn another_list_of_devices_replaces_the_open_rotation() {
    let f = fixture();
    let a = f.sample();
    block_on(a.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let proof = || AccessProof::Password(SecretString::from(f.password()));
    block_on(a.account().rotate_keys(stay(&*a, None), proof())).unwrap();
    let first = block_on(a.account().emergency_kit(proof())).unwrap();
    let me = a.status().account.unwrap().device_id;
    let mut fewer = stay(&*a, None);
    assert!(fewer.remaining.len() > 1);
    fewer.remaining.retain(|d| *d == me);
    block_on(a.account().rotate_keys(fewer, proof())).unwrap();
    let second = block_on(a.account().emergency_kit(proof())).unwrap();
    assert_ne!(
        key_of(first.secret_key.expose()),
        key_of(second.secret_key.expose())
    );
    let active = block_on(a.devices().list()).unwrap();
    let active = active.iter().filter(|d| !d.revoked).count();
    assert_eq!(active, 1);
}

/// A device that was only revoked while a rotation was open has its keys: the
/// next key change makes new ones instead of going on with it (ADR 0809).
#[test]
fn a_device_that_left_an_open_rotation_makes_the_next_one_new() {
    let f = fixture();
    let a = f.sample();
    block_on(a.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let proof = || AccessProof::Password(SecretString::from(f.password()));
    let kit = || {
        let kit = block_on(a.account().emergency_kit(proof())).unwrap();
        key_of(kit.secret_key.expose())
    };
    let rotate = || block_on(a.account().rotate_keys(stay(&*a, None), proof())).unwrap();
    rotate();
    let first = kit();
    let me = a.status().account.unwrap().device_id;
    let list = block_on(a.devices().list()).unwrap();
    let other = list.into_iter().find(|d| !d.revoked && d.id != me);
    let other = other.unwrap().id;
    let choice = stay(&*a, Some(&other));
    let revoke = a.devices().revoke(other, WasUnlocked::No, choice, proof());
    assert!(!block_on(revoke).unwrap().rotation_started);
    assert_eq!(kit(), first);
    rotate();
    let second = kit();
    assert_ne!(first, second);
    rotate();
    assert_eq!(kit(), second, "nobody has left this one");
}

#[test]
fn a_key_rotation_replaces_the_emergency_kit() {
    let f = fixture();
    let a = f.sample();
    block_on(a.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let proof = || AccessProof::Password(SecretString::from(f.password()));
    let kit_login = |kit: &str| {
        let n = f.fresh();
        let r = block_on(n.onboarding().login_with_emergency_kit(
            SecretString::from(kit),
            SecretString::from(f.password()),
            device("Spare laptop"),
        ));
        (r, n.status().lock)
    };

    let old = block_on(a.account().emergency_kit(proof())).unwrap();
    assert_eq!(key_of(old.secret_key.expose()), key_of(f.kit()));
    assert!(
        format!("{old:?}").contains("hidden"),
        "the kit's key never shows in Debug"
    );
    assert!(matches!(
        block_on(
            a.account()
                .emergency_kit(AccessProof::Password(SecretString::from("not it")))
        ),
        Err(ClientError::WrongPassword { .. })
    ));
    assert_eq!(block_on(a.account().rotation_state()).unwrap(), None);
    assert!(matches!(
        block_on(a.account().confirm_rotation_kit()),
        Err(ClientError::InvalidState { .. })
    ));

    let progress = block_on(a.account().rotate_keys(stay(&*a, None), proof())).unwrap();
    assert!(!progress.kit_confirmed);
    let open = block_on(a.account().rotation_state()).unwrap().unwrap();
    assert!(!open.kit_confirmed);
    assert!(
        matches!(
            block_on(a.account().confirm_rotation_kit()),
            Err(ClientError::InvalidState { .. })
        ),
        "the new kit must be shown before it is confirmed"
    );

    let new = block_on(a.account().emergency_kit(proof())).unwrap();
    assert_ne!(
        key_of(new.secret_key.expose()),
        key_of(old.secret_key.expose())
    );
    assert_eq!(new.account_id, old.account_id);
    assert_eq!(new.genesis_hash, old.genesis_hash);
    assert_eq!(new.server_urls, old.server_urls);
    assert!(
        key_of(new.link.expose()).contains(&key_of(new.secret_key.expose())),
        "the QR link carries the new key"
    );
    // Resuming the open rotation makes no second new kit.
    assert!(
        !block_on(a.account().rotate_keys(stay(&*a, None), proof()))
            .unwrap()
            .kit_confirmed
    );
    assert_eq!(
        key_of(
            block_on(a.account().emergency_kit(proof()))
                .unwrap()
                .secret_key
                .expose()
        ),
        key_of(new.secret_key.expose()),
        "resuming did not replace the new kit"
    );

    // The old kit no longer opens the account; the client cannot tell it
    // from a wrong password.
    let (old_login, lock) = kit_login(f.kit());
    assert!(
        matches!(old_login, Err(ClientError::WrongPassword { .. })),
        "{old_login:?}"
    );
    assert_eq!(lock, LockState::NoAccount);
    let (new_login, _) = kit_login(new.secret_key.expose());
    assert!(new_login.unwrap().is_unlocked());
    let (link_login, _) = kit_login(new.link.expose());
    assert!(link_login.unwrap().is_unlocked(), "the kit link works too");

    // Another device of the account sees the open rotation and the same
    // new kit.
    let b = f.sample();
    block_on(b.unlock_with_password(SecretString::from(f.password()))).unwrap();
    assert!(block_on(b.account().rotation_state()).unwrap().is_some());

    let done = block_on(a.account().confirm_rotation_kit()).unwrap();
    assert!(done.kit_confirmed);
    assert_eq!(block_on(a.account().rotation_state()).unwrap(), None);
    assert_eq!(block_on(b.account().rotation_state()).unwrap(), None);
    assert!(matches!(
        block_on(a.account().confirm_rotation_kit()),
        Err(ClientError::InvalidState { .. })
    ));
    let (still_old, _) = kit_login(f.kit());
    assert!(matches!(still_old, Err(ClientError::WrongPassword { .. })));
}

/// Input is checked before anything is sent: a short new password is
/// refused whatever the code (`Onboarding::login_with_recovery_code`).
#[test]
fn a_short_new_password_is_refused_before_the_code_is_tried() {
    let f = fixture();
    for (code, locked) in [
        (f.recovery_code(), false),
        ("WRONG-CODE", false),
        (f.recovery_code(), true),
        ("WRONG-CODE", true),
    ] {
        let c = if locked { f.sample() } else { f.fresh() };
        let new_device = (!locked).then(|| NewDevice {
            kit: SecretString::from(f.kit()),
            device: device("Borrowed laptop"),
        });
        let err = block_on(c.onboarding().login_with_recovery_code(
            new_device,
            SecretString::from(code),
            SecretString::from("short"),
        ))
        .unwrap_err();
        assert!(
            matches!(err, ClientError::PasswordTooShort { min } if min >= 8),
            "{code}, locked {locked}: {err:?}"
        );
        assert!(!c.status().is_unlocked());
    }
    // The code still works afterwards: nothing was spent or counted.
    let c = f.sample();
    block_on(c.onboarding().login_with_recovery_code(
        None,
        SecretString::from(f.recovery_code()),
        SecretString::from("a brand new master password"),
    ))
    .unwrap();
}

/// Like a password unlock, a recovery login ends the suspension of PIN
/// and passkey unlock after an idle lock with `LockRequirePassword`.
#[test]
fn a_recovery_login_ends_the_suspension_of_quick_unlock() {
    let f = fixture();
    let c = f.sample();
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    block_on(c.account().set_pin(SecretString::from("13579024"), pw())).unwrap();
    let mut s = block_on(c.settings().get()).unwrap();
    s.timeout_action = TimeoutAction::LockRequirePassword;
    let timeout = u64::from(s.lock_timeout_secs);
    block_on(c.settings().set(s)).unwrap();
    f.advance(timeout);
    assert_eq!(c.status().lock, LockState::Locked);
    assert!(!block_on(c.account().unlock_methods()).unwrap().pin);
    block_on(c.onboarding().login_with_recovery_code(
        None,
        SecretString::from(f.recovery_code()),
        SecretString::from("a brand new master password"),
    ))
    .unwrap();
    assert!(block_on(c.account().unlock_methods()).unwrap().pin);
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_pin(SecretString::from("13579024"))).unwrap();
}

/// A recovery login checks the code against the recovery envelope from
/// bootstrap first: a wrong code fails there, before anything reaches the
/// identity login, so wrong codes count toward no server limit (the code
/// is 32 random bytes). On a new device the right code then leads to the
/// identity login, which counts toward the server's limit for the account
/// (`spec/api.md` §1.6: 10 per minute, then a pause of up to 15 minutes):
/// beyond it even the right code gets `RateLimited` (ADR 0125, SCR-08).
#[test]
fn recovery_logins_on_new_devices_are_rate_limited() {
    let f = fixture();
    let attempt = |code: &str| {
        let c = f.fresh();
        let r = block_on(c.onboarding().login_with_recovery_code(
            Some(NewDevice {
                kit: SecretString::from(f.kit()),
                device: device("Borrowed laptop"),
            }),
            SecretString::from(code),
            SecretString::from("a brand new master password"),
        ));
        (r, c.status().lock)
    };
    for i in 0..12 {
        let (r, lock) = attempt(&format!("WRONG-{i:05}"));
        assert_eq!(
            r.unwrap_err(),
            ClientError::BadCredentials,
            "wrong code {i}"
        );
        assert_eq!(lock, LockState::NoAccount);
    }
    let mut answers = Vec::new();
    for _ in 0..30 {
        let (r, lock) = attempt(f.recovery_code());
        let limited = matches!(r, Err(ClientError::RateLimited { .. }));
        if limited {
            assert_eq!(lock, LockState::NoAccount);
        }
        answers.push(r.map(|s| s.lock));
        if limited {
            break;
        }
    }
    let first_limit = answers
        .iter()
        .position(|a| matches!(a, Err(ClientError::RateLimited { .. })))
        .expect("the server limits identity logins");
    assert!(first_limit >= 3, "a few logins are allowed: {answers:?}");
    assert!(
        answers[..first_limit]
            .iter()
            .all(|a| *a == Ok(LockState::Unlocked))
    );
    match &answers[first_limit] {
        Err(ClientError::RateLimited { retry_after_secs }) => assert!(*retry_after_secs > 0),
        other => panic!("{other:?}"),
    }
    // After the longest pause the right code works.
    f.advance(15 * 60);
    assert_eq!(
        attempt(f.recovery_code()).0.unwrap().lock,
        LockState::Unlocked
    );
}

/// Recovery on a device that is already in the account (ADR 0125,
/// `spec/protocol.md` §4.4). An active device whose keys open under the
/// recovered URK keeps its `device_id`: it needs no identity login, so the
/// server sees no attempt and a series of wrong codes does not block the
/// right one, and no device entry is added. A revoked device enrols anew
/// and leaves its old id revoked; a device that missed a rotation enrols
/// anew and revokes its old id, which is still active.
#[test]
fn a_recovery_login_on_an_enrolled_device_keeps_its_device_id() {
    let f = fixture();
    let new_pw = "a brand new master password";
    let recover = |c: &dyn Client, code: &str| {
        block_on(c.onboarding().login_with_recovery_code(
            None,
            SecretString::from(code),
            SecretString::from(new_pw),
        ))
    };
    let ids = |c: &dyn Client| -> Vec<(pr_client::DeviceId, bool)> {
        block_on(c.devices().list())
            .unwrap()
            .into_iter()
            .map(|d| (d.id, d.revoked))
            .collect()
    };

    // Kept id.
    let c = f.sample();
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let id = c.status().account.unwrap().device_id;
    let before = ids(&*c);
    block_on(c.lock()).unwrap();
    for i in 0..12 {
        assert_eq!(
            recover(&*c, &format!("WRONG-{i:05}")).unwrap_err(),
            ClientError::BadCredentials,
            "wrong code {i}: checked here, not counted by the server"
        );
    }
    let st = recover(&*c, f.recovery_code()).unwrap();
    assert!(st.is_unlocked());
    assert_eq!(st.account.unwrap().device_id, id);
    assert_eq!(ids(&*c), before, "no device entry added");
    // No identity login, so more logins than the server's limit for
    // identity logins in one minute all work.
    for i in 0..12 {
        block_on(c.lock()).unwrap();
        let st = recover(&*c, f.recovery_code()).unwrap_or_else(|e| panic!("login {i}: {e:?}"));
        assert_eq!(st.account.unwrap().device_id, id);
    }

    // A revoked device enrols anew; its old id stays revoked, once.
    let x = f.fresh();
    block_on(x.onboarding().login_with_recovery_code(
        Some(NewDevice {
            kit: SecretString::from(f.kit()),
            device: device("Phone X"),
        }),
        SecretString::from(f.recovery_code()),
        SecretString::from(new_pw),
    ))
    .unwrap();
    let x_old = x.status().account.unwrap().device_id;
    block_on(x.lock()).unwrap();
    let proof = || AccessProof::Password(SecretString::from(new_pw));
    block_on(c.devices().revoke(
        x_old.clone(),
        WasUnlocked::No,
        stay(&*c, Some(&x_old)),
        proof(),
    ))
    .unwrap();
    let st = recover(&*x, f.recovery_code()).unwrap();
    let x_new = st.account.unwrap().device_id;
    assert_ne!(x_new, x_old, "a revoked id is never re-added");
    let seen = ids(&*x);
    assert_eq!(
        seen.iter().filter(|(d, _)| *d == x_old).collect::<Vec<_>>(),
        [&(x_old.clone(), true)]
    );
    assert_eq!(
        seen.iter().filter(|(d, _)| *d == x_new).collect::<Vec<_>>(),
        [&(x_new.clone(), false)]
    );

    // A device that missed a rotation enrols anew and revokes its old id,
    // which the rotation kept active.
    let y = f.fresh();
    block_on(y.onboarding().login_with_emergency_kit(
        SecretString::from(f.kit()),
        SecretString::from(new_pw),
        device("Phone Y"),
    ))
    .unwrap();
    let y_old = y.status().account.unwrap().device_id;
    block_on(y.lock()).unwrap();
    block_on(c.account().rotate_keys(stay(&*c, None), proof())).unwrap();
    let code = block_on(c.account().create_recovery_code(proof())).unwrap();
    let st = recover(&*y, code.expose()).unwrap();
    let y_new = st.account.unwrap().device_id;
    assert_ne!(y_new, y_old);
    for list in [ids(&*y), ids(&*c)] {
        assert!(list.contains(&(y_old.clone(), true)), "{list:?}");
        assert!(list.contains(&(y_new.clone(), false)), "{list:?}");
    }
}

/// A kit login on a new device opens the password envelope the server
/// holds now: after a password change or a recovery login on another
/// device, the new password opens it and the old one does not
/// (`spec/protocol.md` §4.4, `PUT /v1/account/envelope`). Critique round
/// 4, m3.
#[test]
fn a_kit_login_needs_the_password_set_last_on_any_device() {
    let f = fixture();
    let kit_login = |pw: &str| {
        block_on(f.fresh().onboarding().login_with_emergency_kit(
            SecretString::from(f.kit()),
            SecretString::from(pw),
            device("New laptop"),
        ))
        .map(|s| s.lock)
    };
    let a = f.sample();
    block_on(a.unlock_with_password(SecretString::from(f.password()))).unwrap();
    // A password change on one device.
    block_on(a.account().change_password(
        SecretString::from(f.password()),
        SecretString::from("a changed master password"),
    ))
    .unwrap();
    assert!(matches!(
        kit_login(f.password()).unwrap_err(),
        ClientError::WrongPassword { .. }
    ));
    assert_eq!(
        kit_login("a changed master password").unwrap(),
        LockState::Unlocked
    );
    // A recovery login after the password was forgotten.
    block_on(a.lock()).unwrap();
    block_on(a.onboarding().login_with_recovery_code(
        None,
        SecretString::from(f.recovery_code()),
        SecretString::from("the recovered master password"),
    ))
    .unwrap();
    assert!(matches!(
        kit_login("a changed master password").unwrap_err(),
        ClientError::WrongPassword { .. }
    ));
    assert_eq!(
        kit_login("the recovered master password").unwrap(),
        LockState::Unlocked
    );
}

/// A device enrolled by a recovery login appears in the list of every
/// other device of the account, once, and a revocation on one device shows
/// on the others: the list is the account chain (`spec/protocol.md` §4.4,
/// `device_add_recovery`). Critique round 4, m2 (mutant E01).
#[test]
fn a_device_enrolled_elsewhere_is_in_every_device_list() {
    let f = fixture();
    let recover = |name: &str| {
        let c = f.fresh();
        block_on(c.onboarding().login_with_recovery_code(
            Some(NewDevice {
                kit: SecretString::from(f.kit()),
                device: device(name),
            }),
            SecretString::from(f.recovery_code()),
            SecretString::from("a brand new master password"),
        ))
        .unwrap();
        c
    };
    let x = recover("Phone X");
    let x_id = x.status().account.unwrap().device_id;
    let l = f.sample();
    block_on(l.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let in_list = |c: &dyn Client| -> Vec<pr_client::Device> {
        block_on(c.devices().list())
            .unwrap()
            .into_iter()
            .filter(|d| d.id == x_id)
            .collect()
    };
    let seen = in_list(&*l);
    assert_eq!(seen.len(), 1, "X is in L's list, once: {seen:?}");
    assert!(!seen[0].this_device && !seen[0].revoked);
    assert_eq!(seen[0].name, "Phone X");
    // Revoked on L; another device enrolled later sees it revoked.
    let proof = AccessProof::Password(SecretString::from(f.password()));
    // "Revoke only", so the recovery code stays valid for Y.
    block_on(
        l.devices()
            .revoke(x_id.clone(), WasUnlocked::No, stay(&*l, Some(&x_id)), proof),
    )
    .unwrap();
    let y = recover("Phone Y");
    let seen = in_list(&*y);
    assert_eq!(seen.len(), 1);
    assert!(seen[0].revoked, "Y sees X revoked: {seen:?}");
}
