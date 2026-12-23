// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! TOTP, generator, health, templates, settings, devices, sync, sharing,
//! transfer, diagnostics, sigils, account security.

use pr_client::{
    AccessProof, ClientError, DiagOutcome, DiagStep, ExportFormat, ExportRequest, FieldKind,
    ImportChoice, ImportEntryStatus, ImportFormat, ImportRequest, ListFilter, ListView, MatchMode,
    NotFoundKind, PasskeyCreateRequest, PasskeyGetRequest, PassphraseOptions, PasswordOptions,
    PlatformKeyAssertion, SecretBytes, SecretString, SigilKind, TimeoutAction, UserVerification,
    UsernameOptions, WasUnlocked,
};

use crate::{Scenario, block_on, fixture, item, pw, stay, unlocked};

#[test]
fn totp_codes_and_setup() {
    let c = unlocked();
    let codes = block_on(c.vault().list(ListFilter {
        view: ListView::Codes,
        ..ListFilter::default()
    }))
    .unwrap();
    let item = codes.iter().find(|i| !i.reprompt).unwrap();
    let code = block_on(c.totp().code(item.id.clone())).unwrap();
    assert_eq!(code.code.len(), 6);
    assert!(code.code.expose().bytes().all(|b| b.is_ascii_digit()));
    assert!(code.remaining >= 1 && code.remaining <= code.period);
    let note = block_on(c.vault().list(ListFilter {
        view: ListView::Notes,
        ..ListFilter::default()
    }))
    .unwrap();
    assert!(matches!(
        block_on(c.totp().code(note[0].id.clone())).unwrap_err(),
        ClientError::NotFound { .. }
    ));
    let setup = block_on(c.totp().parse_setup(SecretString::from(
        "otpauth://totp/Example:alice@mail.test?secret=JBSWY3DPEHPK3PXP&issuer=Example&digits=8&period=60",
    )))
    .unwrap();
    assert_eq!(
        (
            setup.issuer.as_deref(),
            setup.account.as_deref(),
            setup.digits,
            setup.period
        ),
        (Some("Example"), Some("alice@mail.test"), 8, 60)
    );
    for bad in [
        "otpauth://hotp/x?secret=AAAA",
        "otpauth://totp/x?secret=not*base32",
        "otpauth://totp/x?issuer=y",
        "otpauth://totp/x?secret=AAAA&digits=12",
    ] {
        assert!(
            block_on(c.totp().parse_setup(SecretString::from(bad))).is_err(),
            "{bad}"
        );
    }
}

#[test]
fn generator_respects_options() {
    let c = unlocked();
    let g = c.generator();
    let p = block_on(g.password(PasswordOptions {
        length: 40,
        symbols: false,
        ..PasswordOptions::default()
    }))
    .unwrap();
    assert_eq!(p.len(), 40);
    assert!(p.expose().chars().all(char::is_alphanumeric));
    assert!(
        p.expose().chars().any(|c| c.is_ascii_digit())
            && p.expose().chars().any(|c| c.is_ascii_uppercase())
    );
    let easy = block_on(g.password(PasswordOptions {
        length: 128,
        easy_to_type: true,
        ..PasswordOptions::default()
    }))
    .unwrap();
    assert!(!easy.expose().contains(['l', '1', 'I', 'O', '0']));
    assert!(
        block_on(g.password(PasswordOptions {
            length: 4,
            ..PasswordOptions::default()
        }))
        .is_err()
    );
    let none = PasswordOptions {
        uppercase: false,
        lowercase: false,
        digits: false,
        symbols: false,
        ..PasswordOptions::default()
    };
    assert!(block_on(g.password(none)).is_err());
    let phrase = block_on(g.passphrase(PassphraseOptions {
        words: 4,
        separator: ".".into(),
        capitalize: true,
        include_number: true,
    }))
    .unwrap();
    assert_eq!(phrase.expose().split('.').count(), 4);
    assert!(
        phrase
            .expose()
            .split('.')
            .all(|w| w.starts_with(|c: char| c.is_uppercase()))
    );
    assert!(phrase.expose().chars().any(|c| c.is_ascii_digit()));
    assert!(
        block_on(g.passphrase(PassphraseOptions {
            words: 2,
            ..PassphraseOptions::default()
        }))
        .is_err()
    );
    let plus = block_on(g.username(UsernameOptions::PlusAddress {
        email: "kim@mail.test".into(),
    }))
    .unwrap();
    assert!(plus.starts_with("kim+") && plus.ends_with("@mail.test"));
    assert!(
        block_on(g.username(UsernameOptions::CatchAll {
            domain: "mine.test".into()
        }))
        .unwrap()
        .ends_with("@mine.test")
    );
    assert!(
        block_on(g.username(UsernameOptions::PlusAddress {
            email: "nope".into()
        }))
        .is_err()
    );
    assert!(
        !block_on(g.username(UsernameOptions::RandomWord))
            .unwrap()
            .is_empty()
    );
    let history = block_on(g.history()).unwrap();
    assert!(history.len() >= 4);
    assert!(
        history
            .windows(2)
            .all(|w| w[0].created_at >= w[1].created_at)
    );
}

#[test]
fn health_report_finds_weak_and_reused_passwords() {
    let c = fixture().seeded(Scenario::HealthFindings);
    let r = block_on(c.health().report()).unwrap();
    assert!(r.checked > 0 && r.score < 100);
    for name in ["Shop", "News"] {
        assert!(r.weak.iter().any(|i| i.name == name), "{name} is weak");
    }
    let group = r
        .reused
        .iter()
        .find(|g| g.iter().any(|i| i.name == "Shop"))
        .expect("Shop's password is reused");
    assert!(group.iter().any(|i| i.name == "News"));
    assert!(r.reused.iter().all(|g| g.len() > 1));
    assert!(
        r.no_second_factor.iter().any(|i| i.name == "Mail"),
        "a login with an address but neither TOTP nor passkey"
    );
    assert!(r.compromised.is_none(), "breach check is opt-in");
}

#[test]
fn templates_cover_the_spec() {
    let c = fixture().fresh();
    let t = block_on(c.templates().list()).unwrap();
    for id in [
        "login",
        "card",
        "identity",
        "note",
        "ssh_key",
        "wifi",
        "license",
        "bank_account",
        "id_document",
        "api_access",
        "custom",
    ] {
        assert!(t.iter().any(|x| x.id == id), "{id}");
    }
    let login = t.iter().find(|x| x.id == "login").unwrap();
    assert!(login.has_uris);
    assert!(
        login
            .fields
            .iter()
            .any(|f| f.kind == FieldKind::Password && f.sensitive)
    );
}

#[test]
fn settings_are_validated() {
    let c = unlocked();
    let mut s = block_on(c.settings().get()).unwrap();
    s.lock_timeout_secs = 1800;
    assert_eq!(
        block_on(c.settings().set(s.clone()))
            .unwrap()
            .lock_timeout_secs,
        1800
    );
    s.lock_timeout_secs = 5;
    assert!(block_on(c.settings().set(s.clone())).is_err());
    s.lock_timeout_secs = 900;
    s.timeout_action = TimeoutAction::LockRequirePassword;
    s.default_match_mode = MatchMode::Domain;
    let saved = block_on(c.settings().set(s.clone())).unwrap();
    assert_eq!(saved.timeout_action, TimeoutAction::LockRequirePassword);
    assert_eq!(saved.default_match_mode, MatchMode::Domain);
    assert!(!saved.server_urls.is_empty(), "the account's endpoints");
    let mut bad = s.clone();
    bad.equivalent_domains = vec![vec!["only-one.test".into()]];
    assert!(block_on(c.settings().set(bad)).is_err());
    for urls in [
        Vec::new(),
        vec!["http://vault.home.test".to_owned()],
        vec!["https://vault.home.test/path".to_owned()],
        vec!["https://a.test".to_owned(); 9],
    ] {
        let mut bad = s.clone();
        bad.server_urls = urls;
        assert!(block_on(c.settings().set(bad)).is_err());
    }
    let mut two = s;
    two.server_urls = vec!["https://b.test:8443".into(), "https://a.test".into()];
    assert_eq!(
        block_on(c.settings().set(two.clone())).unwrap().server_urls,
        two.server_urls
    );
}

/// "Revoke only" leaves the recovery code valid; a device on which it was
/// typed could still enrol a helper through the identity login, so the
/// outcome tells the UI to offer a new code (`docs/02` residual risk 9).
/// Critique round 4, m1.
#[test]
fn revoke_only_offers_a_new_recovery_code_while_one_is_set_up() {
    let f = fixture();
    let c = f.sample();
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let others: Vec<_> = block_on(c.devices().list())
        .unwrap()
        .into_iter()
        .filter(|d| !d.this_device)
        .map(|d| d.id)
        .collect();
    assert!(
        others.len() >= 2,
        "the sample account has two other devices"
    );
    assert!(block_on(c.account().has_recovery_code()).unwrap());
    let out = block_on(c.devices().revoke(
        others[0].clone(),
        WasUnlocked::No,
        stay(&*c, Some(&others[0])),
        pw(),
    ))
    .unwrap();
    assert!(!out.rotation_started);
    assert!(out.offer_new_recovery_code);
    // The offer taken: a new code replaces the old one everywhere.
    block_on(c.account().create_recovery_code(pw())).unwrap();
    block_on(c.lock()).unwrap();
    assert_eq!(
        block_on(c.onboarding().login_with_recovery_code(
            None,
            SecretString::from(f.recovery_code()),
            SecretString::from("a brand new master password"),
        ))
        .unwrap_err(),
        ClientError::BadCredentials
    );
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    // Without a code there is nothing to offer.
    block_on(c.account().remove_recovery_code(pw())).unwrap();
    let out = block_on(c.devices().revoke(
        others[1].clone(),
        WasUnlocked::No,
        stay(&*c, Some(&others[1])),
        pw(),
    ))
    .unwrap();
    assert!(!out.offer_new_recovery_code);
}

/// SCR-15: the user sees every device that can stay, with its origin, and
/// only the confirmed ones stay. A list that is wrong or out of date changes
/// nothing.
#[test]
fn only_the_confirmed_devices_stay() {
    let c = unlocked();
    let active = |c: &dyn pr_client::Client| {
        let mut ids: Vec<_> = block_on(c.devices().list())
            .unwrap()
            .into_iter()
            .filter(|d| !d.revoked)
            .map(|d| d.id)
            .collect();
        ids.sort();
        ids
    };
    let all = active(&*c);
    let preview = block_on(c.devices().stay_preview(None)).unwrap();
    let mut listed: Vec<_> = preview
        .devices
        .iter()
        .map(|d| d.device.id.clone())
        .collect();
    listed.sort();
    assert_eq!(listed, all);
    assert!(preview.devices.iter().all(|d| d.stays == d.doubt.is_none()));
    let this = preview
        .devices
        .iter()
        .find(|d| d.device.this_device)
        .unwrap()
        .device
        .id
        .clone();
    let gone = all.iter().find(|d| **d != this).unwrap().clone();
    let without = block_on(c.devices().stay_preview(Some(gone.clone()))).unwrap();
    assert!(without.devices.iter().all(|d| d.device.id != gone));
    assert!(block_on(c.devices().stay_preview(Some(this.clone()))).is_err());

    // Lists with the removed device, without this one, or of another state.
    let mut old = without.suggested();
    old.head_seq += 1;
    let mut with_gone = without.suggested();
    with_gone.remaining.push(gone.clone());
    let mut without_this = without.suggested();
    without_this.remaining.retain(|d| *d != this);
    let revoke = |stay, was| block_on(c.devices().revoke(gone.clone(), was, stay, pw()));
    for was in [WasUnlocked::No, WasUnlocked::Yes] {
        assert_eq!(
            revoke(old.clone(), was).unwrap_err(),
            ClientError::DevicesChanged
        );
        for bad in [&with_gone, &without_this] {
            assert!(matches!(
                revoke(bad.clone(), was),
                Err(ClientError::InvalidInput { .. })
            ));
        }
    }
    assert_eq!(active(&*c), all, "nothing changed");

    // Only this device confirmed: the others go with the revoked one.
    let mut only_this = without.suggested();
    only_this.remaining = vec![this.clone()];
    assert!(!revoke(only_this, WasUnlocked::No).unwrap().rotation_started);
    assert_eq!(active(&*c), [this]);
}

#[test]
fn devices_and_revocation() {
    let c = unlocked();
    let devices = block_on(c.devices().list()).unwrap();
    let this = devices.iter().find(|d| d.this_device).unwrap();
    assert_eq!(
        Some(&this.id),
        c.status().account.as_ref().map(|a| &a.device_id)
    );
    assert!(
        block_on(c.devices().revoke(
            this.id.clone(),
            WasUnlocked::No,
            stay(&*c, Some(&this.id)),
            pw()
        ))
        .is_err()
    );
    let other = devices.iter().find(|d| !d.this_device).unwrap();
    let out = block_on(c.devices().revoke(
        other.id.clone(),
        WasUnlocked::Unsure,
        stay(&*c, Some(&other.id)),
        pw(),
    ))
    .unwrap();
    assert!(out.rotation_started && !out.change_passwords.is_empty());
    assert!(
        !out.offer_new_recovery_code,
        "the rotation dropped the code"
    );
    assert!(
        block_on(c.devices().list())
            .unwrap()
            .iter()
            .any(|d| d.id == other.id && d.revoked)
    );
    assert!(
        block_on(c.devices().revoke(
            other.id.clone(),
            WasUnlocked::No,
            stay(&*c, Some(&other.id)),
            pw()
        ))
        .is_err()
    );
    block_on(c.devices().rename_this_device("Work laptop")).unwrap();
    assert!(
        block_on(c.devices().list())
            .unwrap()
            .iter()
            .any(|d| d.this_device && d.name == "Work laptop")
    );
    assert!(block_on(c.devices().rename_this_device("  ")).is_err());
    assert!(block_on(c.devices().rename_this_device(&"x".repeat(65))).is_err());
    for bad in ["a\nb", "a\u{1b}[2K", "a\u{7f}", "a\u{85}b", "a\u{202e}b"] {
        assert_eq!(
            block_on(c.devices().rename_this_device(bad)).unwrap_err(),
            ClientError::invalid("name", pr_client::InvalidReason::Malformed),
            "{bad:?}"
        );
    }
    let log = block_on(c.account().security_log()).unwrap();
    assert!(
        log.iter()
            .any(|e| e.kind == pr_client::SecurityEventKind::DeviceRevoked)
    );
}

#[test]
fn sync_pushes_the_outbox() {
    let c = fixture().seeded(Scenario::PendingWrite);
    assert!(item(&*c, "Mail").pending);
    let before = block_on(c.sync().state()).unwrap();
    assert!(before.pending_writes > 0 && before.server_identity_ok);
    assert_eq!(
        block_on(c.sync().reanchor_preview())
            .unwrap()
            .local_changes_lost,
        before.pending_writes
    );
    let report = block_on(c.sync().now()).unwrap();
    assert_eq!(report.pushed, before.pending_writes);
    let after = block_on(c.sync().state()).unwrap();
    assert_eq!(after.pending_writes, 0);
    assert!(after.last_ok.is_some());
    assert!(
        block_on(c.vault().list(ListFilter::default()))
            .unwrap()
            .iter()
            .all(|i| !i.pending)
    );
    assert!(matches!(
        block_on(c.sync().reanchor(SecretString::from("wrong"))).unwrap_err(),
        ClientError::WrongPassword { .. }
    ));
}

/// `08` §4.7: "take over server state" exports the local changes first,
/// and that export can be read back.
#[test]
fn reanchor_returns_a_safety_export_that_imports_again() {
    let c = fixture().seeded(Scenario::PendingWrite);
    let lost = block_on(c.sync().reanchor_preview())
        .unwrap()
        .local_changes_lost;
    assert!(lost > 0);
    let password = || SecretString::from(fixture().password());
    let out = block_on(c.sync().reanchor(password())).unwrap();
    assert_eq!(out.status.pending_writes, 0);
    let export = out.safety_export.expect("local changes were exported");
    let guesses = block_on(c.transfer().detect(export.content.clone())).unwrap();
    assert_eq!(guesses[0].format, ImportFormat::PassReachEncrypted);
    let request = |pw: Option<&str>| ImportRequest {
        content: export.content.clone(),
        format: Some(ImportFormat::PassReachEncrypted),
        password: pw.map(SecretString::from),
    };
    assert!(matches!(
        block_on(c.transfer().plan_import(request(None))),
        Err(ClientError::InvalidInput { .. })
    ));
    assert_eq!(
        block_on(c.transfer().plan_import(request(Some("wrong password!")))).unwrap_err(),
        ClientError::WrongFilePassword
    );
    let plan = block_on(
        c.transfer()
            .plan_import(request(Some(fixture().password()))),
    )
    .unwrap();
    assert_eq!(plan.entries.len() as u32, lost);
    assert!(plan.entries.iter().any(|e| e.name == "Mail"));
}

#[test]
fn passkeys_follow_the_origin_rules_and_verify_the_user() {
    let c = unlocked();
    let req = |rp: &str, uv: UserVerification, proof: Option<AccessProof>| PasskeyCreateRequest {
        rp_id: rp.into(),
        rp_name: "Site".into(),
        user_name: "me".into(),
        user_handle: vec![1, 2, 3],
        challenge: vec![9; 32],
        item_id: None,
        user_verification: uv,
        proof,
        replace: Vec::new(),
    };
    let origin = |s: &str| pr_client::Origin::parse(s).unwrap();
    let pref = UserVerification::Preferred;
    assert!(
        block_on(c.passkeys().create(
            req("site.test", pref, None),
            origin("http://login.site.test")
        ))
        .is_err(),
        "https only"
    );
    assert!(
        block_on(c.passkeys().create(
            req("other.test", pref, None),
            origin("https://login.site.test")
        ))
        .is_err()
    );
    assert!(
        block_on(
            c.passkeys()
                .create(req("test", pref, None), origin("https://site.test"))
        )
        .is_err(),
        "no public suffix"
    );
    // The UV flag (bit 2 of the flags byte after the 32-byte RP id hash)
    // comes from a real check, never from the caller.
    let uv = |data: &[u8]| data[32] & 0x04 != 0;
    assert_eq!(
        block_on(c.passkeys().create(
            req("site.test", UserVerification::Required, None),
            origin("https://login.site.test")
        ))
        .unwrap_err(),
        ClientError::RepromptRequired
    );
    assert!(matches!(
        block_on(c.passkeys().create(
            req(
                "site.test",
                UserVerification::Required,
                Some(AccessProof::Password(SecretString::from("wrong")))
            ),
            origin("https://login.site.test")
        )),
        Err(ClientError::WrongPassword { .. })
    ));
    let unverified = block_on(c.passkeys().create(
        req("site.test", pref, None),
        origin("https://login.site.test"),
    ))
    .unwrap();
    assert!(!uv(&unverified.authenticator_data));
    let made = block_on(c.passkeys().create(
        req("site.test", UserVerification::Required, Some(pw())),
        origin("https://login.site.test"),
    ))
    .unwrap();
    assert!(uv(&made.authenticator_data));
    let listed = block_on(
        c.passkeys()
            .list("site.test", origin("https://login.site.test")),
    )
    .unwrap();
    assert!(listed.iter().any(|p| p.credential_id == made.credential_id));
    // Another page cannot enumerate the user names stored for site.test.
    for page in ["https://evil.test", "http://site.test"] {
        assert!(matches!(
            block_on(c.passkeys().list("site.test", origin(page))),
            Err(ClientError::InvalidInput { .. })
        ));
    }
    let get = |uv: UserVerification, proof: Option<AccessProof>| PasskeyGetRequest {
        rp_id: "site.test".into(),
        challenge: vec![1; 32],
        credential_id: made.credential_id.clone(),
        user_verification: uv,
        proof,
    };
    let required = UserVerification::Required;
    let a = block_on(
        c.passkeys()
            .get(get(pref, None), origin("https://site.test")),
    )
    .unwrap();
    assert!(!uv(&a.authenticator_data));
    assert_eq!(
        block_on(
            c.passkeys()
                .get(get(required, None), origin("https://site.test"))
        )
        .unwrap_err(),
        ClientError::RepromptRequired
    );
    // The "confirm again" window is not user verification for every
    // ceremony of the next minutes: only a proof in the request is.
    block_on(c.account().confirm_access(pw())).unwrap();
    assert_eq!(
        block_on(
            c.passkeys()
                .get(get(required, None), origin("https://site.test"))
        )
        .unwrap_err(),
        ClientError::RepromptRequired
    );
    let a = block_on(
        c.passkeys()
            .get(get(pref, None), origin("https://site.test")),
    )
    .unwrap();
    assert!(!uv(&a.authenticator_data));
    let a = block_on(
        c.passkeys()
            .get(get(required, Some(pw())), origin("https://site.test")),
    )
    .unwrap();
    assert!(uv(&a.authenticator_data));
    assert!(
        block_on(
            c.passkeys()
                .get(get(pref, None), origin("https://evil.test"))
        )
        .is_err()
    );
}

#[test]
fn passkeys_respect_reprompt_and_trash() {
    let f = fixture();
    let c = f.sample();
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    let c = &*c;
    let bank = item(c, "Bank");
    assert!(bank.reprompt);
    let at = || pr_client::Origin::parse("https://banking.bank.test").unwrap();
    let create = |proof: Option<AccessProof>| PasskeyCreateRequest {
        rp_id: "bank.test".into(),
        rp_name: "Bank".into(),
        user_name: "me".into(),
        user_handle: vec![4, 5, 6],
        challenge: vec![9; 32],
        item_id: Some(bank.id.clone()),
        user_verification: UserVerification::Discouraged,
        proof,
        replace: Vec::new(),
    };
    assert_eq!(
        block_on(c.passkeys().create(create(None), at())).unwrap_err(),
        ClientError::RepromptRequired,
        "no new passkey in a reprompt item without confirmation"
    );
    let made = block_on(c.passkeys().create(create(Some(pw())), at())).unwrap();
    let get = |proof: Option<AccessProof>| PasskeyGetRequest {
        rp_id: "bank.test".into(),
        challenge: vec![2; 32],
        credential_id: made.credential_id.clone(),
        user_verification: UserVerification::Discouraged,
        proof,
    };
    assert_eq!(
        block_on(c.passkeys().get(get(None), at())).unwrap_err(),
        ClientError::RepromptRequired
    );
    block_on(c.passkeys().get(get(Some(pw())), at())).unwrap();
    block_on(c.account().confirm_access(pw())).unwrap();
    block_on(c.passkeys().get(get(None), at())).unwrap();

    // Items in the trash are never used.
    block_on(c.vault().trash(bank.id.clone())).unwrap();
    assert!(matches!(
        block_on(c.passkeys().get(get(Some(pw())), at())),
        Err(ClientError::NotFound { .. })
    ));
    assert!(
        block_on(c.passkeys().list("bank.test", at()))
            .unwrap()
            .iter()
            .all(|p| p.credential_id != made.credential_id)
    );
    assert!(matches!(
        block_on(c.passkeys().create(create(Some(pw())), at())),
        Err(ClientError::InvalidState { .. })
    ));
}

/// SCR-17: a second registration for the same account in the same item
/// replaces the stored passkey only if the request names it.
#[test]
fn a_passkey_is_replaced_only_when_the_request_names_it() {
    let c = unlocked();
    let at = || pr_client::Origin::parse("https://login.site.test").unwrap();
    let req = |handle: u8, item_id: Option<pr_client::ItemId>, replace: &[&String]| {
        PasskeyCreateRequest {
            rp_id: "site.test".into(),
            rp_name: "Site".into(),
            user_name: format!("user{handle}"),
            user_handle: vec![handle; 8],
            challenge: vec![9; 32],
            item_id,
            user_verification: UserVerification::Discouraged,
            proof: None,
            replace: replace.iter().map(|s| (*s).clone()).collect(),
        }
    };
    let stored = || {
        let mut v: Vec<_> = block_on(c.passkeys().list("site.test", at()))
            .unwrap()
            .into_iter()
            .map(|p| (p.item.id, p.credential_id, p.user_handle))
            .collect();
        v.sort_by(|a, b| a.1.cmp(&b.1));
        v
    };
    let first = block_on(c.passkeys().create(req(1, None, &[]), at())).unwrap();
    let id = first.item_id.clone();
    assert_eq!(
        stored(),
        [(id.clone(), first.credential_id.clone(), vec![1; 8])]
    );

    // Not named, or another one named: refused, and nothing changed.
    let before = stored();
    let other_id = "AAAA".to_owned();
    for replace in [&[][..], &[&other_id][..]] {
        assert!(matches!(
            block_on(c.passkeys().create(req(1, Some(id.clone()), replace), at())),
            Err(ClientError::InvalidState { .. })
        ));
        assert_eq!(stored(), before);
    }

    // Another account of the site joins the item without replacing.
    let other = block_on(c.passkeys().create(req(2, Some(id.clone()), &[]), at())).unwrap();
    assert_eq!(stored().len(), 2);

    // The same account in a new item: both stay.
    let copy = block_on(c.passkeys().create(req(1, None, &[]), at())).unwrap();
    assert_ne!(copy.item_id, id);
    assert_eq!(stored().len(), 3);

    // Named: exactly that one is replaced.
    let new = block_on(c.passkeys().create(
        req(
            1,
            Some(id.clone()),
            &[&first.credential_id, &other.credential_id],
        ),
        at(),
    ))
    .unwrap();
    assert_eq!(new.item_id, id);
    let mut ids: Vec<_> = stored().into_iter().map(|p| p.1).collect();
    ids.sort();
    let mut want = vec![
        new.credential_id.clone(),
        other.credential_id.clone(),
        copy.credential_id.clone(),
    ];
    want.sort();
    assert_eq!(ids, want);
    assert!(matches!(
        block_on(c.passkeys().get(
            PasskeyGetRequest {
                rp_id: "site.test".into(),
                challenge: vec![1; 32],
                credential_id: first.credential_id,
                user_verification: UserVerification::Discouraged,
                proof: None,
            },
            at()
        )),
        Err(ClientError::NotFound { .. })
    ));
}

#[test]
fn totp_codes_respect_reprompt() {
    let c = unlocked();
    let c = &*c;
    let made = block_on(c.vault().create(pr_client::ItemDraft {
        template: "login".into(),
        name: "Guarded codes".into(),
        fields: vec![pr_client::FieldDraft::new(
            pr_client::FieldKind::Totp,
            "One-time code",
            "otpauth://totp/X?secret=JBSWY3DPEHPK3PXP",
        )],
        uris: Vec::new(),
        tags: Vec::new(),
        notes: String::new(),
        favorite: false,
        reprompt: true,
        sigil_override: None,
    }))
    .unwrap();
    let id = made.summary.id;
    assert_eq!(
        block_on(c.totp().code(id.clone())).unwrap_err(),
        ClientError::RepromptRequired
    );
    block_on(c.account().confirm_access(pw())).unwrap();
    assert!(block_on(c.totp().code(id)).is_ok());
}

#[test]
fn sharing_lists_the_personal_vault() {
    let c = unlocked();
    let v = block_on(c.sharing().vaults()).unwrap();
    assert!(v.iter().any(|x| x.kind == pr_client::VaultKind::Personal));
    assert!(block_on(c.sharing().contacts()).is_ok());
}

#[test]
fn export_needs_presence_and_import_reports() {
    let c = unlocked();
    let wrong = ExportRequest {
        format: ExportFormat::BitwardenCsv,
        proof: AccessProof::Password(SecretString::from("x")),
        export_password: None,
    };
    assert!(matches!(
        block_on(c.transfer().export(wrong)).unwrap_err(),
        ClientError::WrongPassword { .. }
    ));
    let csv = block_on(c.transfer().export(ExportRequest {
        format: ExportFormat::BitwardenCsv,
        proof: pw(),
        export_password: None,
    }))
    .unwrap();
    assert!(csv.file_name.ends_with(".csv"));
    assert!(format!("{csv:?}").contains("hidden"));
    let guesses = block_on(c.transfer().detect(csv.content.clone())).unwrap();
    assert_eq!(
        guesses.first().map(|g| g.format),
        Some(ImportFormat::BitwardenCsv)
    );
    let short = ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: pw(),
        export_password: Some(SecretString::from("x")),
    };
    assert!(block_on(c.transfer().export(short)).is_err());
    let cxf = block_on(c.transfer().export(ExportRequest {
        format: ExportFormat::Cxf,
        proof: pw(),
        export_password: None,
    }))
    .unwrap();
    assert!(!cxf.content.is_empty());
}

#[test]
fn import_is_planned_then_applied() {
    let c = unlocked();
    let user = item(&*c, "Mail")
        .subtitle
        .expect("Mail shows its user name");
    let file = format!(
        "name,url,username,password\nAlpha,https://alpha.test,a,pw-a\nbroken,line\n,https://beta.test,b,pw-b\nMail,https://www.mail.test,{user},pw-x\n"
    );
    let request = || ImportRequest {
        content: SecretBytes::from(file.as_bytes().to_vec()),
        format: None,
        password: None,
    };
    let before = block_on(c.vault().list(ListFilter::default()))
        .unwrap()
        .len();
    let plan = block_on(c.transfer().plan_import(request())).unwrap();
    assert_eq!(plan.format, ImportFormat::BrowserCsv);
    let status: Vec<&ImportEntryStatus> = plan.entries.iter().map(|e| &e.status).collect();
    assert_eq!(status.len(), 4);
    assert_eq!(status[0], &ImportEntryStatus::New);
    assert!(matches!(status[1], ImportEntryStatus::Unmappable { .. }));
    assert_eq!(
        plan.entries[2].name, "beta.test",
        "the host names a nameless entry"
    );
    assert!(
        matches!(status[3], ImportEntryStatus::Duplicate { existing } if *existing == item(&*c, "Mail").id)
    );
    assert_eq!(
        block_on(c.vault().list(ListFilter::default()))
            .unwrap()
            .len(),
        before,
        "planning writes nothing"
    );
    let report = block_on(
        c.transfer()
            .apply_import(plan.id.clone(), ImportChoice::default()),
    )
    .unwrap();
    assert_eq!(report.imported, 2);
    assert_eq!(report.duplicates_skipped, 1);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].position, 2);
    assert_eq!(
        block_on(c.vault().list(ListFilter::default()))
            .unwrap()
            .len(),
        before + 2
    );
    assert_eq!(
        block_on(c.transfer().apply_import(plan.id, ImportChoice::default())).unwrap_err(),
        ClientError::not_found(NotFoundKind::ImportPlan),
        "a plan is used up"
    );
    let plan = block_on(c.transfer().plan_import(request())).unwrap();
    block_on(c.transfer().discard_import(plan.id.clone())).unwrap();
    assert!(block_on(c.transfer().apply_import(plan.id, ImportChoice::default())).is_err());
    let plan = block_on(c.transfer().plan_import(request())).unwrap();
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_password(SecretString::from(fixture().password()))).unwrap();
    assert!(
        block_on(c.transfer().apply_import(plan.id, ImportChoice::default())).is_err(),
        "locking drops plans and the file values they hold"
    );
    assert!(
        block_on(c.transfer().plan_import(ImportRequest {
            content: SecretBytes::from(b"garbage".to_vec()),
            format: None,
            password: None,
        }))
        .is_err()
    );
    for format in [ImportFormat::BitwardenEncryptedJson, ImportFormat::Kdbx] {
        assert!(format.needs_password());
        assert!(matches!(
            block_on(c.transfer().plan_import(ImportRequest {
                content: SecretBytes::from(b"x".to_vec()),
                format: Some(format),
                password: None,
            })),
            Err(ClientError::InvalidInput { .. })
        ));
    }
}

#[test]
fn an_encrypted_export_imports_again() {
    let c = unlocked();
    let export = block_on(c.transfer().export(ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: pw(),
        export_password: Some(SecretString::from("an export password")),
    }))
    .unwrap();
    let plan = block_on(c.transfer().plan_import(ImportRequest {
        content: export.content,
        format: None,
        password: Some(SecretString::from("an export password")),
    }))
    .unwrap();
    assert_eq!(plan.format, ImportFormat::PassReachEncrypted);
    let n = block_on(c.vault().list(ListFilter::default()))
        .unwrap()
        .len();
    assert!(plan.entries.len() >= n, "every item outside the trash");
    assert!(
        plan.entries
            .iter()
            .all(|e| matches!(e.status, ImportEntryStatus::Duplicate { .. })),
        "all already in the vault"
    );
}

#[test]
fn diagnostics_report_every_step() {
    let c = unlocked();
    let url = c.status().account.unwrap().server_urls[0].clone();
    let ok = block_on(c.diagnostics().check_server(&url)).unwrap();
    assert_eq!(ok.len(), 7);
    assert!(
        ok.iter()
            .all(|r| !matches!(r.outcome, DiagOutcome::Failed { .. }))
    );
    let bad = block_on(c.diagnostics().check_server("https://unknown-host.invalid")).unwrap();
    let first_fail = bad
        .iter()
        .position(|r| matches!(r.outcome, DiagOutcome::Failed { .. }))
        .unwrap();
    assert_eq!(bad[first_fail].step, DiagStep::Dns);
    assert!(
        bad[first_fail + 1..]
            .iter()
            .all(|r| r.outcome == DiagOutcome::Skipped)
    );
    assert!(block_on(c.diagnostics().check_server("not a url")).is_err());
}

#[test]
fn sigils_are_deterministic_and_checked() {
    let c = fixture().fresh();
    let a = c.sigil(SigilKind::Web, "login.shop.test", 48).unwrap();
    assert_eq!(
        a,
        c.sigil(SigilKind::Web, "shop.test", 48).unwrap(),
        "web sigils use the registrable domain"
    );
    assert_ne!(a, c.sigil(SigilKind::Web, "mail.test", 48).unwrap());
    assert!(c.sigil(SigilKind::Item, "not-hex", 48).is_err());
    assert!(c.sigil(SigilKind::Item, &"ab".repeat(16), 48).is_ok());
    assert!(c.sigil(SigilKind::App, "com.example.app", 48).is_ok());
    assert!(c.sigil(SigilKind::Web, "x.test", 0).is_err());
    let s = fixture().sample();
    assert_ne!(
        s.home_seal(64, true).unwrap(),
        s.home_seal(64, false).unwrap(),
        "themes differ"
    );
}

#[test]
fn quick_unlock_methods() {
    let c = unlocked();
    // At least 8 digits or a passphrase of at least 4 words
    // (`spec/protocol.md` §11.2, SCR-08); "6 digits or one word" is gone.
    for (pin, ok) in [
        ("12", false),
        ("135790", false),
        ("1357902", false),
        ("13579024", true),
        ("135790246", true),
        ("1357 9024", false),
        ("Wort", false),
        ("correct horse battery", false),
        ("correct horse battery staple", true),
        ("correct-horse-battery-staple", true),
        ("Tür Ofen Kiefer Halm", true),
        ("correct horse battery 42", false),
        ("correct  horse battery", false),
    ] {
        let r = block_on(c.account().set_pin(SecretString::from(pin), pw()));
        assert_eq!(r.is_ok(), ok, "{pin:?}: {r:?}");
        if !ok {
            assert_eq!(
                r.unwrap_err(),
                ClientError::invalid("pin", pr_client::InvalidReason::OutOfRange),
                "{pin:?}"
            );
        }
    }
    block_on(c.account().remove_pin()).unwrap();
    let m = block_on(c.account().set_pin(SecretString::from("13579024"), pw())).unwrap();
    assert!(m.pin);
    block_on(c.lock()).unwrap();
    assert!(matches!(
        block_on(c.unlock_with_pin(SecretString::from("000000"))).unwrap_err(),
        ClientError::WrongPin { .. }
    ));
    assert!(
        block_on(c.unlock_with_pin(SecretString::from("13579024")))
            .unwrap()
            .is_unlocked()
    );
    // Five wrong PINs delete the PIN slot (`08` §10.1); each answer says
    // how many tries are left.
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
    let methods = block_on(c.account().unlock_methods()).unwrap();
    assert!(!methods.pin);
    assert!(!block_on(c.account().unlock_methods()).unwrap().pin);
    assert_eq!(
        block_on(c.unlock_with_pin(SecretString::from("13579024"))).unwrap_err(),
        ClientError::PinUnavailable
    );
    // Passkey (PRF) unlock.
    block_on(c.unlock_with_password(SecretString::from(fixture().password()))).unwrap();
    let key = || PlatformKeyAssertion {
        credential_id: "cred-1".into(),
        prf_output: SecretBytes::from(vec![7; 32]),
    };
    assert!(
        block_on(c.account().register_platform_key(key(), pw()))
            .unwrap()
            .platform_key
    );
    block_on(c.lock()).unwrap();
    // The PRF output is the key: the right credential with another output
    // neither unlocks nor proves presence.
    let forged = || PlatformKeyAssertion {
        credential_id: "cred-1".into(),
        prf_output: SecretBytes::from(vec![8; 32]),
    };
    assert_eq!(
        block_on(c.unlock_with_platform_key(forged())).unwrap_err(),
        ClientError::PlatformKeyUnavailable
    );
    assert!(
        block_on(c.unlock_with_platform_key(key()))
            .unwrap()
            .is_unlocked()
    );
    assert!(
        block_on(
            c.account()
                .confirm_access(AccessProof::PlatformKey(forged()))
        )
        .is_err()
    );
    let bank = block_on(c.vault().get(item(&*c, "Bank").id)).unwrap();
    let handle = bank
        .fields
        .iter()
        .find_map(|f| match &f.value {
            pr_client::FieldValue::Hidden { handle } => Some(handle.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        block_on(c.vault().reveal(handle)).unwrap_err(),
        ClientError::RepromptRequired,
        "a refused proof opens no window"
    );
    block_on(c.account().confirm_access(AccessProof::PlatformKey(key()))).unwrap();
    block_on(c.account().remove_platform_key()).unwrap();
    block_on(c.lock()).unwrap();
    assert_eq!(
        block_on(c.unlock_with_platform_key(key())).unwrap_err(),
        ClientError::PlatformKeyUnavailable
    );
}

/// Wrong PINs in "confirm again" count toward the PIN slot (`08` §10.1),
/// not toward the master-password pause.
#[test]
fn wrong_pins_in_confirm_access_use_up_the_pin_slot() {
    let c = unlocked();
    block_on(c.account().set_pin(SecretString::from("13579024"), pw())).unwrap();
    let pin = |p: &str| AccessProof::Pin(SecretString::from(p));
    let mut errors = Vec::new();
    for _ in 0..5 {
        errors.push(block_on(c.account().confirm_access(pin("000000"))).unwrap_err());
    }
    assert!(matches!(errors[0], ClientError::WrongPin { .. }));
    assert!(errors.iter().all(|e| !matches!(
        e,
        ClientError::WrongPassword { .. } | ClientError::TooManyAttempts { .. }
    )));
    assert_eq!(errors.last(), Some(&ClientError::PinUnavailable));
    assert!(!block_on(c.account().unlock_methods()).unwrap().pin);
    // The master password was not paused by the PIN attempts.
    block_on(c.account().confirm_access(pw())).unwrap();
}

/// A PIN or passkey only guards access at the running browser (`08`
/// §10.1). It must not read the Account Secret Key, make or remove a
/// recovery code (which would then replace the master password), rotate
/// the keys or revoke devices: those take only the master password
/// (`docs/02` G3, Z8; ADR 0572). Critique round 4, M1.
#[test]
fn a_pin_or_passkey_proof_reaches_no_account_secret() {
    let f = fixture();
    let c = f.sample();
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    block_on(c.account().set_pin(SecretString::from("48291357"), pw())).unwrap();
    let key = || PlatformKeyAssertion {
        credential_id: "cred-1".into(),
        prf_output: SecretBytes::from(vec![7; 32]),
    };
    block_on(c.account().register_platform_key(key(), pw())).unwrap();
    block_on(c.lock()).unwrap();
    // Someone who knows only the PIN.
    assert!(
        block_on(c.unlock_with_pin(SecretString::from("48291357")))
            .unwrap()
            .is_unlocked()
    );
    let other = block_on(c.devices().list())
        .unwrap()
        .into_iter()
        .find(|d| !d.this_device)
        .unwrap()
        .id;
    let refused = ClientError::invalid("proof", pr_client::InvalidReason::NotAllowed);
    let proofs: [fn() -> AccessProof; 2] = [
        || AccessProof::Pin(SecretString::from("48291357")),
        || {
            AccessProof::PlatformKey(PlatformKeyAssertion {
                credential_id: "cred-1".into(),
                prf_output: SecretBytes::from(vec![7; 32]),
            })
        },
    ];
    for proof in proofs {
        let a = c.account();
        assert_eq!(
            block_on(a.emergency_kit(proof())).unwrap_err(),
            refused,
            "kit"
        );
        assert_eq!(
            block_on(a.create_recovery_code(proof())).unwrap_err(),
            refused,
            "new code"
        );
        assert_eq!(
            block_on(a.remove_recovery_code(proof())).unwrap_err(),
            refused,
            "remove code"
        );
        assert_eq!(
            block_on(a.rotate_keys(stay(&*c, None), proof())).unwrap_err(),
            refused,
            "rotate"
        );
        for was in [WasUnlocked::No, WasUnlocked::Yes] {
            assert_eq!(
                block_on(
                    c.devices()
                        .revoke(other.clone(), was, stay(&*c, Some(&other)), proof())
                )
                .unwrap_err(),
                refused,
                "revoke"
            );
        }
        // Nor may it install an unlock method that replaces the owner's PIN
        // or outlives the session (`08` §10.1: a passkey slot holds for up
        // to 14 days, the PIN only for the session).
        assert_eq!(
            block_on(a.set_pin(SecretString::from("000000"), proof())).unwrap_err(),
            refused,
            "new PIN"
        );
        let attacker_key = PlatformKeyAssertion {
            credential_id: "attacker".into(),
            prf_output: SecretBytes::from(vec![9; 32]),
        };
        assert_eq!(
            block_on(a.register_platform_key(attacker_key, proof())).unwrap_err(),
            refused,
            "new passkey"
        );
    }
    // Nothing changed, and the refusals used up no PIN attempt (fourteen
    // calls with the PIN; five wrong ones would delete it).
    let methods = block_on(c.account().unlock_methods()).unwrap();
    assert!(methods.pin && methods.platform_key);
    block_on(
        c.account()
            .confirm_access(AccessProof::Pin(SecretString::from("48291357"))),
    )
    .unwrap();
    assert_eq!(
        block_on(
            c.account()
                .confirm_access(AccessProof::PlatformKey(PlatformKeyAssertion {
                    credential_id: "attacker".into(),
                    prf_output: SecretBytes::from(vec![9; 32]),
                }))
        )
        .unwrap_err(),
        ClientError::PlatformKeyUnavailable,
        "the attacker's passkey was not registered"
    );
    assert!(block_on(c.account().has_recovery_code()).unwrap());
    assert!(block_on(c.account().rotation_state()).unwrap().is_none());
    assert!(
        block_on(c.devices().list())
            .unwrap()
            .iter()
            .all(|d| !d.revoked)
    );
    // Nor does the PIN change the master password.
    assert_eq!(
        block_on(c.account().change_password(
            SecretString::from("48291357"),
            SecretString::from("attacker password 123")
        ))
        .unwrap_err(),
        ClientError::WrongPassword { attempts: 1 }
    );
    // The same calls with the master password work.
    block_on(c.account().emergency_kit(pw())).unwrap();
    block_on(c.account().create_recovery_code(pw())).unwrap();
    block_on(c.account().set_pin(SecretString::from("13579024"), pw())).unwrap();
    block_on(
        c.account()
            .confirm_access(AccessProof::Pin(SecretString::from("13579024"))),
    )
    .unwrap();
}

#[test]
fn account_security_operations() {
    let c = unlocked();
    let code = block_on(c.account().create_recovery_code(pw())).unwrap();
    assert!(code.len() >= 20);
    let rot = block_on(c.account().rotate_keys(stay(&*c, None), pw())).unwrap();
    assert_eq!(rot.done, rot.total);
    assert!(matches!(
        block_on(c.account().change_password(
            SecretString::from("wrong"),
            SecretString::from("a new long password")
        ))
        .unwrap_err(),
        ClientError::WrongPassword { .. }
    ));
    assert!(matches!(
        block_on(c.account().change_password(
            SecretString::from(fixture().password()),
            SecretString::from("short")
        ))
        .unwrap_err(),
        ClientError::PasswordTooShort { .. }
    ));
    block_on(c.account().change_password(
        SecretString::from(fixture().password()),
        SecretString::from("a new long password"),
    ))
    .unwrap();
    block_on(c.lock()).unwrap();
    block_on(c.unlock_with_password(SecretString::from("a new long password"))).unwrap();
    let log = block_on(c.account().security_log()).unwrap();
    assert!(log.windows(2).all(|w| w[0].time >= w[1].time));
    assert!(
        log.iter()
            .any(|e| e.kind == pr_client::SecurityEventKind::PasswordChanged)
    );
}
