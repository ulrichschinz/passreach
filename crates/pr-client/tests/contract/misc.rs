// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! TOTP, generator, health, templates, settings, devices, sync, sharing,
//! transfer, diagnostics, sigils, account security.

use pr_client::{
    AccessProof, ClientError, DiagOutcome, DiagStep, ExportFormat, ExportRequest, FieldKind,
    ImportFormat, ListFilter, ListView, PassphraseOptions, PasswordOptions, PlatformKeyAssertion,
    SecretBytes, SecretString, SigilKind, UsernameOptions, WasUnlocked,
};

use crate::{block_on, fixture, unlocked};

fn pw() -> AccessProof {
    AccessProof::Password(SecretString::from(fixture().password()))
}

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
fn health_report_finds_the_sample_problems() {
    let c = unlocked();
    let r = block_on(c.health().report()).unwrap();
    assert!(r.checked > 0 && r.score <= 100);
    assert!(
        !r.weak.is_empty()
            && !r.reused.is_empty()
            && !r.old.is_empty()
            && !r.no_second_factor.is_empty()
    );
    assert!(r.reused.iter().all(|g| g.len() > 1));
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
    s.equivalent_domains = vec![vec!["only-one.test".into()]];
    assert!(block_on(c.settings().set(s)).is_err());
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
    assert!(block_on(c.devices().revoke(this.id.clone(), WasUnlocked::No)).is_err());
    let other = devices.iter().find(|d| !d.this_device).unwrap();
    let out = block_on(c.devices().revoke(other.id.clone(), WasUnlocked::Unsure)).unwrap();
    assert!(out.rotation_started && !out.change_passwords.is_empty());
    assert!(
        block_on(c.devices().list())
            .unwrap()
            .iter()
            .any(|d| d.id == other.id && d.revoked)
    );
    assert!(block_on(c.devices().revoke(other.id.clone(), WasUnlocked::No)).is_err());
    block_on(c.devices().rename_this_device("Work laptop")).unwrap();
    assert!(block_on(c.devices().rename_this_device("  ")).is_err());
    let log = block_on(c.account().security_log()).unwrap();
    assert!(
        log.iter()
            .any(|e| e.kind == pr_client::SecurityEventKind::DeviceRevoked)
    );
}

#[test]
fn sync_pushes_the_outbox() {
    let c = unlocked();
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

    let file = "name,url,username,password\nAlpha,https://alpha.test,a,pw-a\nbroken,line\n,https://beta.test,b,pw-b\n";
    let before = block_on(c.vault().list(ListFilter::default()))
        .unwrap()
        .len();
    let report = block_on(
        c.transfer()
            .import(SecretBytes::from(file.as_bytes().to_vec()), None),
    )
    .unwrap();
    assert_eq!(report.imported, 2);
    assert_eq!(report.skipped.len(), 1);
    assert_eq!(report.skipped[0].position, 3);
    assert_eq!(
        block_on(c.vault().list(ListFilter::default()))
            .unwrap()
            .len(),
        before + 2
    );
    assert!(
        block_on(
            c.transfer()
                .import(SecretBytes::from(b"garbage".to_vec()), None)
        )
        .is_err()
    );
}

#[test]
fn diagnostics_report_every_step() {
    let c = unlocked();
    let url = c.status().account.unwrap().server_url;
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
    assert!(matches!(
        block_on(c.account().set_pin(SecretString::from("12"))).unwrap_err(),
        ClientError::InvalidInput { .. }
    ));
    let m = block_on(c.account().set_pin(SecretString::from("135790"))).unwrap();
    assert!(m.pin);
    block_on(c.lock()).unwrap();
    assert!(matches!(
        block_on(c.unlock_with_pin(SecretString::from("000000"))).unwrap_err(),
        ClientError::WrongPassword { .. }
    ));
    assert!(
        block_on(c.unlock_with_pin(SecretString::from("135790")))
            .unwrap()
            .is_unlocked()
    );
    // Five wrong PINs delete the PIN slot.
    block_on(c.lock()).unwrap();
    let mut last = None;
    for _ in 0..5 {
        last = Some(block_on(c.unlock_with_pin(SecretString::from("000000"))).unwrap_err());
    }
    assert_eq!(last, Some(ClientError::PinUnavailable));
    assert!(!block_on(c.account().unlock_methods()).unwrap().pin);
    assert_eq!(
        block_on(c.unlock_with_pin(SecretString::from("135790"))).unwrap_err(),
        ClientError::PinUnavailable
    );
    // Passkey (PRF) unlock.
    block_on(c.unlock_with_password(SecretString::from(fixture().password()))).unwrap();
    let key = || PlatformKeyAssertion {
        credential_id: "cred-1".into(),
        prf_output: SecretBytes::from(vec![7; 32]),
    };
    assert!(
        block_on(c.account().register_platform_key(key()))
            .unwrap()
            .platform_key
    );
    block_on(c.lock()).unwrap();
    assert!(
        block_on(c.unlock_with_platform_key(key()))
            .unwrap()
            .is_unlocked()
    );
    block_on(c.account().remove_platform_key()).unwrap();
    block_on(c.lock()).unwrap();
    assert_eq!(
        block_on(c.unlock_with_platform_key(key())).unwrap_err(),
        ClientError::PlatformKeyUnavailable
    );
}

#[test]
fn account_security_operations() {
    let c = unlocked();
    let code = block_on(c.account().create_recovery_code(pw())).unwrap();
    assert!(code.len() >= 20);
    let rot = block_on(c.account().rotate_keys(pw())).unwrap();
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
