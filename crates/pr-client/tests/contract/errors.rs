// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Every user text an error names exists in German and English, and every
//! variable it uses is supplied (ADR 0573).

use pr_client::{
    ArgValue, ClientError, ConfirmationKind, ConnectionProblem, InvalidReason, NotFoundKind,
    UntrustedReason,
};
use pr_i18n::{FluentArgs, Locale, Localizer};

fn every_error() -> Vec<ClientError> {
    use ConnectionProblem as P;
    use UntrustedReason as U;
    let host = || "vault.home.test".to_owned();
    let mut errors = vec![
        ClientError::NoAccount,
        ClientError::AccountExists,
        ClientError::Locked,
        ClientError::WrongPassword { attempts: 2 },
        ClientError::TooManyAttempts {
            retry_after_secs: 30,
        },
        ClientError::PinUnavailable,
        ClientError::PlatformKeyUnavailable,
        ClientError::RepromptRequired,
        ClientError::not_found(NotFoundKind::Item),
        ClientError::invalid("x", InvalidReason::Malformed),
        ClientError::InvalidState { reason: "x".into() },
        ClientError::TooLarge { limit: 1 },
        ClientError::KdfTooWeak,
        ClientError::PasswordTooShort { min: 12 },
        ClientError::ServerIdentityMismatch {
            expected: "a".into(),
            received: "b".into(),
        },
        ClientError::Offline,
        ClientError::Server {
            code: "QuotaExceeded".into(),
        },
        ClientError::SessionExpired,
        ClientError::DeviceRevoked,
        ClientError::InviteInvalid,
        ClientError::InviteExpired,
        ClientError::InviteUsed,
        ClientError::PairingMismatch,
        ClientError::PairingExpired,
        ClientError::Unsupported {
            feature: "x".into(),
        },
        ClientError::Internal { detail: "x".into() },
    ];
    for confirmation in [
        ConfirmationKind::Related,
        ConfirmationKind::Unrelated,
        ConfirmationKind::InsecureScheme,
        ConfirmationKind::CrossOriginFrame,
        ConfirmationKind::CrossSiteFormAction,
    ] {
        errors.push(ClientError::ConfirmationRequired {
            confirmation,
            saved: "a.test".into(),
            current: "b.test".into(),
        });
    }
    for reason in [
        U::ChainFork,
        U::CommitSignature,
        U::StateRootMismatch,
        U::GrantRejected,
    ] {
        errors.push(ClientError::ServerUntrusted { reason });
    }
    for problem in [
        P::Dns { host: host() },
        P::Timeout { host: host() },
        P::Refused {
            host: host(),
            port: 8443,
        },
        P::Vpn,
        P::Captive,
        P::TlsExpired {
            host: host(),
            date: "2026-11-30".into(),
        },
        P::TlsName { host: host() },
        P::TlsUntrusted { host: host() },
        P::TlsIntercepted,
        P::TlsOutdated,
    ] {
        errors.push(ClientError::Connection { problem });
    }
    errors
}

#[test]
fn messages_exist_in_both_languages_with_their_variables() {
    let mut with_text = 0;
    for locale in [Locale::En, Locale::De] {
        let l10n = Localizer::new(locale);
        for err in every_error() {
            assert!(!err.code().is_empty());
            assert!(!err.to_string().is_empty());
            let Some(msg) = err.message() else { continue };
            with_text += 1;
            let defined = locale
                .sources()
                .iter()
                .any(|(_, src)| src.lines().any(|l| l.starts_with(&format!("{} =", msg.id))));
            assert!(defined, "{} missing in {}", msg.id, locale.tag());
            let mut args = FluentArgs::new();
            for a in &msg.args {
                match &a.value {
                    ArgValue::Text(t) => args.set(a.name.clone(), t.clone()),
                    ArgValue::Number(n) => args.set(a.name.clone(), *n),
                }
            }
            let text = l10n.try_format(&msg.id, Some(&args)).unwrap();
            assert!(
                !text.contains("{$") && !text.contains("{ $"),
                "{}: unresolved variable in {text:?}",
                msg.id
            );
        }
    }
    assert!(with_text > 40);
}

#[test]
fn codes_are_unique() {
    let mut codes: Vec<&str> = every_error().iter().map(ClientError::code).collect();
    codes.sort_unstable();
    codes.dedup();
    assert_eq!(codes.len(), 29, "one code per variant");
}
