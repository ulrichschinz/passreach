// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The real client's API surface against the in-process mock server, beyond
//! the smoke paths: item lifecycle and list views, sigils, settings,
//! templates and generator errors, the namespaces this version leaves out
//! (they must fail closed with a typed `Unsupported`), proofs that must be
//! refused before anything changes (password change, recovery code, key
//! rotation, passkeys, device revocation), and the connection check against
//! an answer that is not PassReach. Run in release mode: Argon2id uses the
//! account parameters (256 MiB).

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "integration test")]

use std::sync::Arc;

use pr_client::real::{RealClient, invite_link};
use pr_client::{
    AccessProof, Client, ClientError, DeviceInfo, DevicePlatform, FieldDraft, FieldKind,
    FieldValue, InvalidReason, ItemDraft, ItemId, ListFilter, ListView, MatchMode, NotFoundKind,
    Origin, PasskeyCreateRequest, PasskeyGetRequest, PasswordOptions, SecretHandle, SecretString,
    SecretTarget, SecurityEventKind, SigilKind, StayChoice, UriView, UserVerification, WasUnlocked,
};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_sync::native::HyperHttp;

const PW: &str = "correct horse battery staple";

#[derive(Debug)]
struct RealSigner {
    key: pr_crypto::SigningKey,
    public: Vec<u8>,
}

impl ResponseSigner for RealSigner {
    fn public(&self) -> &[u8] {
        &self.public
    }
    fn server_id(&self) -> [u8; 32] {
        pr_crypto::h(&self.public)
    }
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.key
            .sign(pr_crypto::labels::SERVER_RESPONSE, input)
            .unwrap()
    }
}

async fn mock() -> MockServer {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    };
    MockServer::start(cfg).await.unwrap()
}

fn device(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

fn pw(p: &str) -> AccessProof {
    AccessProof::Password(SecretString::from(p))
}

/// No device chosen: for calls that fail before the choice counts.
fn no_stay() -> StayChoice {
    StayChoice {
        head_seq: 0,
        remaining: Vec::new(),
    }
}

fn pin() -> AccessProof {
    AccessProof::Pin(SecretString::from("123456"))
}

/// A new account on `mock`, unlocked.
async fn account(mock: &MockServer, http: Arc<HyperHttp>) -> RealClient {
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let c = RealClient::new(http);
    c.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");
    c
}

fn login(name: &str, password: &str, tags: &[&str]) -> ItemDraft {
    ItemDraft {
        template: "login".to_owned(),
        name: name.to_owned(),
        fields: vec![
            FieldDraft::new(FieldKind::Username, "Username", "alice"),
            FieldDraft::new(FieldKind::Password, "Password", password),
        ],
        uris: vec![UriView {
            uri: format!("https://{}.example", name.to_lowercase()),
            match_mode: MatchMode::Host,
        }],
        tags: tags.iter().map(|t| (*t).to_owned()).collect(),
        ..ItemDraft::default()
    }
}

async fn names(c: &RealClient, view: ListView) -> Vec<String> {
    let mut n: Vec<String> = c
        .vault()
        .list(ListFilter {
            view,
            ..ListFilter::default()
        })
        .await
        .unwrap()
        .into_iter()
        .map(|i| i.name)
        .collect();
    n.sort();
    n
}

fn invalid(r: &ClientError, arg: &str, why: InvalidReason) -> bool {
    matches!(r, ClientError::InvalidInput { argument, reason } if argument == arg && *reason == why)
}

fn password_handle(v: &pr_client::ItemView) -> SecretHandle {
    v.fields
        .iter()
        .find(|f| f.kind == FieldKind::Password)
        .and_then(|f| match &f.value {
            FieldValue::Hidden { handle } => Some(handle.clone()),
            _ => None,
        })
        .expect("hidden password field")
}

/// Trash, restore, delete forever, empty trash, archive, favourites,
/// duplicate, tags, password history and the list views.
#[tokio::test(flavor = "multi_thread")]
async fn item_lifecycle_and_views() {
    let mock = mock().await;
    let c = account(&mock, Arc::new(HyperHttp::new())).await;
    let v = c.vault();
    let mail = v.create(login("Mail", "pw-mail", &["work"])).await.unwrap();
    let bank = v
        .create(login("Bank", "pw-bank", &["work/dev", "money"]))
        .await
        .unwrap();
    let shop = v.create(login("Shop", "pw-shop", &[])).await.unwrap();
    let (mail_id, bank_id, shop_id) = (
        mail.summary.id.clone(),
        bank.summary.id.clone(),
        shop.summary.id.clone(),
    );
    assert_eq!(names(&c, ListView::All).await, ["Bank", "Mail", "Shop"]);
    assert!(names(&c, ListView::Cards).await.is_empty());
    assert!(names(&c, ListView::Notes).await.is_empty());
    assert!(names(&c, ListView::Codes).await.is_empty());
    assert!(names(&c, ListView::Passkeys).await.is_empty());

    // Favourites.
    v.set_favorite(bank_id.clone(), true).await.unwrap();
    assert_eq!(names(&c, ListView::Favorites).await, ["Bank"]);
    assert!(v.get(bank_id.clone()).await.unwrap().summary.favorite);
    v.set_favorite(bank_id.clone(), false).await.unwrap();
    assert!(names(&c, ListView::Favorites).await.is_empty());

    // Archive: out of "All", in "Archive", back again.
    v.set_archived(mail_id.clone(), true).await.unwrap();
    assert_eq!(names(&c, ListView::All).await, ["Bank", "Shop"]);
    assert_eq!(names(&c, ListView::Archive).await, ["Mail"]);
    v.set_archived(mail_id.clone(), false).await.unwrap();
    assert!(names(&c, ListView::Archive).await.is_empty());

    // Tags count only items not in the trash.
    let tags = v.tags().await.unwrap();
    let count =
        |t: &[pr_client::TagCount], n: &str| t.iter().find(|x| x.tag == n).map_or(0, |x| x.count);
    assert_eq!(count(&tags, "work"), 1);
    assert_eq!(count(&tags, "work/dev"), 1);
    assert_eq!(count(&tags, "money"), 1);

    // Only an item in the trash can be deleted for ever.
    assert!(matches!(
        v.delete_forever(bank_id.clone()).await,
        Err(ClientError::InvalidState { .. })
    ));
    assert!(v.get(bank_id.clone()).await.is_ok());
    v.trash(bank_id.clone()).await.unwrap();
    assert_eq!(names(&c, ListView::Trash).await, ["Bank"]);
    assert_eq!(names(&c, ListView::All).await, ["Mail", "Shop"]);
    assert!(
        v.get(bank_id.clone())
            .await
            .unwrap()
            .summary
            .trashed_at
            .is_some()
    );
    assert_eq!(count(&v.tags().await.unwrap(), "money"), 0);
    v.restore(bank_id.clone()).await.unwrap();
    assert!(names(&c, ListView::Trash).await.is_empty());
    assert_eq!(count(&v.tags().await.unwrap(), "money"), 1);

    v.trash(bank_id.clone()).await.unwrap();
    v.trash(shop_id.clone()).await.unwrap();
    v.delete_forever(shop_id.clone()).await.unwrap();
    assert!(matches!(
        v.get(shop_id.clone()).await,
        Err(ClientError::NotFound {
            what: NotFoundKind::Item
        })
    ));
    assert_eq!(v.empty_trash().await.unwrap(), 1);
    assert!(matches!(
        v.get(bank_id.clone()).await,
        Err(ClientError::NotFound { .. })
    ));
    assert_eq!(v.empty_trash().await.unwrap(), 0);
    assert_eq!(names(&c, ListView::All).await, ["Mail"]);

    // A new password for the same field moves the old one into the
    // history (fields are matched by id).
    let mut draft = login("Mail", "pw-mail-2", &["work"]);
    for (d, f) in draft.fields.iter_mut().zip(&mail.fields) {
        d.field_id = Some(f.field_id.clone());
    }
    draft.notes = "note".to_owned();
    let mail = v
        .update(mail_id.clone(), mail.revision, draft)
        .await
        .unwrap();
    assert_eq!(mail.password_history.len(), 1);
    assert_eq!(
        v.reveal(mail.password_history[0].handle.clone())
            .await
            .unwrap()
            .expose(),
        "pw-mail"
    );
    assert!(matches!(
        v.reveal(SecretHandle {
            item_id: mail_id.clone(),
            target: SecretTarget::PasswordHistory { index: 5 },
        })
        .await,
        Err(ClientError::NotFound {
            what: NotFoundKind::Field
        })
    ));
    assert!(matches!(
        v.reveal(SecretHandle {
            item_id: mail_id.clone(),
            target: SecretTarget::Field {
                field_id: pr_client::FieldId::from_bytes([0xee; 8]),
            },
        })
        .await,
        Err(ClientError::NotFound {
            what: NotFoundKind::Field
        })
    ));
    assert!(matches!(
        v.reveal(SecretHandle {
            item_id: ItemId::from_bytes([0x11; 16]),
            target: SecretTarget::PasswordHistory { index: 0 },
        })
        .await,
        Err(ClientError::NotFound { .. })
    ));

    // A duplicate keeps the content but not the password history.
    let copy = v.duplicate(mail_id.clone()).await.unwrap();
    assert_ne!(copy.summary.id, mail_id);
    assert_eq!(copy.summary.name, "Mail (copy)");
    assert!(copy.password_history.is_empty());
    assert_eq!(copy.notes, "note");
    assert_eq!(
        v.reveal(password_handle(&copy)).await.unwrap().expose(),
        "pw-mail-2"
    );

    // Every reveal above that handed out a value is in the security log,
    // with the item, never the value.
    let log = c.account().security_log().await.unwrap();
    let revealed: Vec<_> = log
        .iter()
        .filter(|e| e.kind == SecurityEventKind::SecretRevealed)
        .collect();
    assert_eq!(revealed.len(), 2, "{log:?}");
    assert!(
        revealed
            .iter()
            .any(|e| e.item_id.as_ref() == Some(&copy.summary.id))
    );
    assert!(
        revealed
            .iter()
            .any(|e| e.item_id.as_ref() == Some(&mail_id))
    );

    // The match modes survive the round trip through the item format.
    let modes = [
        MatchMode::Host,
        MatchMode::Domain,
        MatchMode::Exact,
        MatchMode::Prefix,
        MatchMode::Regex,
        MatchMode::Never,
    ];
    let mut d = login("Modes", "x", &[]);
    d.uris = modes
        .iter()
        .enumerate()
        .map(|(i, m)| UriView {
            uri: format!("https://m{i}.example/"),
            match_mode: *m,
        })
        .collect();
    let item = v.create(d).await.unwrap();
    let back: Vec<MatchMode> = v
        .get(item.summary.id)
        .await
        .unwrap()
        .uris
        .iter()
        .map(|u| u.match_mode)
        .collect();
    assert_eq!(back, modes);

    // Locked: nothing of the vault answers.
    c.lock().await.unwrap();
    assert!(matches!(v.tags().await, Err(ClientError::Locked)));
    assert!(matches!(
        v.duplicate(mail_id.clone()).await,
        Err(ClientError::Locked)
    ));
    assert!(matches!(v.empty_trash().await, Err(ClientError::Locked)));
    mock.stop().await;
}

/// Sigils and the home seal: sizes are bounded, keys checked, every host
/// of a site shares the site's sigil.
#[tokio::test(flavor = "multi_thread")]
async fn sigils_and_home_seal() {
    let mock = mock().await;
    let fresh = RealClient::new(Arc::new(HyperHttp::new()));
    // Sigils need no account; the home seal does.
    assert!(fresh.sigil(SigilKind::Brand, "", 64).is_ok());
    assert!(matches!(
        fresh.home_seal(64, false),
        Err(ClientError::NoAccount)
    ));
    for size in [0, 7, 2049] {
        assert!(invalid(
            &fresh.sigil(SigilKind::Brand, "", size).unwrap_err(),
            "size",
            InvalidReason::OutOfRange
        ));
    }
    let site = fresh.sigil(SigilKind::Web, "example.com", 64).unwrap();
    assert_eq!(
        fresh
            .sigil(SigilKind::Web, " WWW.Login.Example.COM. ", 64)
            .unwrap(),
        site
    );
    assert_ne!(
        fresh.sigil(SigilKind::Web, "example.org", 64).unwrap(),
        site
    );
    assert!(fresh.sigil(SigilKind::App, "com.example.app", 64).is_ok());
    let id = ItemId::from_bytes([3; 16]);
    assert!(fresh.sigil(SigilKind::Item, &id.to_string(), 64).is_ok());
    assert!(fresh.sigil(SigilKind::Item, "not-an-id", 64).is_err());

    let c = account(&mock, Arc::new(HyperHttp::new())).await;
    let light = c.home_seal(128, false).unwrap();
    let dark = c.home_seal(128, true).unwrap();
    assert!(light.starts_with("<svg"));
    assert_ne!(light, dark);
    assert!(invalid(
        &c.home_seal(4, false).unwrap_err(),
        "size",
        InvalidReason::OutOfRange
    ));
    // The seal is the account's: another account shows another seal.
    let other = account(&mock, Arc::new(HyperHttp::new())).await;
    assert_ne!(other.home_seal(128, false).unwrap(), light);
    mock.stop().await;
}

/// The namespaces this version leaves out answer with a typed
/// `Unsupported`, never with an empty success; in particular no plaintext
/// export and no fill happen, even with the right master password.
#[tokio::test(flavor = "multi_thread")]
async fn unsupported_calls_fail_closed() {
    use pr_client::{
        CapturedLogin, ConflictId, ExportFormat, ExportRequest, FillMode, FillRequest, FillTarget,
        ImportFormat, ImportRequest, PairingId, PendingSaveId, PlatformKeyAssertion, Resolution,
        SecretBytes,
    };
    let mock = mock().await;
    let c = account(&mock, Arc::new(HyperHttp::new())).await;
    let item = c
        .vault()
        .create(login("Mail", "pw", &[]))
        .await
        .unwrap()
        .summary
        .id;
    let origin = Origin::new("https", "mail.example", None).unwrap();
    let key = || PlatformKeyAssertion {
        credential_id: "AAAA".to_owned(),
        prf_output: SecretBytes::new(vec![1; 32]),
    };
    let unsupported = |r: Result<(), ClientError>, what: &str| {
        assert!(
            matches!(r, Err(ClientError::Unsupported { .. })),
            "{what}: {r:?}"
        );
    };
    let a = c.account();
    unsupported(a.set_pin("1234".into(), pw(PW)).await.map(drop), "set_pin");
    unsupported(a.remove_pin().await.map(drop), "remove_pin");
    unsupported(
        a.register_platform_key(key(), pw(PW)).await.map(drop),
        "register_platform_key",
    );
    unsupported(
        a.remove_platform_key().await.map(drop),
        "remove_platform_key",
    );
    unsupported(
        c.unlock_with_pin("1234".into()).await.map(drop),
        "unlock_with_pin",
    );
    unsupported(
        c.unlock_with_platform_key(key()).await.map(drop),
        "unlock_with_platform_key",
    );
    unsupported(
        c.autofill()
            .fill_payload(FillRequest {
                item_id: item.clone(),
                target: FillTarget::Web {
                    frame: origin.clone(),
                    top: None,
                    form_action: None,
                    url: None,
                },
                mode: FillMode::Login,
                fields: vec![FieldKind::Username, FieldKind::Password],
                confirmations: Vec::new(),
            })
            .await
            .map(drop),
        "fill_payload",
    );
    let ps = c.pending_save();
    unsupported(
        ps.offer(CapturedLogin {
            origin: origin.clone(),
            username: Some("alice".into()),
            password: "pw".into(),
        })
        .await
        .map(drop),
        "offer",
    );
    let psid = PendingSaveId::from_bytes([1; 8]);
    unsupported(ps.list().await.map(drop), "pending list");
    unsupported(ps.accept(psid.clone()).await.map(drop), "accept");
    unsupported(ps.dismiss(psid.clone()).await, "dismiss");
    unsupported(ps.never_for_site(psid).await, "never_for_site");
    unsupported(c.sharing().vaults().await.map(drop), "vaults");
    unsupported(c.sharing().contacts().await.map(drop), "contacts");
    let t = c.transfer();
    for format in [
        ExportFormat::BitwardenJson,
        ExportFormat::BitwardenCsv,
        ExportFormat::Cxf,
    ] {
        unsupported(
            t.export(ExportRequest {
                format,
                proof: pw(PW),
                export_password: Some("export pass".into()),
            })
            .await
            .map(drop),
            "export",
        );
    }
    // PRX1, Bitwarden JSON and CSV work (tests/real_transfer.rs).
    unsupported(
        t.plan_import(ImportRequest {
            content: SecretBytes::new(b"PK".to_vec()),
            format: Some(ImportFormat::OnePux),
            password: None,
        })
        .await
        .map(drop),
        "plan_import",
    );
    // Conflicts are offered: none open, and an unknown one is not found.
    assert!(c.conflicts().list().await.unwrap().is_empty());
    assert_eq!(
        c.conflicts()
            .resolve(
                item.clone(),
                ConflictId::from_bytes([3; 8]),
                Resolution::KeepCurrent,
            )
            .await
            .unwrap_err(),
        ClientError::NotFound {
            what: NotFoundKind::Conflict
        }
    );
    // Nothing was restored: no phase, and nothing to bring over (SCR-20).
    assert_eq!(c.sync().restore_phase().await, Ok(None));
    assert!(!c.sync().reanchor_preview().await.unwrap().needed);
    // Unknown pairing ids are not an "unsupported" case: typed not-found
    // or refused, never a success.
    assert!(
        c.devices()
            .pairing_status(PairingId::from_bytes([9; 16]))
            .await
            .is_err()
    );
    // Nothing above changed the vault or wrote a security entry.
    assert_eq!(names(&c, ListView::All).await, ["Mail"]);
    assert!(
        !c.account()
            .security_log()
            .await
            .unwrap()
            .iter()
            .any(|e| e.kind == SecurityEventKind::Exported)
    );
    mock.stop().await;
}

/// Unlock methods, templates, settings, sync state and the generator's
/// input checks.
#[tokio::test(flavor = "multi_thread")]
async fn settings_templates_and_generator() {
    use pr_client::{PassphraseOptions, UsernameOptions};
    let mock = mock().await;
    let fresh = RealClient::new(Arc::new(HyperHttp::new()));
    assert!(matches!(
        fresh.account().unlock_methods().await,
        Err(ClientError::NoAccount)
    ));
    let info = fresh
        .onboarding()
        .inspect_invite(&invite_link(&mock.base_url(), &mock.server_id(), &[1; 32]))
        .await
        .unwrap();
    assert_eq!(info.server_urls, [mock.base_url()]);
    assert_eq!(info.fingerprint.len(), 1);
    assert!(matches!(
        fresh.onboarding().inspect_invite("passreach:invite?").await,
        Err(ClientError::InviteInvalid)
    ));

    let c = account(&mock, Arc::new(HyperHttp::new())).await;
    let m = c.account().unlock_methods().await.unwrap();
    assert!(!m.pin && !m.platform_key);
    c.onboarding().confirm_kit_stored().await.unwrap();

    // Templates: ordered, login first-class with a sensitive password.
    let templates = c.templates().list().await.unwrap();
    let login_t = templates.iter().find(|t| t.id == "login").unwrap();
    assert!(login_t.has_uris);
    assert!(
        login_t
            .fields
            .iter()
            .any(|f| f.kind == FieldKind::Password && f.sensitive)
    );
    assert!(templates.len() > 3);

    // Settings: kept in memory; the server addresses always come from the
    // account, a caller cannot point the client elsewhere.
    let s = c.settings().get().await.unwrap();
    assert_eq!(s.lock_timeout_secs, 900);
    assert_eq!(s.clipboard_clear_secs, 30);
    assert_eq!(s.server_urls, [mock.base_url()]);
    let mut changed = s.clone();
    changed.lock_timeout_secs = 60;
    changed.clipboard_clear_secs = 10;
    changed.server_urls = vec!["https://evil.example".to_owned()];
    let back = c.settings().set(changed).await.unwrap();
    assert_eq!(back.lock_timeout_secs, 60);
    assert_eq!(back.clipboard_clear_secs, 10);
    assert_eq!(back.server_urls, [mock.base_url()]);
    assert_eq!(c.settings().get().await.unwrap(), back);

    // Sync state after a sync.
    c.sync().now().await.unwrap();
    let st = c.sync().state().await.unwrap();
    assert!(st.last_ok.is_some());
    assert_eq!(st.pending_writes, 0);
    assert!(st.status.is_unlocked());

    // Devices: this one, from the verified chain.
    let list = c.devices().list().await.unwrap();
    assert_eq!(list.len(), 1);
    assert!(list[0].this_device && !list[0].revoked);
    assert_eq!(list[0].name, "laptop");
    assert_eq!(list[0].platform, DevicePlatform::Cli);
    assert!(list[0].last_seen.is_some(), "{list:?}");

    // Generator input checks are typed.
    let g = c.generator();
    let opts = |length, any: bool| PasswordOptions {
        length,
        uppercase: any,
        lowercase: any,
        digits: any,
        symbols: any,
        easy_to_type: false,
    };
    assert!(invalid(
        &g.password(opts(0, true)).await.unwrap_err(),
        "length",
        InvalidReason::OutOfRange
    ));
    assert!(invalid(
        &g.password(opts(20, false)).await.unwrap_err(),
        "options",
        InvalidReason::Empty
    ));
    let phrase = |words| PassphraseOptions {
        words,
        separator: "-".into(),
        capitalize: true,
        include_number: true,
    };
    assert!(invalid(
        &g.passphrase(phrase(0)).await.unwrap_err(),
        "words",
        InvalidReason::OutOfRange
    ));
    // Failed calls are not remembered.
    assert!(g.history().await.unwrap().is_empty());
    let word = g.username(UsernameOptions::RandomWord).await.unwrap();
    assert!(!word.is_empty());
    let plus = g
        .username(UsernameOptions::PlusAddress {
            email: "alice@example.com".into(),
        })
        .await
        .unwrap();
    assert!(
        plus.starts_with("alice+") && plus.ends_with("@example.com"),
        "{plus}"
    );
    assert!(invalid(
        &g.username(UsernameOptions::PlusAddress {
            email: "no-at-sign".into(),
        })
        .await
        .unwrap_err(),
        "email",
        InvalidReason::Malformed
    ));
    let catch = g
        .username(UsernameOptions::CatchAll {
            domain: "example.com".into(),
        })
        .await
        .unwrap();
    assert!(catch.ends_with("@example.com"), "{catch}");
    assert!(invalid(
        &g.username(UsernameOptions::CatchAll { domain: "".into() })
            .await
            .unwrap_err(),
        "domain",
        InvalidReason::Malformed
    ));
    // The session history keeps the newest 50.
    let mut last = None;
    for _ in 0..55 {
        last = Some(g.password(opts(16, true)).await.unwrap());
    }
    let h = g.history().await.unwrap();
    assert_eq!(h.len(), 50);
    assert_eq!(h[0].value.expose(), last.unwrap().expose());

    // Locked: the session history is not offered.
    c.lock().await.unwrap();
    assert!(matches!(g.history().await, Err(ClientError::Locked)));
    mock.stop().await;
}

/// ADR 0126: every account change needs the master password, checked
/// before anything changes; a PIN or a wrong password changes nothing.
#[tokio::test(flavor = "multi_thread")]
async fn account_changes_refuse_wrong_proofs() {
    use pr_client::NewDevice;
    let mock = mock().await;
    let http = Arc::new(HyperHttp::new());
    let c = account(&mock, http.clone()).await;
    let a = c.account();
    let chain_kinds =
        |log: &[pr_client::SecurityEvent], k| log.iter().filter(|e| e.kind == k).count();

    // Password change.
    assert!(matches!(
        a.change_password(PW.into(), "short".into()).await,
        Err(ClientError::PasswordTooShort { min: 8 })
    ));
    assert!(matches!(
        a.change_password("not the password".into(), "a new long password".into())
            .await,
        Err(ClientError::WrongPassword { .. })
    ));
    // Recovery code, emergency kit, rotation: a PIN is not enough, a wrong
    // password neither.
    for r in [
        a.create_recovery_code(pin()).await.map(drop),
        a.emergency_kit(pin()).await.map(drop),
        a.rotate_keys(no_stay(), pin()).await.map(drop),
    ] {
        assert!(
            invalid(&r.unwrap_err(), "proof", InvalidReason::NotAllowed),
            "PIN refused"
        );
    }
    for r in [
        a.create_recovery_code(pw("wrong password!"))
            .await
            .map(drop),
        a.emergency_kit(pw("wrong password!")).await.map(drop),
        a.rotate_keys(no_stay(), pw("wrong password!"))
            .await
            .map(drop),
    ] {
        assert!(matches!(r, Err(ClientError::WrongPassword { .. })), "{r:?}");
    }
    assert!(!a.has_recovery_code().await.unwrap());
    assert!(a.rotation_state().await.unwrap().is_none());
    assert!(matches!(
        a.confirm_rotation_kit().await,
        Err(ClientError::InvalidState { .. })
    ));
    let log = a.security_log().await.unwrap();
    assert_eq!(chain_kinds(&log, SecurityEventKind::PasswordChanged), 0);
    assert_eq!(chain_kinds(&log, SecurityEventKind::RecoveryCodeCreated), 0);
    assert_eq!(chain_kinds(&log, SecurityEventKind::EmergencyKitShown), 0);

    // Recovery-code sign-in: input checked before anything is sent.
    let code = a.create_recovery_code(pw(PW)).await.unwrap();
    assert!(a.has_recovery_code().await.unwrap());
    let ob = c.onboarding();
    assert!(invalid(
        &ob.login_with_recovery_code(None, "not a code".into(), "new password 1".into())
            .await
            .unwrap_err(),
        "code",
        InvalidReason::Malformed
    ));
    assert!(matches!(
        ob.login_with_recovery_code(None, code.clone(), "short".into())
            .await,
        Err(ClientError::PasswordTooShort { min: 8 })
    ));
    // Unlocked: change the password instead.
    assert!(matches!(
        ob.login_with_recovery_code(None, code.clone(), "new password 1".into())
            .await,
        Err(ClientError::InvalidState { .. })
    ));
    // A device without account must say which device it is.
    let fresh = RealClient::new(http.clone());
    assert!(invalid(
        &fresh
            .onboarding()
            .login_with_recovery_code(None, code.clone(), "new password 1".into())
            .await
            .unwrap_err(),
        "new_device",
        InvalidReason::Empty
    ));

    // The password change itself: the new password unlocks, the old one
    // no longer does, and the chain records it.
    a.change_password(PW.into(), "a new long password".into())
        .await
        .unwrap();
    assert!(c.status().is_unlocked());
    let log = a.security_log().await.unwrap();
    assert_eq!(chain_kinds(&log, SecurityEventKind::PasswordChanged), 1);
    assert_eq!(chain_kinds(&log, SecurityEventKind::RecoveryCodeCreated), 1);
    c.lock().await.unwrap();
    // A locked device of this account cannot sign in as a new device.
    assert!(invalid(
        &ob.login_with_recovery_code(
            Some(NewDevice {
                kit: "x".into(),
                device: device("other"),
            }),
            code.clone(),
            "new password 1".into(),
        )
        .await
        .unwrap_err(),
        "new_device",
        InvalidReason::NotAllowed
    ));
    assert!(matches!(
        c.unlock_with_password(PW.into()).await,
        Err(ClientError::WrongPassword { .. })
    ));
    assert!(!c.status().is_unlocked());
    c.unlock_with_password("a new long password".into())
        .await
        .unwrap();
    assert!(c.status().is_unlocked());
    mock.stop().await;
}

/// SCR-17, as the contract test of the fake: a second passkey for the same
/// account replaces the stored one only if the request names it.
#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_is_replaced_only_when_the_request_names_it() {
    let mock = mock().await;
    let c = account(&mock, Arc::new(HyperHttp::new())).await;
    let origin = Origin::new("https", "login.example.com", None).unwrap();
    let pk = c.passkeys();
    let req = |handle: u8, item_id: Option<&ItemId>, replace: &[&String]| PasskeyCreateRequest {
        rp_id: "example.com".into(),
        rp_name: "Example".into(),
        user_name: format!("user{handle}"),
        user_handle: vec![handle; 16],
        challenge: b"challenge".to_vec(),
        item_id: item_id.cloned(),
        user_verification: UserVerification::Discouraged,
        proof: None,
        replace: replace.iter().map(|s| (*s).clone()).collect(),
    };
    let stored = || async {
        let mut v: Vec<String> = pk
            .list("example.com", origin.clone())
            .await
            .unwrap()
            .into_iter()
            .map(|p| p.credential_id)
            .collect();
        v.sort();
        v
    };
    let first = pk.create(req(1, None, &[]), origin.clone()).await.unwrap();
    let id = &first.item_id;
    let listed = pk.list("example.com", origin.clone()).await.unwrap();
    assert_eq!(listed[0].user_handle, vec![1; 16]);

    let wrong = "AAAA".to_owned();
    for replace in [&[][..], &[&wrong][..]] {
        assert!(matches!(
            pk.create(req(1, Some(id), replace), origin.clone()).await,
            Err(ClientError::InvalidState { .. })
        ));
        assert_eq!(stored().await, std::slice::from_ref(&first.credential_id));
    }
    let other = pk
        .create(req(2, Some(id), &[]), origin.clone())
        .await
        .unwrap();
    let copy = pk.create(req(1, None, &[]), origin.clone()).await.unwrap();
    assert_ne!(&copy.item_id, id);
    let new = pk
        .create(
            req(1, Some(id), &[&first.credential_id, &other.credential_id]),
            origin.clone(),
        )
        .await
        .unwrap();
    assert_eq!(&new.item_id, id);
    let mut want = [new.credential_id, other.credential_id, copy.credential_id];
    want.sort();
    assert_eq!(stored().await, want);
}

/// Passkey ceremonies refuse bad input and wrong proofs before anything
/// is stored, and honour the item's re-prompt flag.
#[tokio::test(flavor = "multi_thread")]
async fn passkey_ceremonies_fail_closed() {
    let mock = mock().await;
    let c = account(&mock, Arc::new(HyperHttp::new())).await;
    let origin = Origin::new("https", "login.example.com", None).unwrap();
    let req = |proof, uv| PasskeyCreateRequest {
        rp_id: "example.com".into(),
        rp_name: String::new(),
        user_name: String::new(),
        user_handle: vec![7; 16],
        challenge: b"challenge".to_vec(),
        item_id: None,
        user_verification: uv,
        proof,
        replace: Vec::new(),
    };
    let pk = c.passkeys();
    let mut r = req(None, UserVerification::Preferred);
    r.challenge.clear();
    assert!(invalid(
        &pk.create(r, origin.clone()).await.unwrap_err(),
        "challenge",
        InvalidReason::Empty
    ));
    let mut r = req(None, UserVerification::Preferred);
    r.user_handle.clear();
    assert!(invalid(
        &pk.create(r, origin.clone()).await.unwrap_err(),
        "userHandle",
        InvalidReason::Empty
    ));
    let mut r = req(None, UserVerification::Preferred);
    r.rp_id = "com".into();
    assert!(invalid(
        &pk.create(r, Origin::new("https", "com", None).unwrap())
            .await
            .unwrap_err(),
        "rpId",
        InvalidReason::NotAllowed
    ));
    assert!(matches!(
        pk.create(req(None, UserVerification::Required), origin.clone())
            .await,
        Err(ClientError::RepromptRequired)
    ));
    assert!(invalid(
        &pk.create(
            req(Some(pin()), UserVerification::Preferred),
            origin.clone()
        )
        .await
        .unwrap_err(),
        "proof",
        InvalidReason::NotAllowed
    ));
    assert!(matches!(
        pk.create(
            req(Some(pw("wrong password!")), UserVerification::Required),
            origin.clone()
        )
        .await,
        Err(ClientError::WrongPassword { .. })
    ));
    assert!(names(&c, ListView::All).await.is_empty(), "nothing stored");

    // Without a name the item is named after the RP id.
    let created = pk
        .create(req(None, UserVerification::Discouraged), origin.clone())
        .await
        .unwrap();
    let item = c.vault().get(created.item_id.clone()).await.unwrap();
    assert_eq!(item.summary.name, "example.com");
    assert!(names(&c, ListView::Passkeys).await == ["example.com"]);

    // Into an existing item with re-prompt: only with the password.
    let mut d = login("Shop", "pw", &[]);
    d.reprompt = true;
    let shop = c.vault().create(d).await.unwrap().summary.id;
    let mut r = req(None, UserVerification::Preferred);
    r.item_id = Some(shop.clone());
    assert!(matches!(
        pk.create(r.clone(), origin.clone()).await,
        Err(ClientError::RepromptRequired)
    ));
    r.proof = Some(pw(PW));
    let on_shop = pk.create(r.clone(), origin.clone()).await.unwrap();
    assert_eq!(on_shop.item_id, shop);
    assert_eq!(
        on_shop.authenticator_data[32] & 0x05,
        0x05,
        "UP and UV with the password"
    );
    // Not into an item in the trash, nor into an unknown one.
    let other = c.vault().create(login("Old", "pw", &[])).await.unwrap();
    c.vault().trash(other.summary.id.clone()).await.unwrap();
    r.item_id = Some(other.summary.id.clone());
    assert!(matches!(
        pk.create(r.clone(), origin.clone()).await,
        Err(ClientError::InvalidState { .. })
    ));
    r.item_id = Some(ItemId::from_bytes([0x22; 16]));
    assert!(matches!(
        pk.create(r, origin.clone()).await,
        Err(ClientError::NotFound { .. })
    ));

    // Assertions.
    let get = |id: &str, proof| PasskeyGetRequest {
        rp_id: "example.com".into(),
        challenge: b"login".to_vec(),
        credential_id: id.to_owned(),
        user_verification: UserVerification::Preferred,
        proof,
    };
    assert!(invalid(
        &pk.get(get("not base64url!", None), origin.clone())
            .await
            .unwrap_err(),
        "credentialId",
        InvalidReason::Malformed
    ));
    assert!(matches!(
        pk.get(get(&on_shop.credential_id, None), origin.clone())
            .await,
        Err(ClientError::RepromptRequired)
    ));
    assert!(matches!(
        pk.get(
            get(&on_shop.credential_id, Some(pw("wrong password!"))),
            origin.clone()
        )
        .await,
        Err(ClientError::WrongPassword { .. })
    ));
    let ok = pk
        .get(get(&on_shop.credential_id, Some(pw(PW))), origin.clone())
        .await
        .unwrap();
    assert_eq!(ok.user_handle, vec![7; 16]);
    let plain = pk
        .get(get(&created.credential_id, None), origin.clone())
        .await
        .unwrap();
    assert_eq!(plain.authenticator_data[32] & 0x05, 0x01, "UP only");
    // Another site cannot use the credential.
    let evil = Origin::new("https", "evil.test", None).unwrap();
    assert!(
        pk.get(get(&created.credential_id, None), evil)
            .await
            .is_err()
    );

    // Locked: refused before the KDF runs.
    c.lock().await.unwrap();
    assert!(matches!(
        pk.create(req(None, UserVerification::Preferred), origin.clone())
            .await,
        Err(ClientError::Locked)
    ));
    assert!(matches!(
        pk.list("example.com", origin).await,
        Err(ClientError::Locked)
    ));
    mock.stop().await;
}

/// Revoking a device without key rotation (`WasUnlocked::No`): proof and
/// target checked first; afterwards the chain shows the device revoked.
#[tokio::test(flavor = "multi_thread")]
async fn revoke_without_rotation_checks_proof_and_target() {
    let mock = mock().await;
    let http = Arc::new(HyperHttp::new());
    let a = Arc::new(account(&mock, http.clone()).await);
    // Pair a second device.
    let offer = a.devices().start_pairing().await.unwrap();
    let b = Arc::new(RealClient::new(http.clone()));
    let session = b
        .onboarding()
        .pair_as_new_device(offer.link.clone(), device("phone"))
        .await
        .unwrap();
    let b2 = b.clone();
    let joined =
        tokio::spawn(async move { b2.onboarding().confirm_pairing(session.id, true).await });
    a.devices()
        .confirm_pairing(offer.id, true, pw(PW))
        .await
        .unwrap();
    joined.await.unwrap().unwrap();

    let list = a.devices().list().await.unwrap();
    assert_eq!(list.len(), 2);
    let me = list.iter().find(|d| d.this_device).unwrap().id.clone();
    let phone = list.iter().find(|d| d.name == "phone").unwrap().id.clone();
    let d = a.devices();
    let chosen = d
        .stay_preview(Some(phone.clone()))
        .await
        .unwrap()
        .suggested();
    assert!(invalid(
        &d.revoke(phone.clone(), WasUnlocked::No, chosen.clone(), pin())
            .await
            .unwrap_err(),
        "proof",
        InvalidReason::NotAllowed
    ));
    assert!(matches!(
        d.revoke(
            phone.clone(),
            WasUnlocked::No,
            chosen.clone(),
            pw("wrong password!")
        )
        .await,
        Err(ClientError::WrongPassword { .. })
    ));
    assert!(invalid(
        &d.revoke(me, WasUnlocked::No, chosen.clone(), pw(PW))
            .await
            .unwrap_err(),
        "id",
        InvalidReason::NotAllowed
    ));
    assert!(matches!(
        d.revoke(
            pr_client::DeviceId::from_bytes([0x33; 16]),
            WasUnlocked::No,
            chosen.clone(),
            pw(PW)
        )
        .await,
        Err(ClientError::NotFound {
            what: NotFoundKind::Device
        })
    ));
    assert!(!d.list().await.unwrap().iter().any(|x| x.revoked));

    let out = d
        .revoke(phone.clone(), WasUnlocked::No, chosen.clone(), pw(PW))
        .await
        .unwrap();
    assert!(!out.rotation_started);
    assert!(out.change_passwords.is_empty());
    assert!(!out.offer_new_recovery_code);
    let list = d.list().await.unwrap();
    assert!(list.iter().find(|x| x.id == phone).unwrap().revoked);
    assert!(matches!(
        d.revoke(phone.clone(), WasUnlocked::No, chosen.clone(), pw(PW))
            .await,
        Err(ClientError::InvalidState { .. })
    ));
    let log = a.account().security_log().await.unwrap();
    assert!(
        log.iter()
            .any(|e| e.kind == SecurityEventKind::DeviceRevoked && e.device_id == phone),
        "{log:?}"
    );
    // The revoked device is out: it cannot sync any more.
    let r = b.sync().now().await;
    assert!(matches!(r, Err(ClientError::DeviceRevoked)), "{r:?}");
    // The account keeps working.
    a.sync().now().await.unwrap();
    mock.stop().await;
}

/// The connection check against something that answers HTTP but is not a
/// PassReach server: reachable, identity failed, nothing after it.
#[tokio::test(flavor = "multi_thread")]
async fn connection_check_refuses_a_non_passreach_answer() {
    use pr_client::{DiagOutcome, DiagStep};
    use std::io::{Read, Write};
    // A plain web server: every request gets a small HTML page.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in listener.incoming() {
            let Ok(mut s) = s else { return };
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf);
            let body = b"<html>hello</html>";
            let head = format!(
                "HTTP/1.1 200 OK\r\ncontent-type: text/html\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(head.as_bytes());
            let _ = s.write_all(body);
        }
    });
    let c = RealClient::new(Arc::new(HyperHttp::new()));
    let r = c
        .diagnostics()
        .check_server(&format!("http://{addr}/"))
        .await
        .unwrap();
    let outcome = |s: DiagStep| r.iter().find(|x| x.step == s).unwrap().outcome.clone();
    assert_eq!(outcome(DiagStep::Tcp), DiagOutcome::Ok);
    assert_eq!(
        outcome(DiagStep::Tls),
        DiagOutcome::NotObservable,
        "plain http"
    );
    assert_eq!(
        outcome(DiagStep::ServerIdentity),
        DiagOutcome::Failed {
            error: ClientError::Server {
                code: "NotPassReach".into()
            }
        }
    );
    assert_eq!(outcome(DiagStep::Auth), DiagOutcome::Skipped);
    assert_eq!(outcome(DiagStep::Vault), DiagOutcome::NotObservable);

    // The account's own server while locked: identity pinned and fine,
    // the vault state is not observable.
    let mock = mock().await;
    let a = account(&mock, Arc::new(HyperHttp::new())).await;
    a.lock().await.unwrap();
    let r = a
        .diagnostics()
        .check_server(&mock.base_url())
        .await
        .unwrap();
    let outcome = |s: DiagStep| r.iter().find(|x| x.step == s).unwrap().outcome.clone();
    assert_eq!(outcome(DiagStep::ServerIdentity), DiagOutcome::Ok, "{r:?}");
    assert_eq!(
        outcome(DiagStep::Vault),
        DiagOutcome::NotObservable,
        "{r:?}"
    );
    mock.stop().await;
}

/// ADR 0700: saves, explicit syncs and the live sync at the same time. No
/// call fails, nothing is lost or doubled, nothing stays unsent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn syncs_at_the_same_time_do_not_disturb_each_other() {
    let mock = mock().await;
    let c = Arc::new(account(&mock, Arc::new(HyperHttp::new())).await);
    c.sync().now().await.unwrap();
    let live = {
        let c = Arc::clone(&c);
        tokio::spawn(async move {
            loop {
                c.watch_once().await.expect("live sync");
            }
        })
    };
    let mut writers = Vec::new();
    for w in 0..3 {
        let c = Arc::clone(&c);
        writers.push(tokio::spawn(async move {
            for i in 0..8 {
                c.vault()
                    .create(login(&format!("Site{w}x{i}"), "pw", &[]))
                    .await
                    .expect("create");
                c.sync().now().await.expect("sync after the save");
            }
        }));
    }
    for w in writers {
        w.await.unwrap();
    }
    assert!(!live.is_finished(), "the live sync failed");
    live.abort();
    c.sync().now().await.unwrap();
    assert_eq!(c.status().pending_writes, 0);
    assert_eq!(c.status().conflicts, 0);
    let mut all = names(&c, ListView::All).await;
    assert_eq!(all.len(), 24);
    all.dedup();
    assert_eq!(all.len(), 24, "an item was doubled");
}
