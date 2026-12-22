// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Import and export of the real client against the in-process mock server
//! (ADR 0745): a full synthetic Bitwarden export goes in, comes out as
//! PRX1, and goes into the empty account of another person; every field is
//! compared. The mapping itself is tested in `pr-import/tests/moving.rs`.

#![allow(clippy::unwrap_used, clippy::expect_used, reason = "integration test")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use pr_client::real::{RealClient, invite_link};
use pr_client::{
    AccessProof, Client, ClientError, DeviceInfo, DevicePlatform, ExportFormat, ExportRequest,
    FieldValue, ImportChoice, ImportEntryStatus, ImportFormat, ImportReport, ImportRequest,
    InvalidReason, ItemId, ItemView, ListFilter, ListView, NotFoundKind, Origin, PasskeyGetRequest,
    SecretBytes, SecretString, SecurityEventKind, UserVerification,
};
use pr_import::passreach::{self, Export};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_sync::native::HyperHttp;

#[path = "../../pr-import/tests/common/native.rs"]
mod native;
use native::native;

const PW: &str = "correct horse battery staple";
const FILE_PW: &str = "export password 1";
const FIXTURE: &str = include_str!("../../pr-import/tests/fixtures/bitwarden-full.json");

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

/// A new account, with its emergency kit link.
async fn account(mock: &MockServer) -> (RealClient, SecretString) {
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let c = RealClient::new(Arc::new(HyperHttp::new()));
    let kit = c
        .onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .expect("create account");
    (c, kit.link)
}

fn file(content: &[u8], password: Option<&str>) -> ImportRequest {
    ImportRequest {
        content: SecretBytes::new(content.to_vec()),
        format: None,
        password: password.map(SecretString::from),
    }
}

async fn import(c: &RealClient, request: ImportRequest) -> ImportReport {
    let plan = c.transfer().plan_import(request).await.unwrap();
    c.transfer()
        .apply_import(plan.id, ImportChoice::default())
        .await
        .unwrap()
}

async fn export(c: &RealClient) -> Vec<u8> {
    c.transfer()
        .export(ExportRequest {
            format: ExportFormat::PassReachEncrypted,
            proof: pw(PW),
            export_password: Some(FILE_PW.into()),
        })
        .await
        .unwrap()
        .content
        .expose()
        .to_vec()
}

fn open(file: &[u8]) -> Export {
    passreach::open(file, FILE_PW.as_bytes()).unwrap()
}

async fn count(c: &RealClient) -> usize {
    let mut n = 0;
    for view in [ListView::All, ListView::Archive, ListView::Trash] {
        let filter = ListFilter {
            view,
            ..ListFilter::default()
        };
        n += c.vault().list(filter).await.unwrap().len();
    }
    n
}

async fn by_name(c: &RealClient, name: &str) -> ItemView {
    let list = c.vault().list(ListFilter::default()).await.unwrap();
    let id = list.into_iter().find(|i| i.name == name).expect(name).id;
    c.vault().get(id).await.unwrap()
}

/// Exports sorted by content, so that two vaults can be compared.
fn sorted(mut e: Export) -> Export {
    e.items
        .sort_by_key(|i| (i.name.clone(), i.created_at, i.modified_at));
    e
}

/// Part of the report line about items this version cannot open yet; only
/// `an_imported_reprompt_item_opens_or_is_named` looks at it.
const CANNOT_ASK_AGAIN: &str = "its secrets cannot be opened";

/// The report without the lines of [`CANNOT_ASK_AGAIN`].
fn other_lines(r: &ImportReport) -> Vec<&str> {
    r.skipped
        .iter()
        .map(|s| s.reason.as_str())
        .filter(|l| !l.contains(CANNOT_ASK_AGAIN))
        .collect()
}

fn report_text(r: &ImportReport) -> String {
    r.skipped
        .iter()
        .map(|s| s.reason.as_str())
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test(flavor = "multi_thread")]
async fn bitwarden_in_prx1_out_into_an_empty_account() {
    let mock = mock().await;
    let (a, kit) = account(&mock).await;

    // In, from the password-protected Bitwarden export.
    let sealed = pr_import::bitwarden::seal_protected(FIXTURE.as_bytes(), "bw file pw").unwrap();
    let t = a.transfer();
    let guess = t
        .detect(SecretBytes::new(sealed.as_bytes().to_vec()))
        .await
        .unwrap();
    assert_eq!(guess[0].format, ImportFormat::BitwardenEncryptedJson);
    assert!(matches!(
        t.plan_import(file(sealed.as_bytes(), None)).await,
        Err(ClientError::InvalidInput { argument, reason: InvalidReason::Empty }) if argument == "password"
    ));
    assert_eq!(
        t.plan_import(file(sealed.as_bytes(), Some("wrong")))
            .await
            .unwrap_err(),
        ClientError::WrongFilePassword
    );
    let first = import(&a, file(sealed.as_bytes(), Some("bw file pw"))).await;
    assert_eq!((first.imported, first.duplicates_skipped), (14, 0));
    let text = report_text(&first);
    for words in [
        "passkey for rsa.example.test not taken over",
        "contract.pdf",
        "\"login.loginExtra\" is unknown",
    ] {
        assert!(text.contains(words), "{words}\n{text}");
    }
    assert_eq!(count(&a).await, 14);

    // The same content again, now from the plain file: nothing is added.
    let plan = t.plan_import(file(FIXTURE.as_bytes(), None)).await.unwrap();
    assert_eq!(plan.format, ImportFormat::BitwardenJson);
    assert!(
        plan.entries
            .iter()
            .all(|e| matches!(e.status, ImportEntryStatus::Duplicate { .. })),
        "{plan:?}"
    );
    let again = t
        .apply_import(plan.id, ImportChoice::default())
        .await
        .unwrap();
    assert_eq!((again.imported, again.duplicates_skipped), (0, 14));
    assert_eq!(count(&a).await, 14);

    // Another device of the account sees the same after a sync.
    a.sync().now().await.unwrap();
    let b = RealClient::new(Arc::new(HyperHttp::new()));
    b.onboarding()
        .login_with_emergency_kit(kit, PW.into(), device("second"))
        .await
        .unwrap();
    let out = export(&a).await;
    let in_a = sorted(open(&out));
    assert_eq!(sorted(open(&export(&b).await)), in_a);

    // The export holds what was imported, the trash and all.
    assert_eq!(in_a.items.len(), 14);
    assert!(in_a.left_out().is_empty(), "{:?}", in_a.left_out());
    let every = in_a
        .items
        .iter()
        .find(|i| i.name == "Everything Login")
        .unwrap();
    assert_eq!(every.passkeys.len(), 2);
    assert_eq!(every.password_history.len(), 2);
    assert!(in_a.items.iter().any(|i| i.trashed_at.is_some()));
    assert!(in_a.items.iter().any(|i| i.archived));
    assert!(in_a.items.iter().any(|i| i.reprompt));

    // Into the empty account of someone else: field by field the same.
    let (other, _) = account(&mock).await;
    let r = import(&other, file(&out, Some(FILE_PW))).await;
    assert_eq!((r.imported, r.duplicates_skipped), (14, 0));
    assert_eq!(other_lines(&r), Vec::<&str>::new());
    assert_eq!(sorted(open(&export(&other).await)), in_a);
    let r = import(&other, file(&out, Some(FILE_PW))).await;
    assert_eq!((r.imported, r.duplicates_skipped), (0, 14));

    // And they work: one-time code, linked field, passkey.
    let v = by_name(&other, "Everything Login").await;
    let code = other.totp().code(v.summary.id.clone()).await.unwrap();
    assert_eq!(code.code.expose().len(), 6);
    let linked = v.fields.iter().find(|f| f.label == "Shows user").unwrap();
    assert_eq!(
        linked.value,
        FieldValue::Linked {
            target: Some(v.fields[0].field_id.clone()),
            broken: false
        }
    );
    let origin = Origin::new("https", "example.test", None).unwrap();
    let candidates = other
        .passkeys()
        .list("example.test", origin.clone())
        .await
        .unwrap();
    assert_eq!(candidates.len(), 1);
    let signed = other
        .passkeys()
        .get(
            PasskeyGetRequest {
                rp_id: "example.test".into(),
                challenge: b"login".to_vec(),
                credential_id: v.passkeys[0].credential_id.clone(),
                user_verification: UserVerification::Preferred,
                proof: Some(pw(PW)),
            },
            origin,
        )
        .await
        .unwrap();
    assert!(!signed.signature.is_empty());
    mock.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn duplicates_are_told_from_look_alikes() {
    let mock = mock().await;
    let (c, _) = account(&mock).await;
    let csv = |password: &str| {
        format!("name,url,username,password\nMail,https://mail.test,al,{password}\n").into_bytes()
    };
    assert_eq!(import(&c, file(&csv("one"), None)).await.imported, 1);
    // Same item, other password: both are kept and the report says so.
    let r = import(&c, file(&csv("two"), None)).await;
    assert_eq!((r.imported, r.duplicates_skipped), (1, 0));
    assert!(report_text(&r).contains("Mail: the vault already has an item with this name"));
    // On request a duplicate is imported as a new item.
    let t = c.transfer();
    let plan = t.plan_import(file(&csv("one"), None)).await.unwrap();
    let r = t
        .apply_import(
            plan.id,
            ImportChoice {
                include_duplicates: true,
            },
        )
        .await
        .unwrap();
    assert_eq!((r.imported, r.duplicates_skipped), (1, 0));
    assert_eq!(count(&c).await, 3);
    // A favourite mark set here does not make it another item, but the
    // report names the difference.
    let list = c.vault().list(ListFilter::default()).await.unwrap();
    for i in &list {
        c.vault().set_favorite(i.id.clone(), true).await.unwrap();
    }
    let r = import(&c, file(&csv("two"), None)).await;
    assert_eq!((r.imported, r.duplicates_skipped), (0, 1));
    assert!(report_text(&r).contains("Mail: already in the vault; its tags"));
    // An item in the trash does not stand in for the one in the file.
    for i in &list {
        c.vault().trash(i.id.clone()).await.unwrap();
    }
    let r = import(&c, file(&csv("two"), None)).await;
    assert_eq!((r.imported, r.duplicates_skipped), (1, 0));
    mock.stop().await;
}

#[tokio::test(flavor = "multi_thread")]
async fn exports_and_plans_fail_closed() {
    let mock = mock().await;
    let (c, _) = account(&mock).await;
    let t = c.transfer();
    let request = |proof: AccessProof, password: Option<&str>| ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof,
        export_password: password.map(SecretString::from),
    };
    assert!(matches!(
        t.export(request(pw("wrong"), Some(FILE_PW))).await,
        Err(ClientError::WrongPassword { .. })
    ));
    assert!(matches!(
        t.export(request(AccessProof::Pin("1234".into()), Some(FILE_PW)))
            .await,
        Err(ClientError::InvalidInput { .. })
    ));
    for short in [None, Some("1234567")] {
        assert!(matches!(
            t.export(request(pw(PW), short)).await,
            Err(ClientError::PasswordTooShort { min: 8 })
        ));
    }
    let exported = |log: Vec<pr_client::SecurityEvent>| {
        log.iter()
            .filter(|e| e.kind == SecurityEventKind::Exported)
            .count()
    };
    assert_eq!(exported(c.account().security_log().await.unwrap()), 0);
    let empty = export(&c).await;
    assert!(open(&empty).items.is_empty());
    assert_eq!(exported(c.account().security_log().await.unwrap()), 1);

    // Damaged and foreign files.
    let mut broken = empty.clone();
    *broken.last_mut().unwrap() ^= 1;
    assert_eq!(
        t.plan_import(file(&broken, Some(FILE_PW)))
            .await
            .unwrap_err(),
        ClientError::WrongFilePassword
    );
    for content in [&b"garbage"[..], b"{\"a\":1}"] {
        assert!(matches!(
            t.plan_import(file(content, None)).await,
            Err(ClientError::InvalidInput { argument, .. }) if argument == "content"
        ));
    }
    let account_key = br#"{"encrypted":true,"items":[]}"#;
    assert!(matches!(
        t.plan_import(file(account_key, Some("x"))).await,
        Err(ClientError::Unsupported { .. })
    ));

    // A plan is used up, can be dropped, and does not outlive a lock.
    let csv = b"name,url,username,password\nA,https://a.test,a,p\n,,,\n";
    let gone = ClientError::not_found(NotFoundKind::ImportPlan);
    let plan = t.plan_import(file(csv, None)).await.unwrap();
    t.apply_import(plan.id.clone(), ImportChoice::default())
        .await
        .unwrap();
    assert_eq!(
        t.apply_import(plan.id, ImportChoice::default())
            .await
            .unwrap_err(),
        gone
    );
    let plan = t.plan_import(file(csv, None)).await.unwrap();
    t.discard_import(plan.id.clone()).await.unwrap();
    assert_eq!(t.discard_import(plan.id).await.unwrap_err(), gone);
    let first = t.plan_import(file(csv, None)).await.unwrap();
    for _ in 0..4 {
        t.plan_import(file(csv, None)).await.unwrap();
    }
    assert_eq!(t.discard_import(first.id).await.unwrap_err(), gone);
    let plan = t.plan_import(file(csv, None)).await.unwrap();
    c.lock().await.unwrap();
    assert_eq!(
        t.plan_import(file(csv, None)).await.unwrap_err(),
        ClientError::Locked
    );
    assert_eq!(
        t.export(request(pw(PW), Some(FILE_PW))).await.unwrap_err(),
        ClientError::Locked
    );
    c.unlock_with_password(PW.into()).await.unwrap();
    assert_eq!(
        t.apply_import(plan.id, ImportChoice::default())
            .await
            .unwrap_err(),
        gone
    );

    // An entry that is no item, or too large for one, is named and the
    // rest is imported.
    let big = "x".repeat(300 * 1024);
    let json = format!(
        r#"{{"items":[7,{{"type":2,"name":"Huge","notes":"{big}"}},{{"type":2,"name":"Fine","notes":"n"}}]}}"#
    );
    let r = import(&c, file(json.as_bytes(), None)).await;
    assert_eq!(r.imported, 1);
    let text = report_text(&r);
    assert!(text.contains("Huge: not imported: is too large"), "{text}");
    assert_eq!(r.skipped[0].position, 1);
    mock.stop().await;
}

/// More items than one commit holds: all of them reach the server and the
/// next device, and importing the file there adds nothing.
#[tokio::test(flavor = "multi_thread")]
async fn two_thousand_items_reach_the_server() {
    let mock = mock().await;
    let (c, kit) = account(&mock).await;
    let items: Vec<String> = (0..2_000)
        .map(|n| {
            format!(
                r#"{{"type":1,"name":"Item {n}","notes":"note {n}","login":{{"username":"u{n}","password":"p{n}","uris":[{{"match":null,"uri":"https://s{n}.test"}}]}}}}"#
            )
        })
        .collect();
    let json = format!(r#"{{"items":[{}]}}"#, items.join(","));
    let r = import(&c, file(json.as_bytes(), None)).await;
    assert_eq!(r.imported, 2_000);
    c.sync().now().await.unwrap();
    assert_eq!(c.status().pending_writes, 0);
    let b = RealClient::new(Arc::new(HyperHttp::new()));
    b.onboarding()
        .login_with_emergency_kit(kit, PW.into(), device("second"))
        .await
        .unwrap();
    assert_eq!(count(&b).await, 2_000);
    let r = import(&b, file(json.as_bytes(), None)).await;
    assert_eq!((r.imported, r.duplicates_skipped), (0, 2_000));
    let _: ItemId = by_name(&b, "Item 1999").await.summary.id;
    mock.stop().await;
}

/// An item made in PassReach with every key an item can have goes through a
/// file into one account and from there into an empty one. The comparison is
/// with what went in, so a step that drops a key shows.
#[tokio::test(flavor = "multi_thread")]
async fn a_native_item_keeps_every_key() {
    let mock = mock().await;
    let item = native();
    let source = Export {
        items: vec![item.clone()],
        omitted: Vec::new(),
    };
    let file_of = |e: &Export| {
        passreach::seal(e, FILE_PW.as_bytes(), &pr_crypto::KdfParams::DEFAULT).unwrap()
    };
    let (a, _) = account(&mock).await;
    let r = import(&a, file(&file_of(&source), Some(FILE_PW))).await;
    assert_eq!((r.imported, other_lines(&r)), (1, Vec::new()));
    let out = export(&a).await;
    assert_eq!(open(&out), source);
    let (b, _) = account(&mock).await;
    let r = import(&b, file(&out, Some(FILE_PW))).await;
    assert_eq!((r.imported, other_lines(&r)), (1, Vec::new()));
    assert_eq!(open(&export(&b).await), source);

    // An attachment stays behind: named in the export and at the import.
    let filter = ListFilter {
        view: ListView::Trash,
        ..ListFilter::default()
    };
    let id = a.vault().list(filter).await.unwrap()[0].id.clone();
    a.vault()
        .add_attachment(id, "scan.pdf", SecretBytes::new(vec![1; 77]))
        .await
        .unwrap();
    let out = export(&a).await;
    let named = open(&out).left_out();
    assert_eq!(named.len(), 1, "{named:?}");
    assert!(named[0].contains("scan.pdf") && named[0].contains("77 bytes"));
    let (c, _) = account(&mock).await;
    let r = import(&c, file(&out, Some(FILE_PW))).await;
    assert_eq!(r.imported, 1);
    assert!(report_text(&r).contains("scan.pdf"));
    mock.stop().await;
}

/// A store whose writes fail on demand.
struct FailingStore {
    inner: pr_store::MemoryStore,
    fail: AtomicBool,
}

impl pr_store::Store for FailingStore {
    fn get(
        &self,
        table: pr_store::Table,
        key: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<Option<Vec<u8>>, pr_store::StoreError>> {
        self.inner.get(table, key)
    }
    fn scan(
        &self,
        table: pr_store::Table,
        prefix: &[u8],
    ) -> pr_store::BoxFuture<'_, Result<pr_store::Entries, pr_store::StoreError>> {
        self.inner.scan(table, prefix)
    }
    fn commit(
        &self,
        ops: Vec<pr_store::StoreOp>,
    ) -> pr_store::BoxFuture<'_, Result<(), pr_store::StoreError>> {
        if self.fail.load(Ordering::SeqCst) {
            return Box::pin(async { Err(pr_store::StoreError::Full) });
        }
        self.inner.commit(ops)
    }
}

/// Secure slots in memory (stands in for the OS keychain).
#[derive(Default)]
struct Slots(std::sync::Mutex<std::collections::BTreeMap<String, Vec<u8>>>);

type Slot<'a, T> = pr_client::BoxFuture<'a, Result<T, pr_client::platform::PlatformError>>;

impl pr_client::platform::Platform for Slots {
    fn random(&self, buf: &mut [u8]) -> Result<(), pr_client::platform::PlatformError> {
        buf.fill(7);
        Ok(())
    }
    fn now(&self) -> u64 {
        0
    }
    fn secure_slot_get(&self, name: &str) -> Slot<'_, Option<SecretBytes>> {
        let v = self.0.lock().unwrap().get(name).cloned();
        Box::pin(async move { Ok(v.map(SecretBytes::from)) })
    }
    fn secure_slot_put(&self, name: &str, value: SecretBytes) -> Slot<'_, ()> {
        let value = value.expose().to_vec();
        self.0.lock().unwrap().insert(name.to_owned(), value);
        Box::pin(async { Ok(()) })
    }
    fn secure_slot_delete(&self, name: &str) -> Slot<'_, ()> {
        self.0.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> pr_client::platform::Argon2Hint {
        pr_client::platform::Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: false,
        }
    }
}

/// All items or none: if the import cannot be saved, nothing of it stays,
/// neither here nor on the server, and it can be repeated.
#[tokio::test(flavor = "multi_thread")]
async fn an_import_that_cannot_be_saved_leaves_nothing() {
    let mock = mock().await;
    let store = Arc::new(FailingStore {
        inner: pr_store::MemoryStore::default(),
        fail: AtomicBool::new(false),
    });
    let slots = Arc::new(Slots::default());
    let c = RealClient::with_storage(Arc::new(HyperHttp::new()), store.clone(), slots);
    let token = mock.add_invite(None);
    let link = invite_link(&mock.base_url(), &mock.server_id(), &token);
    let kit = c
        .onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap()
        .link;
    let own = b"name,url,username,password\nOwn,https://own.test,a,p\n";
    assert_eq!(import(&c, file(own, None)).await.imported, 1);

    let t = c.transfer();
    let plan = t.plan_import(file(FIXTURE.as_bytes(), None)).await.unwrap();
    store.fail.store(true, Ordering::SeqCst);
    t.apply_import(plan.id, ImportChoice::default())
        .await
        .unwrap_err();
    store.fail.store(false, Ordering::SeqCst);
    assert_eq!(count(&c).await, 1, "only what was there before");
    c.sync().now().await.unwrap();
    let other = RealClient::new(Arc::new(HyperHttp::new()));
    other
        .onboarding()
        .login_with_emergency_kit(kit, PW.into(), device("second"))
        .await
        .unwrap();
    assert_eq!(count(&other).await, 1);

    let r = import(&c, file(FIXTURE.as_bytes(), None)).await;
    assert_eq!((r.imported, r.duplicates_skipped), (14, 0));
    assert_eq!(count(&c).await, 15);
    mock.stop().await;
}

/// Every Bitwarden item with "master password re-prompt" asks again here. As
/// long as the client cannot ask, the report names each of them; once it can,
/// the item opens and the report must not say otherwise.
#[tokio::test(flavor = "multi_thread")]
async fn an_imported_reprompt_item_opens_or_is_named() {
    let mock = mock().await;
    let (c, _) = account(&mock).await;
    let r = import(&c, file(FIXTURE.as_bytes(), None)).await;
    let named: Vec<&str> = r
        .skipped
        .iter()
        .map(|s| s.reason.as_str())
        .filter(|l| l.contains(CANNOT_ASK_AGAIN))
        .collect();
    let v = by_name(&c, "Reprompt Login").await;
    let FieldValue::Hidden { handle } = &v.fields[1].value else {
        unreachable!("the password is hidden")
    };
    assert_eq!(
        c.vault().reveal(handle.clone()).await.unwrap_err(),
        ClientError::RepromptRequired
    );
    match c.account().confirm_access(pw(PW)).await {
        Err(ClientError::Unsupported { .. }) => {
            let asks = open(&export(&c).await);
            let asks: Vec<_> = asks.items.iter().filter(|i| i.reprompt).collect();
            assert!(!asks.is_empty());
            assert_eq!(named.len(), asks.len(), "{named:?}");
            for i in asks {
                let start = format!("{}: ", i.name);
                assert!(named.iter().any(|l| l.starts_with(&start)), "{named:?}");
            }
        }
        other => {
            other.unwrap();
            let shown = c.vault().reveal(handle.clone()).await.unwrap();
            assert_eq!(shown.expose(), "reprompt-secret-5");
            assert!(
                named.is_empty(),
                "these items open now: remove CANNOT_ASK_AGAIN from real/transfer.rs"
            );
        }
    }
    mock.stop().await;
}
