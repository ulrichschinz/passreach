// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Edits from an older revision and conflicts of the real client against
//! the in-process mock server (ADR 0730, 0731): what was saved from an open
//! form never overwrites another change silently, and every losing value can
//! be seen, taken or dropped.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "integration test"
)]

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use pr_client::real::{RealClient, invite_link};
use pr_client::{
    AccessProof, BoxFuture, Client, ClientError, ConflictRef, ConflictView, DeviceInfo,
    DevicePlatform, FieldDraft, FieldInput, FieldKind, FieldValue, ItemDraft, ItemId, ItemView,
    ListFilter, MatchMode, NotFoundKind, Resolution, SecretBytes, SecretString, UriView,
    platform::{Argon2Hint, Platform, PlatformError},
};
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_store::{Entries, Guard, MemoryStore, Store, StoreError, StoreOp, Table};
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

fn device(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Cli,
    }
}

/// Two devices of one account that both hold the item `Mail`.
struct Two {
    _mock: MockServer,
    a: RealClient,
    b: RealClient,
    id: ItemId,
}

async fn server() -> (MockServer, String) {
    let key = pr_crypto::SigningKey::generate().unwrap();
    let public = key.verifying_key().as_bytes().to_vec();
    let mock = MockServer::start(Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        signer: Some(Arc::new(RealSigner { key, public })),
        ..Config::default()
    })
    .await
    .unwrap();
    let link = invite_link(&mock.base_url(), &mock.server_id(), &mock.add_invite(None));
    (mock, link)
}

async fn two() -> Two {
    let (mock, link) = server().await;
    let http = Arc::new(HyperHttp::new());
    let a = RealClient::new(http.clone());
    let kit = a
        .onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap();
    let id = a
        .vault()
        .create(ItemDraft {
            template: "login".to_owned(),
            name: "Mail".to_owned(),
            fields: vec![
                FieldDraft::new(FieldKind::Username, "Username", "alice"),
                FieldDraft::new(FieldKind::Password, "Password", "pw-0"),
            ],
            uris: vec![UriView {
                uri: "https://mail.example".to_owned(),
                match_mode: MatchMode::Host,
            }],
            ..ItemDraft::default()
        })
        .await
        .unwrap()
        .summary
        .id;
    a.sync().now().await.unwrap();
    let b = RealClient::new(http);
    b.onboarding()
        .login_with_emergency_kit(kit.link.clone(), SecretString::from(PW), device("phone"))
        .await
        .unwrap();
    Two {
        _mock: mock,
        a,
        b,
        id,
    }
}

/// What an edit form sends back for an item it showed.
fn form(v: &ItemView) -> ItemDraft {
    ItemDraft {
        template: v.summary.template.clone(),
        name: v.summary.name.clone(),
        fields: v
            .fields
            .iter()
            .map(|f| FieldDraft {
                field_id: Some(f.field_id.clone()),
                kind: f.kind.clone(),
                label: f.label.clone(),
                section: f.section.clone(),
                sensitive: f.sensitive,
                value: match &f.value {
                    FieldValue::Plain { value } => {
                        FieldInput::Set(SecretString::from(value.as_str()))
                    }
                    _ => FieldInput::Keep,
                },
            })
            .collect(),
        uris: v.uris.clone(),
        tags: v.summary.tags.clone(),
        notes: v.notes.clone(),
        favorite: v.summary.favorite,
        reprompt: v.summary.reprompt,
        sigil_override: v.sigil_override.clone(),
    }
}

fn set(d: &mut ItemDraft, field: usize, value: &str) {
    d.fields[field].value = FieldInput::Set(SecretString::from(value));
}

fn plain(v: &ItemView, label: &str) -> Option<String> {
    let f = v.fields.iter().find(|f| f.label == label)?;
    match &f.value {
        FieldValue::Plain { value } => Some(value.clone()),
        _ => None,
    }
}

async fn reveal(c: &RealClient, value: &FieldValue) -> String {
    let FieldValue::Hidden { handle } = value else {
        panic!("not hidden: {value:?}")
    };
    let v = c.vault().reveal(handle.clone()).await.unwrap();
    v.expose().to_owned()
}

async fn password(c: &RealClient, v: &ItemView) -> String {
    let f = v.fields.iter().find(|f| f.label == "Password").unwrap();
    reveal(c, &f.value).await
}

impl Two {
    async fn get(&self, c: &RealClient) -> ItemView {
        c.vault().get(self.id.clone()).await.unwrap()
    }

    /// Saves a form that was filled from `shown`.
    async fn save(
        &self,
        c: &RealClient,
        shown: &ItemView,
        change: impl FnOnce(&mut ItemDraft),
    ) -> ItemView {
        let mut d = form(shown);
        change(&mut d);
        c.vault()
            .update(self.id.clone(), shown.revision, d)
            .await
            .unwrap()
    }

    /// A changes the item and sends it; B does not know yet.
    async fn change_on_a(&self, change: impl FnOnce(&mut ItemDraft)) {
        let shown = self.get(&self.a).await;
        self.save(&self.a, &shown, change).await;
        self.a.sync().now().await.unwrap();
    }

    /// B changes the item and A receives it.
    async fn change_on_b(&self, change: impl FnOnce(&mut ItemDraft)) {
        self.b.sync().now().await.unwrap();
        let shown = self.get(&self.b).await;
        self.save(&self.b, &shown, change).await;
        self.b.sync().now().await.unwrap();
        self.a.sync().now().await.unwrap();
    }
}

/// A password that lost against another device stands at the end of the
/// history but is one of its newest entries. With a full history the next
/// replaced passwords push out the oldest ones, not this one.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_password_history_loses_its_oldest_entry() {
    let t = two().await;
    let password_to = |value: String| move |d: &mut ItemDraft| set(d, 1, &value);
    for n in 1..=18 {
        let shown = t.get(&t.a).await;
        t.save(&t.a, &shown, password_to(format!("pw-{n}"))).await;
    }
    t.a.sync().now().await.unwrap();
    t.b.sync().now().await.unwrap();
    // The history counts in seconds.
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    for value in ["phone-1", "phone-2"] {
        let shown = t.get(&t.b).await;
        t.save(&t.b, &shown, password_to(value.to_owned())).await;
    }
    t.change_on_a(password_to("laptop-1".to_owned())).await;
    t.b.sync().now().await.unwrap();
    t.a.sync().now().await.unwrap();
    let shown = t.get(&t.a).await;
    assert_eq!(password(&t.a, &shown).await, "laptop-1");
    assert_eq!(shown.password_history.len(), 20);

    // One more by an edit, one by going back to an old revision.
    t.save(&t.a, &shown, password_to("laptop-2".to_owned()))
        .await;
    let old = t.a.vault().history(t.id.clone()).await.unwrap();
    let first = old.iter().map(|r| r.revision).min().unwrap();
    let v =
        t.a.vault()
            .restore_revision(t.id.clone(), first)
            .await
            .unwrap();
    let mut kept = Vec::new();
    for h in &v.password_history {
        let value = t.a.vault().reveal(h.handle.clone()).await.unwrap();
        kept.push(value.expose().to_owned());
    }
    assert_eq!(kept.len(), 20);
    for value in ["phone-1", "phone-2", "laptop-1", "laptop-2"] {
        assert!(kept.iter().any(|k| k == value), "{value}: {kept:?}");
    }
}

/// An old revision replaces every password of the item, or takes it away
/// with its field. All of them go into the history, as with an edit; the one
/// that stays as it is does not.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_revision_keeps_every_password_it_replaces() {
    let t = two().await;
    let password_field =
        |label: &str, value: &str| FieldDraft::new(FieldKind::Password, label, value);
    let shown = t.get(&t.a).await;
    t.save(&t.a, &shown, |d| {
        d.fields.push(password_field("Admin", "admin-1"));
        d.fields.push(password_field("Backup", "backup-1"));
    })
    .await;
    t.a.sync().now().await.unwrap();
    let v = t.get(&t.a).await;
    let first = v.revision;
    let v = t
        .save(&t.a, &v, |d| {
            set(d, 1, "login-2");
            set(d, d.fields.len() - 2, "admin-2");
            d.fields.push(password_field("New", "new-1"));
        })
        .await;
    let had = v.password_history.len();
    let v =
        t.a.vault()
            .restore_revision(t.id.clone(), first)
            .await
            .unwrap();
    let mut kept = Vec::new();
    for h in &v.password_history {
        let value = t.a.vault().reveal(h.handle.clone()).await.unwrap();
        kept.push(value.expose().to_owned());
    }
    for value in ["login-2", "admin-2", "new-1"] {
        assert!(kept.iter().any(|k| k == value), "{value}: {kept:?}");
    }
    assert_eq!(kept.len(), had + 3, "{kept:?}");
}

/// The form was opened before a remote change arrived: both changes stay.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_opened_before_a_remote_change_keeps_that_change() {
    let t = two().await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| {
        set(d, 0, "alice@new");
        d.fields
            .push(FieldDraft::new(FieldKind::Text, "Customer no", "4711"));
        d.uris.push(UriView {
            uri: "https://webmail.example".to_owned(),
            match_mode: MatchMode::Exact,
        });
    })
    .await;
    t.save(&t.a, &open, |d| d.notes = "called support".into())
        .await;
    t.a.sync().now().await.unwrap();
    t.b.sync().now().await.unwrap();
    for c in [&t.a, &t.b] {
        let v = t.get(c).await;
        assert_eq!(plain(&v, "Username").as_deref(), Some("alice@new"));
        assert_eq!(plain(&v, "Customer no").as_deref(), Some("4711"));
        assert_eq!(v.uris.len(), 2);
        assert_eq!(v.notes, "called support");
        assert!(!v.summary.has_conflict);
        assert_eq!(c.status().conflicts, 0);
    }
}

/// Both changed the same values: the stored ones stay, the form's become
/// conflicts that can be seen on every device and taken over.
#[tokio::test(flavor = "multi_thread")]
async fn values_that_cannot_be_merged_become_visible_conflicts() {
    let t = two().await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| {
        set(d, 0, "from-b");
        set(d, 1, "pw-b");
    })
    .await;
    let saved = t
        .save(&t.a, &open, |d| {
            set(d, 0, "from-a");
            set(d, 1, "pw-a");
        })
        .await;
    assert_eq!(plain(&saved, "Username").as_deref(), Some("from-b"));
    assert_eq!(password(&t.a, &saved).await, "pw-b");
    assert!(saved.summary.has_conflict);
    assert_eq!(saved.conflicts.len(), 2, "{:?}", saved.conflicts);
    // Items are counted, not entries.
    assert_eq!(t.a.status().conflicts, 1);

    t.a.sync().now().await.unwrap();
    let report = t.b.sync().now().await.unwrap();
    assert_eq!(report.new_conflicts, 1);
    assert_eq!(t.b.sync().state().await.unwrap().conflicts, 1);
    let list = t.b.conflicts().list().await.unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].item.id, t.id);
    let of = |label: &str| -> ConflictView {
        let mut c = list[0].conflicts.iter().filter(|c| c.label == label);
        let found = c.next().unwrap().clone();
        assert!(c.next().is_none());
        found
    };
    let (user, pw) = (of("Username"), of("Password"));
    assert!(matches!(user.target, ConflictRef::Field { .. }));
    assert_eq!(user.device_name.as_deref(), Some("laptop"));
    assert_eq!(
        user.other,
        FieldValue::Plain {
            value: "from-a".into()
        }
    );
    assert_eq!(reveal(&t.b, &pw.other).await, "pw-a");

    // Resolved one by one on B; A follows.
    let v =
        t.b.conflicts()
            .resolve(t.id.clone(), user.id, Resolution::KeepCurrent)
            .await
            .unwrap();
    assert_eq!(plain(&v, "Username").as_deref(), Some("from-b"));
    assert_eq!(v.conflicts.len(), 1);
    let v =
        t.b.conflicts()
            .resolve(t.id.clone(), pw.id.clone(), Resolution::UseOther)
            .await
            .unwrap();
    assert_eq!(password(&t.b, &v).await, "pw-a");
    let mut old = Vec::new();
    for h in &v.password_history {
        old.push(
            t.b.vault()
                .reveal(h.handle.clone())
                .await
                .unwrap()
                .expose()
                .to_owned(),
        );
    }
    assert!(old.contains(&"pw-b".to_owned()), "{old:?}");
    assert_eq!(
        t.b.conflicts()
            .resolve(t.id.clone(), pw.id, Resolution::UseOther)
            .await
            .unwrap_err(),
        ClientError::NotFound {
            what: NotFoundKind::Conflict
        }
    );
    t.b.sync().now().await.unwrap();
    t.a.sync().now().await.unwrap();
    for c in [&t.a, &t.b] {
        assert_eq!(c.status().conflicts, 0);
        assert!(c.conflicts().list().await.unwrap().is_empty());
        let v = t.get(c).await;
        assert_eq!(password(c, &v).await, "pw-a");
    }
}

/// Local changes have no server revision yet. A form over one of them must
/// still find its base, before and after the upload.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_over_an_unsent_change_finds_its_base() {
    let t = two().await;
    let first = t.get(&t.a).await;
    let unsent = t.save(&t.a, &first, |d| set(d, 0, "u1")).await;
    // The live sync sends it while the form is open.
    t.a.sync().now().await.unwrap();
    let v = t.save(&t.a, &unsent, |d| set(d, 0, "u2")).await;
    assert_eq!(plain(&v, "Username").as_deref(), Some("u2"));
    assert!(!v.summary.has_conflict, "a false conflict");

    // Two windows over the same unsent change.
    let one = t.get(&t.a).await;
    let two = t.get(&t.a).await;
    assert_eq!(one.revision, two.revision);
    t.save(&t.a, &one, |d| d.name = "Mail (work)".into()).await;
    let v = t.save(&t.a, &two, |d| d.notes = "n".into()).await;
    assert_eq!(v.summary.name, "Mail (work)");
    assert_eq!(v.notes, "n");
    assert!(!v.summary.has_conflict);

    // The unsent change is merged with B's while the form is open.
    let open = t.get(&t.a).await;
    t.change_on_b(|d| d.tags = vec!["b".into()]).await;
    let v = t
        .save(&t.a, &open, |d| {
            d.name = "Mail (home)".into();
        })
        .await;
    assert_eq!(v.summary.name, "Mail (home)");
    assert_eq!(v.summary.tags, ["b"]);
    assert_eq!(v.notes, "n");
    assert!(!v.summary.has_conflict, "{:?}", v.conflicts);
}

/// A revision this client does not know: no base, so every difference is
/// shown and nothing is overwritten.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_base_overwrites_nothing() {
    let t = two().await;
    let shown = t.get(&t.a).await;
    let mut d = form(&shown);
    d.name = "Other".into();
    set(&mut d, 1, "pw-form");
    d.fields.remove(0);
    let v =
        t.a.vault()
            .update(t.id.clone(), shown.revision + 1000, d)
            .await
            .unwrap();
    assert_eq!(v.summary.name, "Mail");
    assert_eq!(plain(&v, "Username").as_deref(), Some("alice"));
    assert_eq!(password(&t.a, &v).await, "pw-0");
    let labels: Vec<_> = v.conflicts.iter().map(|c| c.label.as_str()).collect();
    assert_eq!(labels.len(), 2, "{labels:?}");
    let pw = v.conflicts.iter().find(|c| c.label == "Password").unwrap();
    assert_eq!(reveal(&t.a, &pw.other).await, "pw-form");
}

/// A trashed item's conflicts wait for nobody.
#[tokio::test(flavor = "multi_thread")]
async fn trashed_items_do_not_count() {
    let t = two().await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| d.name = "B".into()).await;
    t.save(&t.a, &open, |d| d.name = "A".into()).await;
    assert_eq!(t.a.status().conflicts, 1);
    t.a.vault().trash(t.id.clone()).await.unwrap();
    assert_eq!(t.a.status().conflicts, 0);
    assert!(t.a.conflicts().list().await.unwrap().is_empty());
}

/// "Use other value" on an old view: the item has a third value by now that
/// the user never saw. The choice is refused, not applied to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_choice_made_on_an_old_view_replaces_nothing() {
    let t = two().await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| {
        set(d, 0, "from-b");
        d.notes = "notes-b".into();
    })
    .await;
    let shown = t
        .save(&t.a, &open, |d| {
            set(d, 0, "from-a");
            d.notes = "notes-a".into();
        })
        .await;
    assert_eq!(shown.conflicts.len(), 2);
    t.a.sync().now().await.unwrap();
    t.change_on_b(|d| {
        set(d, 0, "third");
        d.notes = "recovery codes".into();
    })
    .await;
    for c in &shown.conflicts {
        for choice in [Resolution::UseOther, Resolution::KeepCurrent] {
            assert_eq!(
                t.a.conflicts()
                    .resolve(t.id.clone(), c.id.clone(), choice)
                    .await
                    .unwrap_err(),
                ClientError::NotFound {
                    what: NotFoundKind::Conflict
                }
            );
        }
    }
    let now = t.get(&t.a).await;
    assert_eq!(plain(&now, "Username").as_deref(), Some("third"));
    assert_eq!(now.notes, "recovery codes");
    // The new view offers the same choice against what is there now.
    assert_eq!(now.conflicts.len(), 2);
    let user = now
        .conflicts
        .iter()
        .find(|c| c.label == "Username")
        .unwrap();
    let v =
        t.a.conflicts()
            .resolve(t.id.clone(), user.id.clone(), Resolution::UseOther)
            .await
            .unwrap();
    assert_eq!(plain(&v, "Username").as_deref(), Some("from-a"));
}

/// Two losing values of one target: after the first was taken, the choice of
/// the second needs a new look.
#[tokio::test(flavor = "multi_thread")]
async fn the_second_value_does_not_replace_the_first_unseen() {
    let t = two().await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| set(d, 0, "from-b")).await;
    t.save(&t.a, &open, |d| set(d, 0, "form-1")).await;
    let v = t.save(&t.a, &open, |d| set(d, 0, "form-2")).await;
    assert_eq!(v.conflicts.len(), 2);
    let take = |c: &ConflictView| {
        t.a.conflicts()
            .resolve(t.id.clone(), c.id.clone(), Resolution::UseOther)
    };
    take(&v.conflicts[0]).await.unwrap();
    assert!(take(&v.conflicts[1]).await.is_err());
    let now = t.get(&t.a).await;
    assert_eq!(plain(&now, "Username").as_deref(), Some("form-1"));
    assert_eq!(now.conflicts.len(), 1);
}

/// Clearing a value in the form is a change like any other: if it loses, the
/// empty value is the other one of a conflict.
#[tokio::test(flavor = "multi_thread")]
async fn a_cleared_value_is_not_dropped_silently() {
    let t = two().await;
    t.change_on_b(|d| {
        d.notes = "old secret note".into();
        d.fields[0].section = Some("S1".into());
    })
    .await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| {
        d.notes = "old secret note v2".into();
        d.fields[0].section = Some("S2".into());
    })
    .await;
    let v = t
        .save(&t.a, &open, |d| {
            d.notes = String::new();
            d.fields[0].section = None;
        })
        .await;
    assert_eq!(v.notes, "old secret note v2");
    assert_eq!(v.fields[0].section.as_deref(), Some("S2"));
    assert_eq!(v.conflicts.len(), 2, "{:?}", v.conflicts);
    let mut v = v;
    while let Some(c) = v.conflicts.first() {
        assert_eq!(
            c.other,
            FieldValue::Plain {
                value: String::new()
            }
        );
        v =
            t.a.conflicts()
                .resolve(t.id.clone(), c.id.clone(), Resolution::UseOther)
                .await
                .unwrap();
    }
    assert_eq!(v.notes, "");
    assert_eq!(v.fields[0].section, None);
}

/// The other value of a password stays hidden when its field is gone.
#[tokio::test(flavor = "multi_thread")]
async fn the_other_value_of_a_deleted_secret_field_is_hidden() {
    let t = two().await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| set(d, 1, "pw-b")).await;
    let v = t.save(&t.a, &open, |d| set(d, 1, "pw-a")).await;
    let v = t
        .save(&t.a, &v, |d| {
            d.fields.remove(1);
        })
        .await;
    assert!(v.fields.iter().all(|f| f.label != "Password"));
    assert_eq!(v.conflicts.len(), 1);
    assert_eq!(reveal(&t.a, &v.conflicts[0].other).await, "pw-a");
}

/// A value the losing side had marked as hidden is not shown in plain text,
/// although the field in the item is not hidden.
#[tokio::test(flavor = "multi_thread")]
async fn a_value_hidden_on_the_losing_side_is_hidden() {
    let t = two().await;
    let shown = t.get(&t.a).await;
    let mut d = form(&shown);
    set(&mut d, 0, "secret-a");
    d.fields[0].sensitive = true;
    // Without a base, both parts lose.
    let v =
        t.a.vault()
            .update(t.id.clone(), shown.revision + 1000, d)
            .await
            .unwrap();
    assert!(!v.fields[0].sensitive);
    assert_eq!(plain(&v, "Username").as_deref(), Some("alice"));
    let c = v.conflicts.iter().find(|c| c.label == "Username").unwrap();
    assert_eq!(reveal(&t.a, &c.other).await, "secret-a");
}

/// Unknown base: a kept field that is gone stays deleted, and the password
/// history gets no entry for a password that was not replaced.
#[tokio::test(flavor = "multi_thread")]
async fn an_unknown_base_keeps_deletions_and_the_password_history() {
    let t = two().await;
    let shown = t.get(&t.a).await;
    let v = t
        .save(&t.a, &shown, |d| {
            d.fields
                .push(FieldDraft::new(FieldKind::Secret, "PIN", "1234"));
        })
        .await;
    let old = form(&v);
    assert!(matches!(old.fields[2].value, FieldInput::Keep));
    let v = t
        .save(&t.a, &v, |d| {
            d.fields.remove(2);
        })
        .await;
    let mut d = old;
    set(&mut d, 1, "pw-form");
    let v =
        t.a.vault()
            .update(t.id.clone(), v.revision + 1000, d)
            .await
            .unwrap();
    assert!(v.fields.iter().all(|f| f.label != "PIN"));
    assert_eq!(password(&t.a, &v).await, "pw-0");
    let mut old = Vec::new();
    for h in &v.password_history {
        let value = t.a.vault().reveal(h.handle.clone()).await.unwrap();
        old.push(value.expose().to_owned());
    }
    // The losing password only (spec §7.2), not the one that is current.
    assert_eq!(old, ["pw-form"]);
}

/// Secure slots in memory.
#[derive(Default)]
struct Slots(Mutex<BTreeMap<String, Vec<u8>>>);

impl Platform for Slots {
    fn random(&self, buf: &mut [u8]) -> Result<(), PlatformError> {
        buf.fill(7);
        Ok(())
    }
    fn now(&self) -> u64 {
        0
    }
    fn secure_slot_get(
        &self,
        name: &str,
    ) -> BoxFuture<'_, Result<Option<SecretBytes>, PlatformError>> {
        let v = self.0.lock().unwrap().get(name).cloned();
        Box::pin(async move { Ok(v.map(SecretBytes::from)) })
    }
    fn secure_slot_put(
        &self,
        name: &str,
        value: SecretBytes,
    ) -> BoxFuture<'_, Result<(), PlatformError>> {
        let mut slots = self.0.lock().unwrap();
        slots.insert(name.to_owned(), value.expose().to_vec());
        Box::pin(async { Ok(()) })
    }
    fn secure_slot_delete(&self, name: &str) -> BoxFuture<'_, Result<(), PlatformError>> {
        self.0.lock().unwrap().remove(name);
        Box::pin(async { Ok(()) })
    }
    fn argon2_hint(&self) -> Argon2Hint {
        Argon2Hint {
            max_memory_kib: 262_144,
            separate_instance: false,
        }
    }
}

/// A store whose disk can be full.
#[derive(Default)]
struct Disk {
    inner: MemoryStore,
    full: AtomicBool,
}

impl Store for Disk {
    fn get(&self, t: Table, k: &[u8]) -> BoxFuture<'_, Result<Option<Vec<u8>>, StoreError>> {
        self.inner.get(t, k)
    }
    fn scan(&self, t: Table, k: &[u8]) -> BoxFuture<'_, Result<Entries, StoreError>> {
        self.inner.scan(t, k)
    }
    fn commit(&self, ops: Vec<StoreOp>) -> BoxFuture<'_, Result<(), StoreError>> {
        if self.full.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StoreError::Full) });
        }
        self.inner.commit(ops)
    }
    fn commit_if(
        &self,
        guard: Guard,
        ops: Vec<StoreOp>,
    ) -> BoxFuture<'_, Result<bool, StoreError>> {
        if self.full.load(Ordering::SeqCst) {
            return Box::pin(async { Err(StoreError::Full) });
        }
        self.inner.commit_if(guard, ops)
    }
}

/// One device with a store, and an item `Mail` the server has.
async fn stored() -> (MockServer, Arc<Disk>, RealClient, ItemView) {
    let (mock, link) = server().await;
    let disk = Arc::new(Disk::default());
    let http = Arc::new(HyperHttp::new());
    let c = RealClient::with_storage(http, disk.clone(), Arc::new(Slots::default()));
    c.onboarding()
        .create_account(&link, SecretString::from(PW), device("laptop"))
        .await
        .unwrap();
    let id = c
        .vault()
        .create(ItemDraft {
            template: "login".to_owned(),
            name: "Mail".to_owned(),
            fields: vec![FieldDraft::new(FieldKind::Username, "Username", "u0")],
            ..ItemDraft::default()
        })
        .await
        .unwrap()
        .summary
        .id;
    c.sync().now().await.unwrap();
    let v = c.vault().get(id).await.unwrap();
    (mock, disk, c, v)
}

/// "Not saved" leaves the item as it was: the same form saved again is no
/// conflict with the user's own failed attempt.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_write_changes_nothing_and_the_form_can_be_saved_again() {
    let (_mock, disk, c, open) = stored().await;
    let id = open.summary.id.clone();
    let mut d = form(&open);
    set(&mut d, 0, "u1");
    d.fields
        .push(FieldDraft::new(FieldKind::Text, "PIN", "1234"));
    disk.full.store(true, Ordering::SeqCst);
    let save = |d: &ItemDraft| c.vault().update(id.clone(), open.revision, d.clone());
    save(&d).await.unwrap_err();
    let new = ItemDraft {
        name: "New".into(),
        ..ItemDraft::default()
    };
    c.vault().create(new.clone()).await.unwrap_err();
    c.vault().duplicate(id.clone()).await.unwrap_err();
    assert_eq!(c.vault().get(id.clone()).await.unwrap(), open);
    assert_eq!(c.status().pending_writes, 0);

    disk.full.store(false, Ordering::SeqCst);
    c.vault().create(new).await.unwrap();
    let all = c.vault().list(ListFilter::default()).await.unwrap();
    assert_eq!(all.len(), 2);
    set(&mut d, 0, "u2");
    let v = save(&d).await.unwrap();
    assert_eq!(plain(&v, "Username").as_deref(), Some("u2"));
    assert_eq!(v.fields.iter().filter(|f| f.label == "PIN").count(), 1);
    assert!(!v.summary.has_conflict, "{:?}", v.conflicts);

    // The same over a change that is saved but not sent.
    let mut d = form(&v);
    set(&mut d, 0, "u3");
    disk.full.store(true, Ordering::SeqCst);
    let again = |d: &ItemDraft| c.vault().update(id.clone(), v.revision, d.clone());
    again(&d).await.unwrap_err();
    assert_eq!(c.vault().get(id.clone()).await.unwrap(), v);
    disk.full.store(false, Ordering::SeqCst);
    let v = again(&d).await.unwrap();
    assert_eq!(plain(&v, "Username").as_deref(), Some("u3"));
    assert!(!v.summary.has_conflict);
}

/// A form that is too large is refused; shortened, it is saved.
#[tokio::test(flavor = "multi_thread")]
async fn a_form_that_was_too_large_can_be_shortened() {
    let (_mock, _disk, c, open) = stored().await;
    let mut d = form(&open);
    d.notes = "x".repeat(300 * 1024);
    let save = |d: &ItemDraft| {
        c.vault()
            .update(open.summary.id.clone(), open.revision, d.clone())
    };
    save(&d).await.unwrap_err();
    d.notes = "short enough".into();
    let v = save(&d).await.unwrap();
    assert_eq!(v.notes, "short enough");
    assert!(!v.summary.has_conflict);
    c.sync().now().await.unwrap();
    assert_eq!(c.status().pending_writes, 0);
}

/// "Ask again" holds for conflicts too (ADR 0714, 0731): the losing value is
/// shown and a choice is made only after the master password, and no edit
/// of an older form takes the protection away.
#[tokio::test(flavor = "multi_thread")]
async fn conflicts_of_an_ask_again_item_need_the_master_password() {
    let t = two().await;
    t.change_on_b(|d| d.reprompt = true).await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| set(d, 1, "pw-b")).await;
    // Saving a new password needs no window; it becomes the conflict.
    let v = t.save(&t.a, &open, |d| set(d, 1, "pw-a")).await;
    assert_eq!(v.conflicts.len(), 1, "{:?}", v.conflicts);
    let c = v.conflicts[0].clone();
    let FieldValue::Hidden { handle } = &c.other else {
        panic!("shown in the clear: {c:?}")
    };
    assert!(!format!("{:?}", t.a.conflicts().list().await.unwrap()).contains("pw-a"));
    let refused = |r: Result<(), ClientError>| assert_eq!(r, Err(ClientError::RepromptRequired));
    refused(t.a.vault().reveal(handle.clone()).await.map(drop));
    for choice in [Resolution::UseOther, Resolution::KeepCurrent] {
        let r = t.a.conflicts().resolve(t.id.clone(), c.id.clone(), choice);
        refused(r.await.map(drop));
    }
    // Neither the newest form nor the old one switches it off.
    for shown in [&open, &v] {
        let mut d = form(shown);
        d.reprompt = false;
        let r = t.a.vault().update(t.id.clone(), shown.revision, d);
        refused(r.await.map(drop));
        let mut d = form(shown);
        d.fields[1].sensitive = false;
        let r = t.a.vault().update(t.id.clone(), shown.revision, d);
        refused(r.await.map(drop));
    }
    assert_eq!(t.get(&t.a).await, v);

    let proof = AccessProof::Password(SecretString::from(PW));
    t.a.account().confirm_access(proof).await.unwrap();
    assert_eq!(reveal(&t.a, &c.other).await, "pw-a");
    let r =
        t.a.conflicts()
            .resolve(t.id.clone(), c.id, Resolution::UseOther);
    let v = r.await.unwrap();
    assert_eq!(password(&t.a, &v).await, "pw-a");
    assert!(v.summary.reprompt && !v.summary.has_conflict);
}

/// A field that is gone does not come back in the clear from an old form.
#[tokio::test(flavor = "multi_thread")]
async fn an_old_form_does_not_show_a_deleted_hidden_field() {
    let t = two().await;
    t.change_on_b(|d| d.reprompt = true).await;
    let open = t.get(&t.a).await;
    t.change_on_b(|d| {
        d.fields.remove(1);
    })
    .await;
    let mut d = form(&open);
    d.fields[1].sensitive = false;
    let r = t.a.vault().update(t.id.clone(), open.revision, d).await;
    match r {
        Err(e) => assert_eq!(e, ClientError::RepromptRequired),
        Ok(v) => assert_eq!(plain(&v, "Password"), None),
    }
}

/// An attachment change that cannot be stored is taken back like an edit.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_attachment_change_is_taken_back() {
    let (_mock, disk, c, open) = stored().await;
    let id = open.summary.id.clone();
    let file = |n: &str| {
        c.vault()
            .add_attachment(id.clone(), n, SecretBytes::from(vec![1, 2, 3]))
    };
    let kept = file("kept.txt").await.unwrap();
    let before = c.vault().get(id.clone()).await.unwrap();
    disk.full.store(true, Ordering::SeqCst);
    file("lost.txt").await.unwrap_err();
    let r = c.vault().remove_attachment(id.clone(), kept.id.clone());
    r.await.unwrap_err();
    assert_eq!(c.vault().get(id.clone()).await.unwrap(), before);
    disk.full.store(false, Ordering::SeqCst);
    c.vault()
        .remove_attachment(id.clone(), kept.id)
        .await
        .unwrap();
    let v = c.vault().get(id).await.unwrap();
    assert!(v.attachments.is_empty());
}
