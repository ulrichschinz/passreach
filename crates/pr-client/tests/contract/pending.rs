// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! "Save?" and "Update password?" (`07` §4.3, SCR-02 rules 1–3).

use pr_client::{
    CapturedLogin, Client, ClientError, FieldKind, FieldValue, Origin, PendingSaveKind,
    SecretString,
};

use crate::{block_on, item, unlocked};

fn capture(origin: &str, user: Option<&str>, pw: &str) -> CapturedLogin {
    CapturedLogin {
        origin: Origin::parse(origin).unwrap(),
        username: user.map(str::to_owned),
        password: SecretString::from(pw),
    }
}

fn stored(c: &dyn Client, name: &str) -> (String, String) {
    let v = block_on(c.vault().get(item(c, name).id)).unwrap();
    let get = |kind| {
        let f = v.fields.iter().find(|f| f.kind == kind).unwrap();
        match &f.value {
            FieldValue::Plain { value } => value.clone(),
            FieldValue::Hidden { handle } => block_on(c.vault().reveal(handle.clone()))
                .unwrap()
                .expose()
                .to_owned(),
            FieldValue::Linked { .. } => String::new(),
        }
    };
    (get(FieldKind::Username), get(FieldKind::Password))
}

#[test]
fn new_login_is_offered_and_saved() {
    let c = unlocked();
    let mut events = c.events();
    let save = block_on(c.pending_save().offer(capture(
        "https://new-site.test",
        Some("me"),
        "pw-123456789",
    )))
    .unwrap()
    .unwrap();
    assert_eq!(save.kind, PendingSaveKind::New);
    assert!(
        format!("{save:?}").find("pw-123456789").is_none(),
        "the pending save holds no secret"
    );
    assert!(
        std::iter::from_fn(|| events.try_next())
            .any(|e| matches!(e, pr_client::ClientEvent::PendingSaveOffered { .. }))
    );
    assert_eq!(block_on(c.pending_save().list()).unwrap().len(), 1);
    let v = block_on(c.pending_save().accept(save.id.clone())).unwrap();
    assert_eq!(v.summary.template, "login");
    assert_eq!(v.uris[0].uri, "https://new-site.test");
    assert!(block_on(c.pending_save().list()).unwrap().is_empty());
    assert!(block_on(c.pending_save().accept(save.id)).is_err());
}

#[test]
fn known_credentials_are_not_offered_changed_ones_update() {
    let c = unlocked();
    let (user, pw) = stored(&*c, "Mail");
    let same = block_on(
        c.pending_save()
            .offer(capture("https://www.mail.test", Some(&user), &pw)),
    )
    .unwrap();
    assert!(same.is_none());
    let http_twin = block_on(c.pending_save().offer(capture(
        "http://www.mail.test",
        Some(&user),
        &pw,
    )))
    .unwrap();
    assert!(
        http_twin.is_none(),
        "SCR-02 rule 2: same credentials on the http twin"
    );
    let http_changed = block_on(c.pending_save().offer(capture(
        "http://www.mail.test",
        Some(&user),
        "an-http-password-1",
    )))
    .unwrap()
    .unwrap();
    assert_eq!(
        http_changed.kind,
        PendingSaveKind::New,
        "SCR-02 rules 1-2: the http twin is unrelated, so never an update of the https item"
    );
    block_on(c.pending_save().dismiss(http_changed.id)).unwrap();
    let changed = block_on(c.pending_save().offer(capture(
        "https://www.mail.test",
        Some(&user),
        "a-new-password-1",
    )))
    .unwrap()
    .unwrap();
    assert!(
        matches!(&changed.kind, PendingSaveKind::Update { item_name, .. } if item_name == "Mail")
    );
    let before = block_on(c.vault().get(item(&*c, "Mail").id))
        .unwrap()
        .password_history
        .len();
    let v = block_on(c.pending_save().accept(changed.id)).unwrap();
    assert_eq!(v.password_history.len(), (before + 1).min(20));
    assert_eq!(stored(&*c, "Mail").1, "a-new-password-1");
}

#[test]
fn other_port_is_a_new_login() {
    let c = unlocked();
    let (user, _) = stored(&*c, "Versand");
    let s = block_on(c.pending_save().offer(capture(
        "https://www.versand.test:9443",
        Some(&user),
        "zzz-other-9",
    )))
    .unwrap()
    .unwrap();
    assert_eq!(s.kind, PendingSaveKind::New, "SCR-02 rule 1");
}

#[test]
fn dismiss_and_never_for_site() {
    let c = unlocked();
    let a = block_on(
        c.pending_save()
            .offer(capture("https://a.test", None, "pw-aaaaaaaa")),
    )
    .unwrap()
    .unwrap();
    block_on(c.pending_save().dismiss(a.id.clone())).unwrap();
    assert!(block_on(c.pending_save().dismiss(a.id)).is_err());
    let b = block_on(
        c.pending_save()
            .offer(capture("https://b.test", None, "pw-bbbbbbbb")),
    )
    .unwrap()
    .unwrap();
    block_on(c.pending_save().never_for_site(b.id)).unwrap();
    assert!(
        block_on(
            c.pending_save()
                .offer(capture("https://b.test", None, "pw-cccccccc"))
        )
        .unwrap()
        .is_none()
    );
    assert!(
        block_on(c.settings().get())
            .unwrap()
            .never_save_hosts
            .contains(&"b.test".to_owned())
    );
}

#[test]
fn lock_drops_captured_logins() {
    let c = unlocked();
    block_on(
        c.pending_save()
            .offer(capture("https://a.test", None, "pw-aaaaaaaa")),
    )
    .unwrap();
    block_on(c.lock()).unwrap();
    assert_eq!(
        block_on(c.pending_save().list()).unwrap_err(),
        ClientError::Locked
    );
    block_on(c.unlock_with_password(SecretString::from(crate::fixture().password()))).unwrap();
    assert!(block_on(c.pending_save().list()).unwrap().is_empty());
}
