// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Records a device of the account writes so that nobody can open them, and
//! what the user still has to be able to do afterwards (ADR 0785, 0787,
//! 0788).

use pr_client::{Client, ClientError, ItemId, ItemSummary, ListFilter, ListView, WasUnlocked};

use crate::commits::throw_out;
use crate::rogue::Rogue;
use crate::world::{Device, World, login};

fn names(items: &[(String, u64)]) -> Vec<&str> {
    items.iter().map(|i| i.0.as_str()).collect()
}

async fn all(d: &Device, view: ListView) -> Vec<ItemSummary> {
    let filter = ListFilter {
        view,
        ..ListFilter::default()
    };
    d.client.vault().list(filter).await.unwrap()
}

/// A rotation re-encrypts the last readable revision of a damaged item. One
/// that nobody ever read does not keep the rotation open.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_ends_with_damaged_items() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    r.damage(r.find("Mail").0, 2).await;
    r.pull().await;
    r.damage([1; 16], 1).await;
    w.victim.sync().await.unwrap();
    throw_out(&w, &r, WasUnlocked::Yes).await.unwrap();
    let account = w.victim.client.account();
    account.confirm_rotation_kit().await.expect("rotation ends");
    assert!(account.rotation_state().await.unwrap().is_none());
    assert!(w.chain().await.rotation().is_none());
    w.victim.sync().await.unwrap();
    assert_eq!(names(&w.victim.items().await), ["", "Bank", "Mail"]);
    let vault = w.victim.client.vault();
    let unread = ItemId::from_bytes([1; 16]);
    vault.delete_forever(unread).await.unwrap();
    w.victim.sync().await.unwrap();
    assert_eq!(names(&w.victim.items().await), ["Bank", "Mail"]);
}

/// An item deleted for good does not come back with its old content because
/// a device writes an unreadable record over the deletion.
#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_item_does_not_come_back() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    let (mail, _) = r.find("Mail");
    let id = ItemId::from_bytes(mail);
    let vault = w.victim.client.vault();
    vault.trash(id.clone()).await.unwrap();
    vault.delete_forever(id.clone()).await.unwrap();
    w.victim.sync().await.unwrap();
    r.pull().await;
    let deletion = r.personal.item(&mail).unwrap().record().revision;
    r.damage(mail, deletion + 1).await;
    w.victim.sync().await.unwrap();
    for restarted in [false, true] {
        if restarted {
            w.victim.restart();
            w.victim.load().await.unwrap();
            w.victim.unlock().await.unwrap();
        }
        // It is listed, so that the user can delete it, but without a name.
        assert_eq!(names(&w.victim.items().await), ["", "Bank"]);
        assert_eq!(all(&w.victim, ListView::Trash).await.len(), 0);
        let view = w.victim.client.vault().get(id.clone()).await.unwrap();
        assert!(view.fields.is_empty(), "the old content is shown");
    }
    let vault = w.victim.client.vault();
    let r = vault.set_favorite(id.clone(), true).await;
    assert!(matches!(r, Err(ClientError::InvalidState { .. })), "{r:?}");
    vault.delete_forever(id).await.unwrap();
    w.victim.sync().await.unwrap();
    assert_eq!(names(&w.victim.items().await), ["Bank"]);
}

/// Two devices see the damaged item: one writes it anew, the other deletes
/// it at the same time. The content wins.
#[tokio::test(flavor = "multi_thread")]
async fn repaired_and_deleted_at_once() {
    let w = World::new().await;
    let r = w.rogue().await;
    let (new, joined) = w.kit_login().await;
    joined.unwrap();
    let (mail, _) = r.find("Mail");
    r.damage(mail, 2).await;
    w.victim.sync().await.unwrap();
    new.sync().await.unwrap();
    let id = ItemId::from_bytes(mail);
    let (a, b) = (w.victim.client.vault(), new.client.vault());
    let revision = b.get(id.clone()).await.unwrap().revision;
    b.update(id.clone(), revision, login("Mail repaired"))
        .await
        .unwrap();
    a.trash(id.clone()).await.unwrap();
    a.delete_forever(id).await.unwrap();
    new.sync().await.unwrap();
    w.victim.sync().await.unwrap();
    new.sync().await.unwrap();
    for d in [&w.victim, &new] {
        assert_eq!(names(&d.items().await), ["Bank", "Mail repaired"]);
    }
}

/// The password of a damaged item is still in use: the health report counts
/// its last readable revision.
#[tokio::test(flavor = "multi_thread")]
async fn the_health_report_counts_damaged_items() {
    let w = World::new().await;
    let r: Rogue = w.rogue().await;
    let (mail, _) = r.find("Mail");
    r.damage(mail, 2).await;
    w.victim.sync().await.unwrap();
    let report = w.victim.client.health().report().await.unwrap();
    let weak: Vec<&str> = report.weak.iter().map(|i| i.name.as_str()).collect();
    assert_eq!(weak.len(), 2, "{weak:?}");
    assert!(weak.contains(&"Mail"));
}
