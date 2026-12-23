// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device of the account writes an item with the highest revision there
//! is. No commit can follow it, and it must hold up nothing else (ADR 0806).

use pr_client::{Client, DeviceId, SecurityEventKind, WasUnlocked};
use pr_vault::RecordContent;

use crate::commits::throw_out;
use crate::vault_keys::{SETTINGS, end, ids, names, new_kit, restart, settings};
use crate::world::{World, login};

fn content(body: pr_format::ItemBody) -> RecordContent {
    RecordContent::Item(Box::new(body))
}

/// The change this device has of that very item, and one of another item:
/// both reach the server, the writer is named with the item, and the device
/// can be removed with new keys.
#[tokio::test(flavor = "multi_thread")]
async fn an_item_at_the_last_revision_blocks_nothing() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    let all = ids(&w.victim).await;
    let id = all.iter().find(|i| i.0 == "Bank").unwrap().1.clone();
    r.write_last(false, id.to_bytes(), &content(r.sample("Bank")))
        .await;
    let vault = w.victim.client.vault();
    vault.set_favorite(id.clone(), true).await.unwrap();
    vault.create(login("New")).await.unwrap();
    w.victim.sync().await.expect("the other change goes out");
    assert_eq!(w.victim.client.status().pending_writes, 0);
    // The change became an item of its own.
    assert_eq!(names(&w.victim).await, ["Bank", "Bank", "Mail", "New"]);
    assert!(vault.set_favorite(id.clone(), true).await.is_err());

    let log = w.victim.client.account().security_log().await.unwrap();
    let named: Vec<_> = log
        .iter()
        .filter(|e| e.kind == SecurityEventKind::AccountDataRepaired)
        .collect();
    assert_eq!(named.len(), 1, "{named:?}");
    assert_eq!(named[0].device_id, DeviceId::from_bytes(r.device.device_id));
    assert_eq!(named[0].item_id, Some(id));

    throw_out(&w, &r, WasUnlocked::Yes).await.expect("new keys");
    new_kit(&mut w).await;
    end(&w).await;
    restart(&mut w.victim).await;
    w.victim.sync().await.unwrap();
    assert_eq!(names(&w.victim).await, ["Bank", "Bank", "Mail", "New"]);
    let (new, joined) = w.kit_login().await;
    joined.expect("a new device can join");
    assert_eq!(names(&new).await, ["Bank", "Bank", "Mail", "New"]);
}

/// The same with items of the account vault, which the user never sees: one
/// every device has read before, and a new one.
#[tokio::test(flavor = "multi_thread")]
async fn the_account_vault_at_the_last_revision_blocks_nothing() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    settings(&w, &mut r).await;
    for id in [SETTINGS, [8; 16]] {
        r.write_last(true, id, &content(r.sample("Nothing"))).await;
    }
    w.victim.client.vault().create(login("New")).await.unwrap();
    w.victim.sync().await.expect("the change goes out");
    throw_out(&w, &r, WasUnlocked::Yes).await.expect("new keys");
    new_kit(&mut w).await;
    end(&w).await;
    restart(&mut w.victim).await;
    w.victim.client.vault().create(login("Past")).await.unwrap();
    for _ in 0..2 {
        w.victim.sync().await.unwrap();
    }
    assert_eq!(w.victim.client.status().pending_writes, 0);
    let (new, joined) = w.kit_login().await;
    joined.expect("a new device can join");
    assert_eq!(names(&new).await, ["Bank", "Mail", "New", "Past"]);
}
