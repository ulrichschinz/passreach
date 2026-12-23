// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The rules of ADR 0790 for whatever a device of the account writes into
//! the account vault: each kind of content before, during and after a key
//! rotation. And what they must not do: touch a record whose key is on its
//! way from another device.

use std::collections::BTreeMap;

use pr_client::{
    AccessProof, Client, ClientError, DeviceId, ItemId, SecurityEventKind, StayChoice, TrustState,
    WasUnlocked,
};
use pr_crypto::SymmetricKey;
use pr_format::{ItemBody, Secret, VaultKeysBody, Wire};
use pr_vault::{PURGE_AFTER_SECS, RecordContent, VaultKeys};

use crate::commits::throw_out;
use crate::rogue::{NOW, Rogue};
use crate::world::{Device, PW, World, login};

/// What the device writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Under a key nobody has.
    WrongKey,
    /// The right key, but the content is broken.
    Broken,
    /// The same, marked with an epoch whose account key is gone (before the
    /// first rotation: the only one).
    GoneEpoch,
    /// Marked with the epoch after this one.
    NextEpoch,
    /// Marked with an epoch far away.
    FarEpoch,
    /// Readable, with other keys for all epochs.
    Exchanged,
    /// Readable, with only another key for the newest epoch, which has
    /// already sealed an item.
    ExchangedInUse,
    /// Readable, without the keys of the account's epochs.
    Missing,
    /// Readable and complete, with a key for the epoch to come.
    Planted,
    /// Readable, but no `vault-keys` item any more.
    OtherType,
    Deleted,
    Purged,
    /// Deleted and purged with invented times, as if it were long ago.
    PurgedLongAgo,
    /// The record is damaged, a second item with other keys stands beside
    /// it, and records nobody can read are in both vaults.
    Mixed,
    /// One after the other, with a sync in between.
    AgainAndAgain,
}

/// When it writes that.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase {
    /// Before the first rotation.
    Before,
    /// While a rotation is open.
    During,
    /// After a rotation has ended.
    After,
}

fn body_of(keys: &VaultKeysBody) -> RecordContent {
    RecordContent::Item(Box::new(ItemBody::decode(&keys.encode().unwrap()).unwrap()))
}

fn with_keys(r: &Rogue, keys: BTreeMap<u64, Secret<32>>) -> RecordContent {
    body_of(&VaultKeysBody {
        keys,
        ..r.vault_keys()
    })
}

const FALSE_KEY: [u8; 32] = [5; 32];

pub async fn write(w: &World, r: &mut Rogue, kind: Kind) {
    let id = r.vault_keys_id();
    let epoch = r.epoch();
    let all = || (0..=u64::from(epoch)).map(|e| (e, Secret::new(FALSE_KEY)));
    match kind {
        Kind::WrongKey => r.garbage(true, id, epoch).await,
        Kind::GoneEpoch => r.garbage(true, id, 0).await,
        Kind::NextEpoch => r.garbage(true, id, epoch + 1).await,
        Kind::FarEpoch => r.garbage(true, id, 9000).await,
        Kind::Broken => {
            let mut record = r.sealed(true, id, epoch, None, &body_of(&r.vault_keys()));
            record.sealed_body.ct[7] ^= 1;
            r.send(true, vec![record], Vec::new(), NOW).await;
        }
        Kind::Exchanged => {
            let content = with_keys(r, all().collect());
            r.write(true, id, epoch, None, &content).await;
        }
        Kind::ExchangedInUse => {
            let mut keys = r.vault_keys().keys;
            keys.insert(u64::from(epoch), Secret::new(FALSE_KEY));
            let content = with_keys(r, keys);
            r.write(true, id, epoch, None, &content).await;
            let content = RecordContent::Item(Box::new(r.sample("False")));
            let key = SymmetricKey::from_bytes(&FALSE_KEY);
            r.write(false, [3; 16], epoch, Some(&key), &content).await;
        }
        Kind::Missing => {
            let content = with_keys(r, [(77, Secret::new(FALSE_KEY))].into());
            r.write(true, id, epoch, None, &content).await;
        }
        Kind::Planted => {
            let mut keys = r.vault_keys().keys;
            keys.insert(u64::from(epoch) + 1, Secret::new(FALSE_KEY));
            let content = with_keys(r, keys);
            r.write(true, id, epoch, None, &content).await;
        }
        Kind::OtherType => {
            let content = RecordContent::Item(Box::new(r.sample("Nothing")));
            r.write(true, id, epoch, None, &content).await;
        }
        Kind::Deleted => {
            r.write(true, id, epoch, None, &RecordContent::Tombstone)
                .await;
        }
        Kind::Purged => r.send(true, Vec::new(), vec![id], NOW).await,
        Kind::PurgedLongAgo => {
            r.write(true, id, epoch, None, &RecordContent::Tombstone)
                .await;
            let later = NOW + PURGE_AFTER_SECS + 1;
            r.send(true, Vec::new(), vec![id], later).await;
        }
        Kind::Mixed => {
            let content = with_keys(r, all().collect());
            r.write(true, [0; 16], epoch, None, &content).await;
            r.garbage(true, id, 0).await;
            r.garbage(true, [7; 16], 0).await;
            r.garbage(true, [8; 16], epoch).await;
            r.garbage(true, [9; 16], epoch + 5).await;
            r.garbage(false, [7; 16], 0).await;
            r.garbage(false, [9; 16], epoch + 5).await;
        }
        Kind::AgainAndAgain => {
            for e in [0, epoch, epoch + 1, 9000, 0] {
                r.garbage(true, id, e).await;
                w.victim.sync().await.expect("sync");
                r.pull_account().await;
            }
            r.garbage(true, id, epoch).await;
        }
    }
}

/// The devices the security log names for faulty account data.
pub async fn told(d: &Device) -> Vec<DeviceId> {
    let log = d.client.account().security_log().await.unwrap();
    log.into_iter()
        .filter(|e| e.kind == SecurityEventKind::AccountDataRepaired)
        .map(|e| e.device_id)
        .collect()
}

async fn stay(d: &Device) -> StayChoice {
    let devices = d.client.devices();
    devices.stay_preview(None).await.unwrap().suggested()
}

pub fn proof() -> AccessProof {
    AccessProof::Password(PW.into())
}

/// The victim starts a rotation that every device stays in.
pub async fn begin(w: &mut World) {
    let account = w.victim.client.account();
    let stay = stay(&w.victim).await;
    let p = account.rotate_keys(stay, proof()).await.expect("rotated");
    assert_eq!(p.done, p.total);
    new_kit(w).await;
}

pub async fn new_kit(w: &mut World) {
    let account = w.victim.client.account();
    w.kit = account.emergency_kit(proof()).await.expect("kit").link;
}

pub async fn end(w: &World) {
    let account = w.victim.client.account();
    account.confirm_rotation_kit().await.expect("rotation ends");
    assert!(account.rotation_state().await.unwrap().is_none());
    // From here on the victim does not have the old account key any more.
    w.victim.sync().await.unwrap();
}

/// The names of the items a device can read.
pub async fn names(d: &Device) -> Vec<String> {
    let items = d.items().await;
    let names = items.into_iter().map(|i| i.0);
    names.filter(|n| !n.is_empty()).collect()
}

pub async fn restart(d: &mut Device) {
    d.restart();
    d.load().await.unwrap();
    d.unlock().await.expect("unlock");
}

async fn run(kind: Kind, phase: Phase) {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    if phase != Phase::Before {
        begin(&mut w).await;
    }
    if phase == Phase::After {
        end(&w).await;
    }
    r.catch_up(&w).await;
    let right = r.vault_keys().keys;
    assert_eq!(right.len(), if phase == Phase::Before { 1 } else { 2 });

    write(&w, &mut r, kind).await;
    let mut want = vec!["Bank", "Mail"];
    if kind == Kind::ExchangedInUse {
        want.insert(1, "False");
    }
    w.victim.sync().await.expect("one record closes nothing");
    // The user is told, by whom it was, and by nobody else.
    let named = told(&w.victim).await;
    let rogue = DeviceId::from_bytes(r.device.device_id);
    assert!(!named.is_empty(), "the user is not told");
    assert!(named.iter().all(|d| *d == rogue), "{named:?}");
    // The item is complete again, with the right keys and nothing else.
    r.catch_up(&w).await;
    assert_eq!(r.vault_keys().keys, right, "the keys on the server");
    // It is dealt with once, also after a restart.
    restart(&mut w.victim).await;
    w.victim.sync().await.unwrap();
    assert_eq!(told(&w.victim).await.len(), named.len(), "named again");
    assert_eq!(names(&w.victim).await, want);
    let (new, joined) = w.kit_login().await;
    joined.expect("a new device can join");
    assert_eq!(names(&new).await, want);
    if phase == Phase::During {
        end(&w).await;
    }

    // Out with it.
    throw_out(&w, &r, WasUnlocked::Yes).await.expect("new keys");
    let vault = w.victim.client.vault();
    vault.create(login("After")).await.unwrap();
    w.victim.sync().await.unwrap();
    let status = w.victim.client.status();
    assert_eq!((status.trust, status.pending_writes), (TrustState::Ok, 0));
    new_kit(&mut w).await;
    end(&w).await;
    let keys = w.rogue().await.vault_keys().keys;
    assert_eq!(keys.len(), right.len() + 1);
    assert!(right.iter().all(|(e, k)| keys.get(e) == Some(k)));
    let planted = Secret::new(FALSE_KEY);
    assert!(keys.values().all(|k| *k != planted), "a key it knows");

    // Everybody goes on: a new device, the one that stayed, and the victim.
    want.insert(0, "After");
    let (newest, joined) = w.kit_login().await;
    joined.expect("the new kit opens the account");
    assert_eq!(names(&newest).await, want);
    newest.client.vault().create(login("New")).await.unwrap();
    newest.sync().await.unwrap();
    want.push("New");
    restart(&mut w.victim).await;
    for d in [&w.victim, &new] {
        d.sync().await.unwrap();
        assert_eq!(names(d).await, want);
    }
}

macro_rules! table {
    ($($name:ident: $kind:ident;)*) => { $(
        mod $name {
            use super::{Kind, Phase, run};

            #[tokio::test(flavor = "multi_thread")]
            async fn before() {
                run(Kind::$kind, Phase::Before).await;
            }

            #[tokio::test(flavor = "multi_thread")]
            async fn during() {
                run(Kind::$kind, Phase::During).await;
            }

            #[tokio::test(flavor = "multi_thread")]
            async fn after() {
                run(Kind::$kind, Phase::After).await;
            }
        }
    )* };
}

table! {
    wrong_key: WrongKey;
    broken: Broken;
    gone_epoch: GoneEpoch;
    next_epoch: NextEpoch;
    far_epoch: FarEpoch;
    exchanged: Exchanged;
    exchanged_in_use: ExchangedInUse;
    missing: Missing;
    planted: Planted;
    other_type: OtherType;
    deleted: Deleted;
    purged: Purged;
    purged_long_ago: PurgedLongAgo;
    mixed: Mixed;
    again_and_again: AgainAndAgain;
}

/// A device joins after the key was exchanged and before any other device
/// has seen that. It reads nothing yet and seals a new item under the wrong
/// key. Afterwards both know the right key, both items are readable
/// everywhere, and they do not write the item against each other.
#[tokio::test(flavor = "multi_thread")]
async fn a_device_that_joins_with_the_wrong_key() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    r.catch_up(&w).await;
    let right = r.vault_keys().keys;
    write(&w, &mut r, Kind::Exchanged).await;
    r.bury().await;
    let (mut new, joined) = w.kit_login().await;
    joined.unwrap();
    assert_eq!(names(&new).await, Vec::<String>::new());
    // It cannot tell which is wrong, the key or the records: they stay.
    for (_, id) in ids(&new).await {
        let gone = new.client.vault().delete_forever(id).await;
        assert!(matches!(gone, Err(ClientError::InvalidState { .. })));
    }
    new.client.vault().create(login("New")).await.unwrap();
    new.sync().await.unwrap();
    w.victim.sync().await.unwrap();
    assert_eq!(names(&w.victim).await, ["Bank", "Mail", "New"]);
    new.sync().await.unwrap();
    assert_eq!(names(&new).await, ["Bank", "Mail", "New"]);
    r.catch_up(&w).await;
    assert_eq!(r.vault_keys().keys, right);
    let revision = |r: &Rogue| {
        r.account
            .item(&r.vault_keys_id())
            .unwrap()
            .record()
            .revision
    };
    let before = revision(&r);
    for _ in 0..2 {
        restart(&mut new).await;
        new.sync().await.unwrap();
        w.victim.sync().await.unwrap();
    }
    r.catch_up(&w).await;
    assert_eq!(revision(&r), before, "the devices agree");
    assert_eq!(told(&new).await, [], "nobody honest is named");
    let (third, joined) = w.kit_login().await;
    joined.unwrap();
    assert_eq!(names(&third).await, ["Bank", "Mail", "New"]);
}

pub async fn ids(d: &Device) -> Vec<(String, ItemId)> {
    let list = d.client.vault().list(pr_client::ListFilter::default());
    let list = list.await.unwrap();
    list.into_iter().map(|i| (i.name, i.id)).collect()
}

/// A record whose key only another device has is no damage. After a rotation
/// the old key is taken out of the item, and an item arrives late under it.
/// A device that never saw the key leaves the record alone, says so, and
/// reads it once another device has brought the key back.
#[tokio::test(flavor = "multi_thread")]
async fn a_record_whose_key_is_on_its_way_stays() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    begin(&mut w).await;
    end(&w).await;
    r.catch_up(&w).await;
    let mut keys = r.vault_keys().keys;
    keys.remove(&0);
    let content = with_keys(&r, keys);
    let id = r.vault_keys_id();
    r.write(true, id, 1, None, &content).await;
    r.bury().await;
    let (new, joined) = w.kit_login().await;
    joined.unwrap();
    assert_eq!(names(&new).await, ["Bank", "Mail"]);

    let mail = ids(&new).await.into_iter().find(|i| i.0 == "Mail");
    let mail = mail.unwrap().1;
    let mut late = r.sample("Mail, changed late");
    late.trashed_at = None;
    let key = SymmetricKey::from_bytes(r.keys.key(0).unwrap().as_bytes());
    let late = RecordContent::Item(Box::new(late));
    r.write(false, mail.to_bytes(), 0, Some(&key), &late).await;
    let item = RecordContent::Item(Box::new(r.sample("Late")));
    r.write(false, [5; 16], 0, Some(&key), &item).await;
    let revision = |r: &Rogue| r.personal.item(&mail.to_bytes()).unwrap().record().revision;
    let before = revision(&r);

    // A change made before the record arrived waits with it.
    let vault = new.client.vault();
    vault.set_favorite(mail.clone(), true).await.unwrap();
    for _ in 0..2 {
        let left = new.sync().await;
        assert!(
            matches!(&left, Err(ClientError::InvalidState { reason })
                if reason.contains("only on this device")),
            "{left:?}"
        );
    }
    // Another device sees both, and may not delete them.
    let (other, joined) = w.kit_login().await;
    joined.unwrap();
    other.sync().await.expect("nothing is left behind");
    let vault = other.client.vault();
    let unread = ItemId::from_bytes([5; 16]);
    let gone = vault.delete_forever(unread).await;
    assert!(
        matches!(gone, Err(ClientError::InvalidState { .. })),
        "{gone:?}"
    );
    assert_eq!(vault.empty_trash().await, Ok(0));
    other.sync().await.unwrap();
    r.catch_up(&w).await;
    assert_eq!(revision(&r), before, "nobody has touched it");

    w.victim.sync().await.unwrap();
    for d in [&other, &new, &other] {
        d.sync().await.unwrap();
        assert_eq!(names(d).await, ["Bank", "Late", "Mail, changed late"]);
    }
    let item = new.client.vault().get(mail).await.unwrap();
    assert!(item.summary.favorite, "the waiting change is lost");
    assert_eq!(told(&new).await, []);
    assert_eq!(told(&other).await, []);
}

/// A device joins while a rotation is open, and a record under the key
/// before it is left. As long as a device that has that key is active the
/// record waits; without one the rotation can end.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_ends_when_nobody_has_the_old_key() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    begin(&mut w).await;
    r.catch_up(&w).await;
    r.garbage(true, [7; 16], 0).await;
    let (new, joined) = w.kit_login().await;
    joined.unwrap();
    new.sync().await.unwrap();
    let account = new.client.account();
    let open = account.confirm_rotation_kit().await;
    assert!(
        matches!(&open, Err(ClientError::InvalidState { reason })
            if reason.contains("written by rogue")),
        "{open:?}"
    );
    // The two that were there before go.
    let devices = new.client.devices();
    for name in ["victim", "rogue"] {
        let list = devices.list().await.unwrap();
        let id = list.into_iter().find(|d| d.name == name).unwrap().id;
        let preview = devices.stay_preview(Some(id.clone())).await.unwrap();
        let stay = StayChoice {
            head_seq: preview.head_seq,
            remaining: preview.devices.into_iter().map(|d| d.device.id).collect(),
        };
        let out = devices.revoke(id, WasUnlocked::No, stay, proof());
        out.await.expect("removed");
    }
    account.confirm_rotation_kit().await.expect("it ends");
    assert_eq!(names(&new).await, ["Bank", "Mail"]);
    new.client.vault().create(login("After")).await.unwrap();
    new.sync().await.unwrap();
    assert_eq!(new.client.status().pending_writes, 0);
}

/// Items of the personal vault under an epoch the account does not have, or
/// that is over: the last readable content can be used, changed and deleted,
/// and the rotation ends.
#[tokio::test(flavor = "multi_thread")]
async fn an_item_under_an_epoch_without_a_key() {
    for epoch in [0, 5] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        begin(&mut w).await;
        end(&w).await;
        r.catch_up(&w).await;
        let all = ids(&w.victim).await;
        let id = |name: &str| all.iter().find(|i| i.0 == name).unwrap().1.clone();
        r.garbage(false, id("Mail").to_bytes(), epoch).await;
        r.garbage(false, id("Bank").to_bytes(), epoch).await;
        r.garbage(false, [7; 16], epoch).await;
        w.victim.sync().await.unwrap();
        assert_eq!(names(&w.victim).await, ["Bank", "Mail"]);
        let vault = w.victim.client.vault();
        vault.set_favorite(id("Mail"), true).await.expect("changed");
        vault.trash(id("Bank")).await.expect("trashed");
        let unread = ItemId::from_bytes([7; 16]);
        vault.delete_forever(unread).await.expect("deleted");
        w.victim.sync().await.unwrap();
        throw_out(&w, &r, WasUnlocked::Yes).await.unwrap();
        end(&w).await;
        new_kit(&mut w).await;
        let (new, joined) = w.kit_login().await;
        joined.unwrap();
        assert_eq!(names(&new).await, ["Mail"], "epoch {epoch}");
    }
}

/// Damaged records with other content of the account vault than the keys.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_record_without_an_earlier_revision_is_named_once() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    r.garbage(true, [7; 16], 0).await;
    r.garbage(true, [8; 16], 3).await;
    w.victim.sync().await.unwrap();
    // Entries of one second that say the same are one entry.
    let named = told(&w.victim).await.len();
    assert!((1..=2).contains(&named), "{named}");
    tokio::time::sleep(core::time::Duration::from_millis(1100)).await;
    w.victim.sync().await.unwrap();
    assert_eq!(told(&w.victim).await.len(), named);
    restart(&mut w.victim).await;
    w.victim.sync().await.unwrap();
    assert_eq!(told(&w.victim).await.len(), named);
}

/// Two devices put the item in order at the same time.
#[tokio::test(flavor = "multi_thread")]
async fn two_devices_repair_at_once() {
    for kind in [Kind::WrongKey, Kind::Deleted, Kind::Exchanged] {
        let w = World::new().await;
        let mut r = w.rogue().await;
        let (other, joined) = w.kit_login().await;
        joined.unwrap();
        w.victim.sync().await.unwrap();
        r.catch_up(&w).await;
        let right = r.vault_keys().keys;
        write(&w, &mut r, kind).await;
        let (a, b) = tokio::join!(w.victim.sync(), other.sync());
        a.unwrap();
        b.unwrap();
        for (d, n) in [(&w.victim, "V"), (&other, "O")] {
            d.client.vault().create(login(n)).await.unwrap();
            d.sync().await.unwrap();
        }
        w.victim.sync().await.unwrap();
        r.catch_up(&w).await;
        assert_eq!(r.vault_keys().keys, right, "{kind:?}");
        for d in [&w.victim, &other] {
            assert_eq!(names(d).await, ["Bank", "Mail", "O", "V"], "{kind:?}");
        }
    }
}
