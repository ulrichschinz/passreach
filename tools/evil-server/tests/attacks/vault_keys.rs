// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What a device of the account can do to the keys and to the account's own
//! data (ADR 0800 to 0803): each kind of record before, during and after a
//! key rotation, and rotations it signs itself. No record can touch a key;
//! the device can always be removed with new keys, and knows none of them.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

use pr_client::{
    AccessProof, Client, ClientError, DeviceId, ExportFormat, ExportRequest, ImportChoice,
    ImportRequest, ItemId, SecretBytes, SecurityEventKind, StayChoice, TrustState, WasUnlocked,
};
use pr_crypto::SymmetricKey;
use pr_evil_server::{Reply, attacks};
use pr_format::{Id16, SecretString};
use pr_vault::{Keyring, PURGE_AFTER_SECS, RecordContent, RecordMeta, VaultKeys};

use crate::commits::throw_out;
use crate::rogue::{NOW, Rogue};
use crate::world::{Device, PW, World, login};

/// An item of the account vault that every device could read once.
pub const SETTINGS: Id16 = [7; 16];

/// What the device writes: over that item, over the user's item "Mail", and
/// as new items.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// Under a key nobody has.
    WrongKey,
    /// The right key, but the content is broken.
    Broken,
    /// Marked with the first epoch.
    GoneEpoch,
    /// Marked with the epoch to come.
    NextEpoch,
    /// Marked with an epoch far away.
    FarEpoch,
    /// The kind of item that once held the keys, readable, with a key of its
    /// own, and records of the epoch to come under that key.
    OldKeysItem,
    /// Readable, as large as an item can be.
    Largest,
    /// Readable, at the last possible revision.
    LastRevision,
    Deleted,
    Purged,
    /// Deleted and purged with invented times, as if it were long ago.
    PurgedLongAgo,
    /// One after the other, with a sync in between.
    AgainAndAgain,
}

impl Kind {
    /// The record in the account vault cannot be read or changed any more.
    fn is_named(self) -> bool {
        use Kind::{Deleted, Largest, OldKeysItem, Purged, PurgedLongAgo};
        !matches!(
            self,
            OldKeysItem | Largest | Deleted | Purged | PurgedLongAgo
        )
    }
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

const FALSE_KEY: [u8; 32] = [5; 32];

fn item(r: &Rogue, name: &str) -> RecordContent {
    RecordContent::Item(Box::new(r.sample(name)))
}

/// The item [`SETTINGS`], readable, and seen by the victim.
pub async fn settings(w: &World, r: &mut Rogue) {
    let (epoch, content) = (r.epoch(), item(r, "Settings"));
    r.write(true, SETTINGS, epoch, None, &content).await;
    w.victim.sync().await.expect("sync");
}

pub async fn write(w: &World, r: &mut Rogue, kind: Kind) {
    let epoch = r.epoch();
    let mail = r.find("Mail").0;
    let both = |e| [(true, SETTINGS, e), (false, mail, e)];
    match kind {
        Kind::WrongKey | Kind::GoneEpoch | Kind::NextEpoch | Kind::FarEpoch => {
            let e = match kind {
                Kind::WrongKey => epoch,
                Kind::GoneEpoch => 0,
                Kind::NextEpoch => epoch + 1,
                _ => 9000,
            };
            for (account, id, e) in both(e) {
                r.garbage(account, id, e).await;
            }
            r.garbage(false, [9; 16], e).await;
        }
        Kind::Broken => {
            for (account, id, e) in both(epoch) {
                let mut record = r.sealed(account, id, e, None, &item(r, "Broken"));
                record.sealed_body.ct[7] ^= 1;
                r.send(account, vec![record], Vec::new(), NOW).await;
            }
        }
        Kind::OldKeysItem => {
            let mut body = r.sample("Keys");
            body.item_type = "vault-keys".to_owned();
            let content = RecordContent::Item(Box::new(body));
            for id in [[0; 16], [0xff; 16]] {
                r.write(true, id, epoch, None, &content).await;
            }
            let key = SymmetricKey::from_bytes(&FALSE_KEY);
            let bait = item(r, "Bait");
            r.write(false, [4; 16], epoch + 1, Some(&key), &bait).await;
        }
        Kind::Largest => {
            let mut body = r.sample("");
            let (mut fits, mut over) = (1, 300_000);
            while over - fits > 1 {
                let n = usize::midpoint(fits, over);
                body.name = SecretString::from("x".repeat(n).as_str());
                if pr_format::Wire::encode(&body).is_ok() {
                    fits = n;
                } else {
                    over = n;
                }
            }
            body.name = SecretString::from("x".repeat(fits).as_str());
            let content = RecordContent::Item(Box::new(body));
            r.write(true, SETTINGS, epoch, None, &content).await;
        }
        Kind::LastRevision => {
            for (account, id, name) in [(true, [8; 16], "Stuck"), (false, [8; 16], "Stuck")] {
                let vault = if account { &r.account } else { &r.personal };
                let meta = RecordMeta {
                    vault_id: *vault.state().vault_id(),
                    item_id: id,
                    revision: u64::MAX,
                    base_revision: None,
                    epoch,
                };
                let record = r.seal(account, &meta, None, &item(r, name));
                r.send(account, vec![record], Vec::new(), NOW).await;
            }
        }
        Kind::Deleted => {
            r.write(true, SETTINGS, epoch, None, &RecordContent::Tombstone)
                .await;
        }
        Kind::Purged => r.send(true, Vec::new(), vec![SETTINGS], NOW).await,
        Kind::PurgedLongAgo => {
            r.write(true, SETTINGS, epoch, None, &RecordContent::Tombstone)
                .await;
            let later = NOW + PURGE_AFTER_SECS + 1;
            r.send(true, Vec::new(), vec![SETTINGS], later).await;
        }
        Kind::AgainAndAgain => {
            for e in [0, epoch, epoch + 1, 9000, 0] {
                for (account, id, e) in both(e) {
                    r.garbage(account, id, e).await;
                }
                w.victim.sync().await.expect("sync");
                r.pull_account().await;
                r.pull().await;
            }
            r.garbage(true, SETTINGS, epoch).await;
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
    w.victim.sync().await.unwrap();
}

/// The names of the items a device can read.
pub async fn names(d: &Device) -> Vec<String> {
    let items = d.items().await;
    let names = items.into_iter().map(|i| i.0);
    names.filter(|n| !n.is_empty()).collect()
}

pub async fn ids(d: &Device) -> Vec<(String, ItemId)> {
    let list = d.client.vault().list(pr_client::ListFilter::default());
    let list = list.await.unwrap();
    list.into_iter().map(|i| (i.name, i.id)).collect()
}

pub async fn restart(d: &mut Device) {
    d.restart();
    d.load().await.unwrap();
    d.unlock().await.expect("unlock");
}

/// Nothing that was written since the newest rotation opens with a key the
/// removed device has or has planted, whatever server or backup gives it the
/// records.
async fn knows_nothing_new(w: &World, removed: &Rogue) {
    let now = w.rogue().await;
    let epoch = now.epoch();
    let mut known = vec![SymmetricKey::from_bytes(&FALSE_KEY)];
    for ring in [&removed.keys, &removed.account_keys] {
        let keys = ring.epochs().filter_map(|e| ring.key(e));
        known.extend(keys.map(|k| SymmetricKey::from_bytes(k.as_bytes())));
    }
    let mut seen = 0;
    for r in [&now.personal, &now.account] {
        for i in r.items().values().filter(|i| i.record().epoch == epoch) {
            seen += 1;
            for key in &known {
                let mut ring = Keyring::new();
                ring.insert(epoch, SymmetricKey::from_bytes(key.as_bytes()));
                let read = pr_vault::open_record(&ring, i.record());
                let planted = i.record().item_id == [4; 16];
                assert!(planted || read.is_err(), "the removed device reads it");
            }
        }
    }
    assert!(seen >= 2, "only {seen} records of the new epoch");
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
    settings(&w, &mut r).await;

    write(&w, &mut r, kind).await;
    let mut want = vec!["Bank", "Mail"];
    if kind == Kind::LastRevision {
        want.push("Stuck");
    }
    w.victim.sync().await.expect("one record closes nothing");
    // The user is told, by whom it was, and by nobody else.
    let named = told(&w.victim).await;
    let rogue = DeviceId::from_bytes(r.device.device_id);
    assert_eq!(!named.is_empty(), kind.is_named(), "{named:?}");
    assert!(named.iter().all(|d| *d == rogue), "{named:?}");
    // It is dealt with once, also after a restart.
    restart(&mut w.victim).await;
    w.victim.sync().await.unwrap();
    assert_eq!(told(&w.victim).await.len(), named.len(), "named again");
    assert_eq!(names(&w.victim).await, want);
    let (new, joined) = w.kit_login().await;
    joined.expect("a new device can join");
    assert_eq!(names(&new).await, want);

    // Out with it, also over an open rotation.
    throw_out(&w, &r, WasUnlocked::Yes).await.expect("new keys");
    let vault = w.victim.client.vault();
    vault.create(login("After")).await.unwrap();
    w.victim.sync().await.unwrap();
    let status = w.victim.client.status();
    assert_eq!((status.trust, status.pending_writes), (TrustState::Ok, 0));
    new_kit(&mut w).await;
    end(&w).await;
    knows_nothing_new(&w, &r).await;

    // Everybody goes on: a new device, the one that stayed, and the victim.
    want.insert(0, "After");
    let (newest, joined) = w.kit_login().await;
    joined.expect("the new kit opens the account");
    assert_eq!(names(&newest).await, want);
    newest.client.vault().create(login("New")).await.unwrap();
    newest.sync().await.unwrap();
    want.insert(3, "New");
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
    old_keys_item: OldKeysItem;
    largest: Largest;
    last_revision: LastRevision;
    deleted: Deleted;
    purged: Purged;
    purged_long_ago: PurgedLongAgo;
    again_and_again: AgainAndAgain;
}

/// The device writes at the worst moment: between the last pull of the
/// victim and the request that throws it out. The server is honest; the hook
/// only gives the moment.
#[tokio::test(flavor = "multi_thread")]
async fn planted_right_before_the_request() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    settings(&w, &mut r).await;
    let id = DeviceId::from_bytes(r.device.device_id);
    let devices = w.victim.client.devices();
    let stay = devices.stay_preview(Some(id.clone())).await.unwrap();
    let stay = StayChoice {
        head_seq: stay.head_seq,
        remaining: stay.devices.into_iter().map(|d| d.device.id).collect(),
    };
    r.garbage(true, SETTINGS, 0).await;
    let rogue = Arc::new(tokio::sync::Mutex::new(r));
    let (again, done) = (rogue.clone(), AtomicBool::new(false));
    w.evil.attack(attacks::before(move |q, _| {
        if q.path().ends_with("/account/rekey") && !done.swap(true, SeqCst) {
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    let mut r = again.lock().await;
                    r.pull_account().await;
                    let key = SymmetricKey::from_bytes(&FALSE_KEY);
                    let bait = item(&r, "Bait");
                    r.write(false, [4; 16], 1, Some(&key), &bait).await;
                    r.garbage(true, SETTINGS, 1).await;
                });
            });
        }
        None
    }));
    // The heads in the request are old now, so the server refuses it.
    let first = devices.revoke(id.clone(), WasUnlocked::Yes, stay.clone(), proof());
    if first.await.is_err() {
        let again = devices.revoke(id, WasUnlocked::Yes, stay, proof());
        again.await.expect("thrown out");
    }
    w.evil.honest();
    w.victim
        .client
        .vault()
        .create(login("After"))
        .await
        .unwrap();
    w.victim.sync().await.unwrap();
    new_kit(&mut w).await;
    end(&w).await;
    knows_nothing_new(&w, &*rogue.lock().await).await;
    let (new, joined) = w.kit_login().await;
    joined.unwrap();
    assert_eq!(names(&new).await, ["After", "Bank", "Mail"]);
}

/// A record of the epoch to come, committed under a false key before that
/// epoch begins, does not make that key the right one.
#[tokio::test(flavor = "multi_thread")]
async fn a_false_key_in_use_before_its_epoch() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    let key = SymmetricKey::from_bytes(&FALSE_KEY);
    let bait = item(&r, "Bait");
    r.write(false, [4; 16], 1, Some(&key), &bait).await;
    let mail = r.find("Mail").0;
    r.write(false, mail, 1, Some(&key), &bait).await;
    begin(&mut w).await;
    end(&w).await;
    let (new, joined) = w.kit_login().await;
    joined.unwrap();
    for d in [&w.victim, &new] {
        d.sync().await.unwrap();
        assert_eq!(names(d).await, ["Bank", "Mail"]);
    }
    // Repaired under the right key, the rotation has taken it along.
    r.catch_up(&w).await;
    assert_eq!(r.find("Mail").1.name.expose(), "Mail");
}

/// Items under an epoch the account does not have, or that is over: the last
/// readable content can be used, changed and deleted, and the rotation ends.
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

/// Damaged records of the account vault nobody could ever read.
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
    for kind in [Kind::WrongKey, Kind::NextEpoch] {
        let w = World::new().await;
        let mut r = w.rogue().await;
        settings(&w, &mut r).await;
        let (other, joined) = w.kit_login().await;
        joined.unwrap();
        w.victim.sync().await.unwrap();
        write(&w, &mut r, kind).await;
        let (a, b) = tokio::join!(w.victim.sync(), other.sync());
        a.unwrap();
        b.unwrap();
        for (d, n) in [(&w.victim, "V"), (&other, "O")] {
            d.client.vault().create(login(n)).await.unwrap();
            d.sync().await.unwrap();
        }
        w.victim.sync().await.unwrap();
        r.pull_account().await;
        assert!(r.account.current(&SETTINGS).is_some(), "{kind:?}");
        for d in [&w.victim, &other] {
            assert_eq!(names(d).await, ["Bank", "Mail", "O", "V"], "{kind:?}");
        }
    }
}

/// No commit gets to the server until it is honest again.
fn no_commits(w: &World) {
    w.evil.attack(attacks::before(|q, _| {
        (q.method == "POST" && q.path().ends_with("/commits")).then(|| Reply::new(503, Vec::new()))
    }));
}

async fn only_names(d: &Device, r: &Rogue) {
    let rogue = DeviceId::from_bytes(r.device.device_id);
    let named = told(d).await;
    assert!(
        named.iter().all(|d| *d == rogue),
        "an honest device is named"
    );
}

/// A rotation is cut before its uploads; two honest devices go on with it at
/// once, and the first one starts again.
#[tokio::test(flavor = "multi_thread")]
async fn two_honest_devices_resume_a_cut_rotation() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    let (other, joined) = w.kit_login().await;
    joined.unwrap();
    w.victim.sync().await.unwrap();
    no_commits(&w);
    let account = w.victim.client.account();
    let cut = account.rotate_keys(stay(&w.victim).await, proof()).await;
    assert!(cut.is_err());
    let _ = other.sync().await;
    w.evil.honest();
    restart(&mut w.victim).await;
    let (sa, sb) = (stay(&w.victim).await, stay(&other).await);
    let (a, b) = (w.victim.client.account(), other.client.account());
    let _ = tokio::join!(a.rotate_keys(sa, proof()), b.rotate_keys(sb, proof()));
    for (d, n) in [(&w.victim, "V"), (&other, "O")] {
        d.client.vault().create(login(n)).await.unwrap();
    }
    let _ = tokio::join!(w.victim.sync(), other.sync());
    for d in [&w.victim, &other, &w.victim] {
        d.sync().await.unwrap();
    }
    new_kit(&mut w).await;
    end(&w).await;
    other.sync().await.unwrap();
    let (new, joined) = w.kit_login().await;
    joined.unwrap();
    for d in [&w.victim, &other, &new] {
        assert_eq!(names(d).await, ["Bank", "Mail", "O", "V"]);
        only_names(d, &r).await;
    }
}

/// An honest device with unsent changes misses the damage, the throwing out
/// and one more rotation.
#[tokio::test(flavor = "multi_thread")]
async fn an_honest_device_comes_back_late() {
    for kind in [
        Kind::WrongKey,
        Kind::NextEpoch,
        Kind::Deleted,
        Kind::GoneEpoch,
    ] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        settings(&w, &mut r).await;
        let (mut late, joined) = w.kit_login().await;
        joined.unwrap();
        w.victim.sync().await.unwrap();
        r.catch_up(&w).await;
        let all = ids(&late).await;
        let mail = all.iter().find(|i| i.0 == "Mail").unwrap().1.clone();
        let vault = late.client.vault();
        vault.set_favorite(mail.clone(), true).await.unwrap();
        vault.create(login("Late")).await.unwrap();
        write(&w, &mut r, kind).await;
        throw_out(&w, &r, WasUnlocked::Yes).await.unwrap();
        new_kit(&mut w).await;
        end(&w).await;
        begin(&mut w).await;
        end(&w).await;
        restart(&mut late).await;
        late.sync().await.unwrap();
        w.victim.sync().await.unwrap();
        for d in [&w.victim, &late] {
            assert_eq!(names(d).await, ["Bank", "Late", "Mail"], "{kind:?}");
            let m = d.client.vault().get(mail.clone()).await.unwrap();
            assert!(m.summary.favorite, "{kind:?}: the change is lost");
            only_names(d, &r).await;
        }
    }
}

/// The program ends between the repair and its upload, and in a rotation
/// between the new keys and the uploads.
#[tokio::test(flavor = "multi_thread")]
async fn the_program_ends_between_the_steps() {
    for kind in [Kind::WrongKey, Kind::NextEpoch, Kind::Deleted, Kind::Purged] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        settings(&w, &mut r).await;
        write(&w, &mut r, kind).await;
        no_commits(&w);
        let _ = w.victim.sync().await;
        restart(&mut w.victim).await;
        let _ = w.victim.sync().await;
        w.evil.honest();
        w.victim.sync().await.unwrap();
        r.pull_account().await;
        // A purged item cannot come back, so another one.
        r.garbage(true, [12; 16], 0).await;
        w.victim.sync().await.unwrap();
        no_commits(&w);
        assert!(throw_out(&w, &r, WasUnlocked::Yes).await.is_err());
        restart(&mut w.victim).await;
        w.evil.honest();
        w.victim.sync().await.unwrap();
        new_kit(&mut w).await;
        end(&w).await;
        knows_nothing_new(&w, &r).await;
        let (new, joined) = w.kit_login().await;
        joined.unwrap();
        assert_eq!(names(&new).await, ["Bank", "Mail"], "{kind:?}");
        only_names(&w.victim, &r).await;
    }
}

// ------------------------------------------- rotations of the device --

/// The device rotates and hands no earlier root on. Whoever has the roots
/// keeps them and names it. A device that joins now cannot read what is
/// under the first epoch; it says so, touches nothing, and reads all of it
/// after the next rotation of an honest device (ADR 0801, 0802).
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_that_hands_no_roots_on() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    settings(&w, &mut r).await;
    r.api
        .rekey(&r.rotation())
        .await
        .expect("the server takes it");
    w.victim.sync().await.expect("the victim follows");
    let rogue = DeviceId::from_bytes(r.device.device_id);
    assert_eq!(told(&w.victim).await, [rogue]);
    assert_eq!(names(&w.victim).await, ["Bank", "Mail"]);
    new_kit(&mut w).await;

    let (new, joined) = w.kit_login().await;
    joined.expect("a new device can join");
    assert_eq!(names(&new).await, Vec::<String>::new());
    let vault = new.client.vault();
    for (_, id) in ids(&new).await {
        let gone = vault.delete_forever(id).await;
        assert!(matches!(gone, Err(ClientError::InvalidState { .. })));
    }
    assert_eq!(vault.empty_trash().await, Ok(0));
    vault.create(login("New")).await.unwrap();
    new.sync().await.unwrap();
    // It cannot know that somebody has them.
    assert_eq!(told(&new).await, []);
    // The victim changes something meanwhile and removes the device.
    w.victim.client.vault().create(login("V")).await.unwrap();
    throw_out(&w, &r, WasUnlocked::Yes).await.expect("removed");
    new_kit(&mut w).await;
    end(&w).await;
    let (third, joined) = w.kit_login().await;
    joined.unwrap();
    for d in [&new, &w.victim, &third] {
        d.sync().await.unwrap();
        assert_eq!(names(d).await, ["Bank", "Mail", "New", "V"]);
        assert_eq!(d.client.status().pending_writes, 0);
    }
}

/// The device rotates and leaves the victim in the list, but its grant does
/// not open. The victim cannot follow, says so also after a restart, and
/// keeps everything readable. The way out it names works: export, a new
/// account, import.
#[tokio::test(flavor = "multi_thread")]
async fn a_rotation_with_a_grant_that_does_not_open() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    let mut request = r.rotation();
    for g in &mut request.grants {
        g.sealed.sealed[3] ^= 1;
    }
    r.api.rekey(&request).await.expect("the server takes it");
    w.victim
        .client
        .vault()
        .create(login("Unsent"))
        .await
        .unwrap();
    for _ in 0..2 {
        assert_eq!(
            w.victim.sync().await.err(),
            Some(ClientError::GrantRejected)
        );
        let status = w.victim.client.status();
        assert_eq!(status.trust, TrustState::GrantRejected);
        assert_eq!(status.pending_writes, 1);
        assert_eq!(names(&w.victim).await, ["Bank", "Mail", "Unsent"]);
        restart(&mut w.victim).await;
        assert_eq!(w.victim.client.status().trust, TrustState::GrantRejected);
    }
    let devices = w.victim.client.devices();
    let pairing = devices.start_pairing().await;
    assert_eq!(pairing.err(), Some(ClientError::GrantRejected));
    let removed = throw_out(&w, &r, WasUnlocked::Yes).await;
    assert_eq!(removed.err(), Some(ClientError::GrantRejected));

    let password: pr_client::SecretString = "export password 1".into();
    let file = w.victim.client.transfer().export(ExportRequest {
        format: ExportFormat::PassReachEncrypted,
        proof: proof(),
        export_password: Some(password.clone()),
    });
    let file = file.await.expect("exported");
    let fresh = World::new().await;
    let transfer = fresh.victim.client.transfer();
    let plan = transfer.plan_import(ImportRequest {
        content: SecretBytes::from(file.content.expose().to_vec()),
        format: None,
        password: Some(password),
    });
    let plan = plan.await.unwrap();
    let choice = ImportChoice::default();
    transfer.apply_import(plan.id, choice).await.unwrap();
    assert!(names(&fresh.victim).await.contains(&"Unsent".to_owned()));
}
