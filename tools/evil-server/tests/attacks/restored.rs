// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The rules of ADR 0785 and 0802 when the server was restored from a backup
//! (`spec/protocol.md` §6.9): in the restore phase, on the server's branch
//! that a late device joins, and on the branch it leaves (ADR 0795).

use pr_client::{Client, ClientError, DeviceId, SecretString, TrustState};
use pr_evil_server::{Reply, attacks};
use pr_format::{ErrorBody, Wire};

use crate::rogue::Rogue;
use crate::vault_keys::{
    Kind, SETTINGS, begin, end, ids, names, new_kit, restart, settings, told, write,
};
use crate::world::{Device, PW, World, ends, login};

/// A sync in the restore phase: refused without a fault of anyone.
pub async fn waits(d: &Device) {
    let restoring = ClientError::Server {
        code: "Restoring".to_owned(),
    };
    assert_eq!(d.sync().await.err(), Some(restoring));
    assert_eq!(d.client.status().trust, TrustState::Restoring);
}

/// The user of `d` ends the restore phase and gives up whoever is missing.
pub async fn finish(d: &Device) {
    let sync = d.client.sync();
    let p = sync.restore_phase().await.unwrap().expect("a phase");
    let lost = p.devices.iter().filter(|d| d.missing);
    let lost = lost.map(|d| d.device.id.clone()).collect();
    sync.finish_restore(p.head_seq, lost).await.expect("ended");
}

async fn add(d: &Device, name: &str) {
    d.client.vault().create(login(name)).await.unwrap();
}

/// Joins the others with everything this device has.
async fn bring_over(d: &Device) -> u32 {
    let sync = d.client.sync();
    let p = sync.reanchor_preview().await.unwrap();
    assert!(p.needed && p.block.is_none(), "{p:?}");
    let r = ends("bring over", sync.reanchor(SecretString::from(PW))).await;
    r.expect("joined").carried_over
}

/// Uploads to the vaults fail until the server is honest again.
fn no_uploads(w: &World) {
    w.evil.attack(attacks::before(|req, _| {
        let busy = ErrorBody {
            code: "Busy".to_owned(),
            detail: None,
        };
        (req.method == "POST" && req.path().ends_with("/commits"))
            .then(|| Reply::new(503, busy.encode().unwrap()))
    }));
}

/// The account's own item can be read again (or is `gone`), `d` names only
/// the hostile device, and a device that joins now reads `want`.
async fn all_well(w: &World, r: &mut Rogue, d: &Device, gone: bool, want: &[&str]) {
    let devices = w.victim.client.devices().list().await.unwrap();
    let rogues = devices.into_iter().filter(|d| d.name == "rogue");
    let rogues: Vec<_> = rogues.map(|d| d.id).collect();
    for d in [d, &w.victim, d] {
        d.sync().await.expect("sync");
        let s = d.client.status();
        assert_eq!((s.trust, s.pending_writes), (TrustState::Ok, 0));
        assert_eq!(s.conflicts, 0);
        assert_eq!(names(d).await, want);
    }
    r.catch_up(w).await;
    assert_eq!(r.account.current(&SETTINGS).is_none(), gone);
    for d in [d, &w.victim] {
        let named = told(d).await;
        assert!(named.iter().all(|d| rogues.contains(d)), "{named:?}");
    }
    let (new, joined) = w.kit_login().await;
    joined.expect("a new device can join");
    assert_eq!(names(&new).await, want);
}

/// The others went on without a late device, and on their branch an item of
/// the account and one of the user were overwritten, so long ago that the
/// server does not give the revision before any more. The late device joins
/// with the contents it has read before, stays readable
/// over a stop before its first upload, and puts both in order for everyone.
/// A second process of it, still on the old branch, loses nothing either.
///
/// `forked`: the late device had written to the account vault as well (a
/// repair), so both vaults have two branches.
async fn late(kind: Kind, item: bool, forked: bool) {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    begin(&mut w).await;
    end(&w).await;
    let (mut late, joined) = w.kit_login().await;
    joined.unwrap();
    w.victim.sync().await.unwrap();
    r.catch_up(&w).await;
    settings(&w, &mut r).await;
    late.sync().await.unwrap();
    let all = ids(&late).await;
    let mail = all.iter().find(|i| i.0 == "Mail").unwrap().1.clone();
    w.backup();
    if forked {
        r.garbage(true, SETTINGS, 1).await;
    }
    add(&late, "From late").await;
    late.sync().await.unwrap();
    assert_eq!(told(&late).await.len(), usize::from(forked));
    w.restore();
    waits(&w.victim).await;
    finish(&w.victim).await;
    add(&w.victim, "From victim").await;
    w.victim.sync().await.unwrap();

    // Another one, because the first has seen the lost branch.
    r = w.rogue().await;
    r.catch_up(&w).await;
    write(&w, &mut r, kind).await;
    r.bury().await;
    if item {
        r.garbage(false, mail.to_bytes(), 1).await;
        r.bury_items().await;
    }

    restart(&mut late).await;
    let second = late.second_process();
    second.load().await.unwrap();
    second.unlock().await.unwrap();
    no_uploads(&w);
    // Its own item, and the one only it can still read.
    assert_eq!(bring_over(&late).await, 1 + u32::from(item));
    let mut want = vec!["Bank", "From late", "From victim", "Mail"];
    assert_eq!(names(&late).await, want);
    restart(&mut late).await;
    assert_eq!(names(&late).await, want, "after a stop before the upload");
    // The second process follows to the new branch with its own change.
    add(&second, "Second").await;
    want.push("Second");
    let _ = second.sync().await;
    assert_eq!(names(&second).await, want);
    w.evil.honest();
    second.sync().await.expect("sync");
    let gone = kind != Kind::WrongKey;
    all_well(&w, &mut r, &late, gone, &want).await;
    restart(&mut late).await;
    let rogue = DeviceId::from_bytes(r.device.device_id);
    // On both branches: its own repair is a change like any other and takes
    // the place of the damaged record before anyone looks at that.
    assert!(gone || forked || told(&late).await.contains(&rogue));
    assert_eq!(names(&second).await, want);
}

macro_rules! late {
    ($($name:ident: $kind:ident, $item:literal, $forked:literal;)*) => { $(
        #[tokio::test(flavor = "multi_thread")]
        async fn $name() {
            late(Kind::$kind, $item, $forked).await;
        }
    )* };
}

late! {
    a_late_device_and_damaged_records: WrongKey, true, false;
    a_late_device_and_damaged_records_on_both_branches: WrongKey, true, true;
    a_late_device_and_a_deleted_item_of_the_account: Deleted, false, true;
    a_late_device_and_a_purged_item_of_the_account: Purged, false, true;
    a_late_device_that_has_seen_the_purge: Purged, false, false;
}

/// The damage is in the backup, and no device has repaired it yet. In the
/// restore phase nothing is judged or sent: everything stays readable, and
/// changes wait. The repair comes with the end of the phase, once.
#[tokio::test(flavor = "multi_thread")]
async fn the_repair_waits_for_the_end_of_the_restore_phase() {
    for kind in [Kind::WrongKey, Kind::NextEpoch] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        begin(&mut w).await;
        end(&w).await;
        new_kit(&mut w).await;
        r.catch_up(&w).await;
        settings(&w, &mut r).await;
        write(&w, &mut r, kind).await;
        w.backup();
        w.restore();
        add(&w.victim, "Late").await;
        for _ in 0..2 {
            waits(&w.victim).await;
            assert_eq!(names(&w.victim).await, ["Bank", "Late", "Mail"], "{kind:?}");
            // The new item, and no repair.
            assert_eq!(w.victim.client.status().pending_writes, 1, "{kind:?}");
            assert_eq!(told(&w.victim).await, []);
            restart(&mut w.victim).await;
        }
        finish(&w.victim).await;
        let named = told(&w.victim).await;
        assert_eq!(named, [DeviceId::from_bytes(r.device.device_id)]);
        r.sign_in_again(&w).await;
        let (d, joined) = w.kit_login().await;
        joined.unwrap();
        all_well(&w, &mut r, &d, false, &["Bank", "Late", "Mail"]).await;
    }
}

/// Another device had repaired the item, and the server lost that. The first
/// device meets the damage in the phase, the other one brings its repair back:
/// nobody repairs a second time.
#[tokio::test(flavor = "multi_thread")]
async fn a_lost_repair_comes_back_and_is_not_repeated() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    settings(&w, &mut r).await;
    let (other, joined) = w.kit_login().await;
    joined.unwrap();
    w.victim.sync().await.unwrap();
    r.catch_up(&w).await;
    write(&w, &mut r, Kind::WrongKey).await;
    w.backup();
    other.sync().await.unwrap();
    r.pull_account().await;
    let revision = |r: &Rogue| r.account.item(&SETTINGS).unwrap().record().revision;
    let repaired = revision(&r);
    w.restore();
    waits(&w.victim).await;
    waits(&other).await;
    waits(&w.victim).await;
    finish(&w.victim).await;
    r.sign_in_again(&w).await;
    all_well(&w, &mut r, &other, false, &["Bank", "Mail"]).await;
    assert_eq!(revision(&r), repaired);
}

/// The damage is on the branch the late device leaves: before the backup, so
/// that both branches have it and each has its own repair, or after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_repair_on_the_branch_of_the_late_device() {
    for before in [true, false] {
        let mut w = World::new().await;
        let mut r = w.rogue().await;
        settings(&w, &mut r).await;
        let (mut late, joined) = w.kit_login().await;
        joined.unwrap();
        w.victim.sync().await.unwrap();
        r.catch_up(&w).await;
        let all = ids(&late).await;
        let mail = all.iter().find(|i| i.0 == "Mail").unwrap().1.clone();
        if !before {
            w.backup();
        }
        write(&w, &mut r, Kind::WrongKey).await;
        if before {
            w.backup();
        }
        late.sync().await.unwrap();
        // An edit replaces the unreadable record of the item.
        let vault = late.client.vault();
        vault.set_favorite(mail.clone(), true).await.unwrap();
        add(&late, "From late").await;
        late.sync().await.unwrap();
        w.restore();
        waits(&w.victim).await;
        finish(&w.victim).await;
        add(&w.victim, "From victim").await;
        w.victim.sync().await.unwrap();

        restart(&mut late).await;
        bring_over(&late).await;
        let (d, joined) = w.kit_login().await;
        joined.unwrap();
        r = w.rogue().await;
        let want = ["Bank", "From late", "From victim", "Mail"];
        for d in [&late, &w.victim, &d] {
            d.sync().await.unwrap();
            assert_eq!(names(d).await, want, "before: {before}");
            let v = d.client.vault().get(mail.clone()).await.unwrap();
            assert!(v.summary.favorite && v.summary.damaged_by.is_none());
            assert_eq!(d.client.status().conflicts, 0, "before: {before}");
        }
        r.catch_up(&w).await;
        assert!(r.account.current(&SETTINGS).is_some(), "before: {before}");
    }
}

/// On the branch a late device should join, a device has anchored an envelope
/// that the user's password opens but whose URK opens nothing (ADR 0816). The
/// late device keeps what it has, and joins once the password was set again.
#[tokio::test(flavor = "multi_thread")]
async fn a_false_urk_on_the_branch_to_join() {
    let w = World::new().await;
    let (mut late, joined) = w.kit_login().await;
    joined.unwrap();
    let mut r = w.rogue().await;
    late.sync().await.unwrap();
    w.backup();
    add(&late, "From late").await;
    late.sync().await.unwrap();
    let mut w = w;
    w.restore();
    waits(&w.victim).await;
    finish(&w.victim).await;
    add(&w.victim, "From victim").await;
    w.victim.sync().await.unwrap();
    r.sign_in_again(&w).await;
    let urk = pr_crypto::SymmetricKey::generate().unwrap();
    r.anchor(PW, &urk).await;
    restart(&mut late).await;
    let join = late.client.sync().reanchor(SecretString::from(PW)).await;
    assert!(
        matches!(join, Err(ClientError::WrongPassword { .. })),
        "{join:?}"
    );
    restart(&mut late).await;
    assert_eq!(names(&late).await, ["Bank", "From late", "Mail"]);
    w.victim.sync().await.unwrap();
    let account = w.victim.client.account();
    let set = account.change_password(PW.into(), PW.into()).await;
    set.expect("set again");
    bring_over(&late).await;
    late.sync().await.unwrap();
    restart(&mut late).await;
    let all = ["Bank", "From late", "From victim", "Mail"];
    assert_eq!(names(&late).await, all);
}
