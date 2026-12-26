// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A server that is set back to a time before new keys, once or again and
//! again (ADR 0838): it must not make a device send commits that would take
//! the place of the others', drop anything, or show a kit that opens nothing.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

use pr_client::{
    AccessProof, Client, ClientError, DeviceId, ReanchorBlock, SecretString, StayChoice,
    TrustState, WasUnlocked,
};
use pr_evil_server::{Reply, attacks};
use pr_format::{
    ChainAppendResponse, ChainHead, ChainListResponse, ErrorBody, ReconcileResponse, Wire,
};
use pr_vault::RecordContent;

use crate::rogue::Rogue;
use crate::vault_keys::{SETTINGS, begin, end, names, new_kit, restart};
use crate::world::{Device, PW, World, ends, login};

async fn add(d: &Device, name: &str) {
    d.client.vault().create(login(name)).await.unwrap();
}

async fn waits(d: &Device) {
    assert!(d.sync().await.is_err());
    assert_eq!(d.client.status().trust, TrustState::Restoring);
}

/// The user of `d` ends the restore phase and gives up whoever is missing.
async fn finish(d: &Device) {
    ended(d).await.expect("ended");
}

async fn ended(d: &Device) -> Result<(), ClientError> {
    let sync = d.client.sync();
    let p = sync.restore_phase().await.unwrap().expect("a phase");
    let lost = p.devices.iter().filter(|d| d.missing);
    let lost = lost.map(|d| d.device.id.clone()).collect();
    sync.finish_restore(p.head_seq, lost).await.map(drop)
}

async fn untrusted(d: &Device) {
    let r = d.sync().await;
    assert!(
        matches!(r, Err(ClientError::ServerUntrusted { .. })),
        "{r:?}"
    );
}

fn proof() -> AccessProof {
    AccessProof::Password(PW.into())
}

async fn shows_no_kit(d: &Device) {
    let kit = d.client.account().emergency_kit(proof()).await;
    let e = kit.expect_err("a kit the server does not take");
    let text = pr_client::real::message_of(&e).map(|m| m.id);
    assert_eq!(text.as_deref(), Some("kit-not-yet"), "{e:?}");
}

/// The server shows a device the new keys but not the commits before them,
/// and is then set back. The device cannot tell whether its own last commit
/// is on the line of the others. It sends none, says so, keeps everything,
/// and has it all once the others are back.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_that_hides_commits_and_is_set_back_gets_none() {
    let mut w = World::new().await;
    let (mut d, joined) = w.kit_login().await;
    joined.unwrap();
    w.victim.sync().await.unwrap();
    w.backup();
    add(&d, "From d").await;
    d.sync().await.unwrap();
    w.victim.sync().await.unwrap();
    add(&w.victim, "From victim").await;
    w.victim.sync().await.unwrap();
    begin(&mut w).await;
    end(&w).await;
    w.evil.attack(attacks::before(|req, _| {
        let busy = ErrorBody {
            code: "Busy".to_owned(),
            detail: None,
        };
        (req.method == "GET" && req.path().ends_with("/commits"))
            .then(|| Reply::new(503, busy.encode().unwrap()))
    }));
    assert!(d.sync().await.is_err());
    assert!(w.evil.fired() > 0);
    w.evil.honest();

    w.restore();
    let from = w.evil.history().len();
    waits(&d).await;
    // The phase ends, but nobody has the keys this device knows of.
    let text = ended(&d).await.err().and_then(|e| {
        let text = pr_client::real::message_of(&e);
        text.map(|m| m.id)
    });
    assert_eq!(text.as_deref(), Some("restored-keys-gone"));
    let mine = ["Bank", "From d", "Mail"];
    for _ in 0..2 {
        untrusted(&d).await;
        shows_no_kit(&d).await;
        restart(&mut d).await;
        assert_eq!(names(&d).await, mine);
    }
    let seen = w.seen_since(from);
    let pushed = |r: &&String| r.starts_with("POST ") && r.ends_with("/commits");
    assert_eq!(seen.iter().find(pushed), None);

    w.victim.sync().await.expect("brings everything back");
    // Typing the password sets the check value the server lost.
    new_kit(&mut w).await;
    let (new, joined) = w.kit_login().await;
    joined.expect("the kit works");
    let all = ["Bank", "From d", "From victim", "Mail"];
    for d in [&d, &w.victim, &new] {
        d.sync().await.expect("sync");
        assert_eq!(d.client.status().trust, TrustState::Ok);
        assert_eq!(d.client.status().conflicts, 0);
        assert_eq!(names(d).await, all);
    }
}

/// The victim has removed a device and renewed the keys. Whoever runs the
/// server sets it back, and the removed device goes on there as if nothing
/// had happened. The victim neither follows nor drops anything, also when
/// asked to bring its changes over with the password. Once the server is set
/// back again, the removed device stays out, whoever comes first.
#[tokio::test(flavor = "multi_thread")]
async fn a_removed_device_on_a_server_set_back_wins_nothing() {
    let mut w = World::new().await;
    let (other, joined) = w.kit_login().await;
    joined.unwrap();
    w.victim.sync().await.unwrap();
    w.backup();
    add(&w.victim, "From victim").await;
    w.victim.sync().await.unwrap();
    let devices = w.victim.client.devices();
    let p = devices.stay_preview(None).await.unwrap();
    let ids = p.devices.into_iter().map(|d| d.device);
    let (own, gone): (Vec<_>, Vec<_>) = ids.partition(|d| d.this_device);
    let id = |v: Vec<pr_client::Device>| -> Vec<DeviceId> { v.into_iter().map(|d| d.id).collect() };
    let stay = StayChoice {
        head_seq: p.head_seq,
        remaining: id(own),
    };
    let gone = id(gone).remove(0);
    let revoke = devices.revoke(gone, WasUnlocked::Yes, stay, proof());
    revoke.await.expect("removed");
    new_kit(&mut w).await;
    end(&w).await;

    w.restore();
    waits(&other).await;
    finish(&other).await;
    add(&other, "Planted").await;
    other.sync().await.unwrap();
    let mine = ["Bank", "From victim", "Mail"];
    for _ in 0..2 {
        untrusted(&w.victim).await;
        let sync = w.victim.client.sync();
        let p = sync.reanchor_preview().await.unwrap();
        assert_eq!(p.block, Some(ReanchorBlock::KeysDiffer));
        let join = ends("bring over", sync.reanchor(SecretString::from(PW))).await;
        assert!(join.is_err());
        shows_no_kit(&w.victim).await;
        restart(&mut w.victim).await;
        assert_eq!(names(&w.victim).await, mine);
    }

    w.restore();
    waits(&w.victim).await;
    finish(&w.victim).await;
    w.victim.sync().await.expect("sync");
    assert!(other.sync().await.is_err());
    // Typing the password sets the check value the server lost.
    new_kit(&mut w).await;
    let (new, joined) = w.kit_login().await;
    joined.expect("the kit works again");
    for d in [&w.victim, &new] {
        d.sync().await.expect("sync");
        assert_eq!(names(d).await, mine);
    }
}

/// The others went on without a late device, which holds a commit nobody else
/// has and has noted that it was given up. The commit is one of the account
/// vault if `account`. Then the backup came back once more.
async fn left_behind(w: &mut World, account: bool) -> Device {
    let mut r = w.rogue().await;
    let (late, joined) = w.kit_login().await;
    joined.unwrap();
    let (old, joined) = w.kit_login().await;
    joined.unwrap();
    let id = old.client.devices().list().await.unwrap();
    let id = id.into_iter().find(|d| d.this_device).unwrap().id;
    for d in [&w.victim, &late] {
        d.sync().await.unwrap();
    }
    w.backup();
    if account {
        write_settings(w, &mut r).await;
    } else {
        add(&late, "From late").await;
    }
    late.sync().await.unwrap();
    w.restore();
    waits(&w.victim).await;
    finish(&w.victim).await;
    add(&w.victim, "From victim").await;
    w.victim.sync().await.unwrap();
    if account {
        // Another device: the first one has seen the lost line.
        let mut r = w.rogue().await;
        write_settings(w, &mut r).await;
        w.victim.sync().await.unwrap();
    }
    let devices = w.victim.client.devices();
    let p = devices.stay_preview(Some(id.clone())).await.unwrap();
    let stay = StayChoice {
        head_seq: p.head_seq,
        remaining: p.devices.into_iter().map(|d| d.device.id).collect(),
    };
    let revoke = devices.revoke(id, WasUnlocked::No, stay, proof());
    revoke.await.expect("removed");
    w.victim.sync().await.unwrap();
    untrusted(&late).await;
    w.restore();
    late
}

/// An item of the account vault, which no client writes yet.
async fn write_settings(w: &World, r: &mut Rogue) {
    r.catch_up(w).await;
    let content = RecordContent::Item(Box::new(r.sample("Settings")));
    r.write(true, SETTINGS, r.epoch(), None, &content).await;
}

fn no_phase() -> Reply {
    let no = ReconcileResponse {
        restoring: false,
        k_auth_set: true,
        recovery_auth_set: true,
        phase: None,
    };
    Reply::new(200, no.encode().unwrap())
}

fn pushes(seen: &[String]) -> usize {
    let push = |r: &&String| r.starts_with("POST ") && r.ends_with("/commits");
    seen.iter().filter(push).count()
}

/// The restore phase ends between the two questions of one sync. What the
/// device had kept to itself is on the server when that sync ends, also if it
/// is only in the account vault, which the user never sees.
#[tokio::test(flavor = "multi_thread")]
async fn a_sync_that_sees_the_phase_end_sends_what_it_kept() {
    for account in [false, true] {
        let mut w = World::new().await;
        let late = left_behind(&mut w, account).await;
        waits(&late).await;
        let from = w.evil.history().len();
        let asked = AtomicUsize::new(0);
        w.evil.attack(attacks::before(move |req, _| {
            let ask = req.path().ends_with("/reconcile");
            (ask && asked.fetch_add(1, SeqCst) == 1).then(no_phase)
        }));
        late.sync().await.expect("sync");
        assert!(pushes(&w.seen_since(from)) > 0, "account vault: {account}");
    }
}

/// A server that lacks a chain entry anew in every round, and says in turn
/// that it waits for the devices and that it does not. The sync ends all the
/// same, after one repeat.
#[tokio::test(flavor = "multi_thread")]
async fn a_server_cannot_make_a_sync_repeat_without_end() {
    let mut w = World::new().await;
    let late = left_behind(&mut w, false).await;
    waits(&late).await;
    let chain = w.chain().await;
    let top = chain.head_seq();
    let lower = ChainHead {
        seq: top - 1,
        entry_hash: *chain.entry_hash(top - 1).unwrap(),
    };
    let behind = AtomicBool::new(true);
    let asked = Arc::new(AtomicUsize::new(0));
    let n = asked.clone();
    w.evil.attack(attacks::before(move |req, _| {
        if req.is("GET", "/v1/account/chain", "") && behind.swap(false, SeqCst) {
            let r = ChainListResponse {
                entries: Vec::new(),
                head: lower.clone(),
            };
            return Some(Reply::new(200, r.encode().unwrap()));
        }
        if req.path() == "/v1/account/restore" {
            let r = ChainAppendResponse { seq: top };
            return Some(Reply::new(200, r.encode().unwrap()));
        }
        if req.path().ends_with("/reconcile") && n.fetch_add(1, SeqCst) % 2 == 1 {
            behind.store(true, SeqCst);
            return Some(no_phase());
        }
        None
    }));
    let r = ends("a sync", late.sync()).await;
    let waits = ClientError::Server {
        code: "Restoring".to_owned(),
    };
    assert_eq!(r.err(), Some(waits));
    assert_eq!(asked.load(SeqCst), 4);
}

/// The others went on without a device, and it has noted that. The server is
/// set back, says that it waits for nobody, and then keeps the commits to
/// itself: that sync ended only half, and the note stays. Set back once more,
/// the server gets nothing from the device in the restore phase.
#[tokio::test(flavor = "multi_thread")]
async fn a_sync_that_ended_half_does_not_remove_the_note() {
    let mut w = World::new().await;
    let late = left_behind(&mut w, false).await;
    let from = w.evil.history().len();
    w.evil.attack(attacks::before(|req, _| {
        if req.path().ends_with("/reconcile") {
            return Some(no_phase());
        }
        let busy = ErrorBody {
            code: "Busy".to_owned(),
            detail: None,
        };
        (req.method == "GET" && req.path().ends_with("/commits"))
            .then(|| Reply::new(503, busy.encode().unwrap()))
    }));
    assert!(late.sync().await.is_err());
    assert!(w.evil.fired() > 1);
    w.evil.honest();
    // Every restore ends the sessions: the device asks about the phase anew.
    w.restore();
    for _ in 0..2 {
        waits(&late).await;
    }
    assert_eq!(pushes(&w.seen_since(from)), 0);
}
