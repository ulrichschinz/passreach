// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Server answers the client must handle itself (SCR-03's F-04 list):
//! `SnapshotRequired` and snapshot gaps (`spec/protocol.md` §6.7, §6.9),
//! empty pages that withhold entries (`spec/api.md` §1.8), dropped
//! session tokens behind a busy source (§1.6) and lost responses to
//! creating requests (§1.9).

use pr_client::{
    AccessProof, Client, ClientError, ClientEvent, ClientResult, ItemDraft, ListFilter, LockState,
    NewDevice, SecretString, SyncReport, TrustState, UntrustedReason,
};

use crate::{Fixture, ServerCondition, block_on, device, fixture};

const DAY: u64 = 86_400;

fn unlock(f: &dyn Fixture, c: &dyn Client) {
    if !c.status().is_unlocked() {
        block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    }
}

/// The sample client of `f`, unlocked and synced: its last pull reached
/// the server head now.
fn synced(f: &dyn Fixture) -> Box<dyn Client> {
    let c = f.sample();
    unlock(f, &*c);
    sync(&*c).unwrap();
    assert_eq!(c.status().trust, TrustState::Ok);
    c
}

fn sync(c: &dyn Client) -> ClientResult<SyncReport> {
    block_on(c.sync().now())
}

fn untrusted(reason: UntrustedReason) -> ClientError {
    ClientError::ServerUntrusted { reason }
}

fn assert_trust_untrusted(c: &dyn Client, reason: UntrustedReason) {
    assert_eq!(c.status().trust, TrustState::ServerUntrusted { reason });
    assert!(
        !block_on(c.vault().list(ListFilter::default()))
            .unwrap()
            .is_empty(),
        "local data stays usable"
    );
}

/// Waits `days` on the fixture's clock and unlocks again (the idle lock
/// ran out meanwhile).
fn wait_days(f: &dyn Fixture, c: &dyn Client, days: u64) {
    f.advance(days * DAY);
    unlock(f, c);
}

#[test]
fn snapshot_required_within_89_days_of_a_pull_is_refused_until_then() {
    let f = fixture();
    let c = synced(&*f);
    let last_ok = block_on(c.sync().state()).unwrap().last_ok;
    f.server(ServerCondition::SnapshotRequired);
    assert_eq!(
        sync(&*c).unwrap_err(),
        untrusted(UntrustedReason::SnapshotUnexpected)
    );
    assert_trust_untrusted(&*c, UntrustedReason::SnapshotUnexpected);
    assert_eq!(
        block_on(c.sync().state()).unwrap().last_ok,
        last_ok,
        "a refused pull is no pull that reached the head"
    );
    // Checked again at every sync: still refused after 88 days.
    wait_days(&*f, &*c, 88);
    assert_eq!(
        sync(&*c).unwrap_err(),
        untrusted(UntrustedReason::SnapshotUnexpected)
    );
    // From 89 days after the last pull the snapshot is loaded.
    wait_days(&*f, &*c, 1);
    sync(&*c).unwrap();
    assert_eq!(c.status().trust, TrustState::Ok);
    sync(&*c).unwrap();
    assert_eq!(c.status().trust, TrustState::Ok, "the snapshot was loaded");
}

#[test]
fn a_snapshot_head_equal_to_the_known_head_is_refused() {
    let f = fixture();
    let c = synced(&*f);
    wait_days(&*f, &*c, 90);
    f.server(ServerCondition::SnapshotRequiredSameHead);
    assert_eq!(
        sync(&*c).unwrap_err(),
        untrusted(UntrustedReason::SnapshotUnexpected)
    );
    assert_trust_untrusted(&*c, UntrustedReason::SnapshotUnexpected);
}

fn note(name: &str) -> ItemDraft {
    ItemDraft {
        template: "note".into(),
        name: name.into(),
        ..ItemDraft::default()
    }
}

#[test]
fn a_server_head_inside_a_snapshot_gap_is_restoring() {
    let f = fixture();
    let c = synced(&*f);
    wait_days(&*f, &*c, 100);
    f.server(ServerCondition::SnapshotRequired);
    sync(&*c).unwrap();
    // The server is restored from a backup whose head lies between the
    // head this device knew and the snapshot head.
    f.server(ServerCondition::RestoredIntoSnapshotGap);
    block_on(c.vault().create(note("Restore note"))).unwrap();
    let pending = c.status().pending_writes;
    assert!(pending >= 1);
    sync(&*c).unwrap();
    let st = c.status();
    assert_eq!(st.trust, TrustState::Restoring, "never ServerUntrusted");
    assert_eq!(st.pending_writes, pending, "local changes wait");
    assert!(block_on(c.vault().search("Restore note")).unwrap().len() == 1);
    // Another device that holds the missing commits uploads them.
    f.server(ServerCondition::Honest);
    sync(&*c).unwrap();
    let st = c.status();
    assert_eq!(st.trust, TrustState::Ok);
    assert_eq!(st.pending_writes, 0);
}

#[test]
fn a_lower_server_head_is_server_behind_and_re_uploaded() {
    // Without a snapshot gap a lower head is an ancestor: the client
    // shows ServerBehind and uploads what the server lost.
    for condition in [
        ServerCondition::RestoredBehind,
        ServerCondition::RestoredIntoSnapshotGap,
    ] {
        let f = fixture();
        let c = synced(&*f);
        let mut events = c.events();
        f.server(condition);
        sync(&*c).unwrap();
        let behind = std::iter::from_fn(|| events.try_next()).any(|e| {
            matches!(e, ClientEvent::StatusChanged { status }
                if status.trust == TrustState::ServerBehind)
        });
        assert!(behind, "{condition:?}: ServerBehind is reported");
        assert_eq!(c.status().trust, TrustState::Ok, "{condition:?}");
        sync(&*c).unwrap();
        assert_eq!(c.status().trust, TrustState::Ok, "{condition:?}");
    }
}

#[test]
fn an_empty_page_below_its_head_is_never_up_to_date() {
    for (condition, reason) in [
        (
            ServerCondition::WithholdsCommits,
            UntrustedReason::CommitGap,
        ),
        (
            ServerCondition::WithholdsChainEntries,
            UntrustedReason::ChainGap,
        ),
    ] {
        let f = fixture();
        let c = synced(&*f);
        let last_ok = block_on(c.sync().state()).unwrap().last_ok;
        f.advance(60);
        f.server(condition);
        assert_eq!(sync(&*c).unwrap_err(), untrusted(reason), "{condition:?}");
        assert_trust_untrusted(&*c, reason);
        assert_eq!(block_on(c.sync().state()).unwrap().last_ok, last_ok);
        // Nothing is taken over, also once the server answers again.
        f.server(ServerCondition::Honest);
        assert_eq!(sync(&*c).unwrap_err(), untrusted(reason), "{condition:?}");
    }
}

#[test]
fn logins_refuse_a_bootstrap_that_withholds_the_chain() {
    let f = fixture();
    f.server(ServerCondition::WithholdsChainEntries);
    // A new device reads from the Genesis: an empty page is no Genesis.
    let new = f.fresh();
    assert_eq!(
        block_on(new.onboarding().login_with_emergency_kit(
            SecretString::from(f.kit()),
            SecretString::from(f.password()),
            device("Spare laptop"),
        ))
        .unwrap_err(),
        untrusted(UntrustedReason::GenesisMismatch)
    );
    assert_eq!(new.status().lock, LockState::NoAccount);
    // A locked device of the account reads after its own chain head.
    let locked = f.sample();
    assert_eq!(
        block_on(locked.onboarding().login_with_recovery_code(
            None,
            SecretString::from(f.recovery_code()),
            SecretString::from("a brand new master password"),
        ))
        .unwrap_err(),
        untrusted(UntrustedReason::ChainGap)
    );
    let st = locked.status();
    assert_eq!(st.lock, LockState::Locked);
    assert_eq!(
        st.trust,
        TrustState::ServerUntrusted {
            reason: UntrustedReason::ChainGap
        }
    );
}

#[test]
fn a_recovery_login_is_refused_while_the_server_is_untrusted() {
    // The untrusted state outlives lock and a server that answers again;
    // a recovery login on that device sends nothing it would trust.
    let f = fixture();
    let c = synced(&*f);
    f.advance(60);
    f.server(ServerCondition::WithholdsCommits);
    sync(&*c).unwrap_err();
    block_on(c.lock()).unwrap();
    f.server(ServerCondition::Honest);
    assert_eq!(
        block_on(c.onboarding().login_with_recovery_code(
            None,
            SecretString::from(f.recovery_code()),
            SecretString::from("a brand new master password"),
        ))
        .unwrap_err(),
        untrusted(UntrustedReason::CommitGap)
    );
    assert_eq!(c.status().lock, LockState::Locked);
}

#[test]
fn a_dropped_session_token_is_replaced_also_behind_a_busy_source() {
    let f = fixture();
    let c = synced(&*f);
    let proof = || AccessProof::Password(SecretString::from(f.password()));
    for condition in [
        ServerCondition::BusySource,
        ServerCondition::DroppedTokens,
        ServerCondition::DroppedTokensBusySource,
    ] {
        f.server(condition);
        // `429` only for a token that fails; the client authenticates again
        // once instead of reporting `RateLimited` or a lost session.
        sync(&*c).unwrap_or_else(|e| panic!("{condition:?}: {e:?}"));
        let st = c.status();
        assert!(st.is_unlocked(), "{condition:?}");
        assert_eq!(st.trust, TrustState::Ok, "{condition:?}");
        f.server(condition);
        block_on(c.account().create_recovery_code(proof()))
            .unwrap_or_else(|e| panic!("{condition:?}: {e:?}"));
    }
}

/// How many devices the account lists, and how many of them carry `name`.
fn devices_named(c: &dyn Client, name: &str) -> (usize, usize) {
    let list = block_on(c.devices().list()).unwrap();
    let named = list.iter().filter(|d| d.name == name).count();
    (list.len(), named)
}

/// Enrols a new device with the kit, or with the kit and the recovery
/// code, under `condition`; returns `devices_named` afterwards.
fn enrol(condition: ServerCondition, recovery: bool) -> (usize, usize) {
    let f = fixture();
    let c = f.fresh();
    let me = device("Spare laptop");
    f.server(condition);
    let st = if recovery {
        block_on(c.onboarding().login_with_recovery_code(
            Some(NewDevice {
                kit: SecretString::from(f.kit()),
                device: me.clone(),
            }),
            SecretString::from(f.recovery_code()),
            SecretString::from("a brand new master password"),
        ))
    } else {
        block_on(c.onboarding().login_with_emergency_kit(
            SecretString::from(f.kit()),
            SecretString::from(f.password()),
            me.clone(),
        ))
    }
    .unwrap_or_else(|e| panic!("{condition:?}: {e:?}"));
    assert!(st.is_unlocked(), "{condition:?}");
    let this = block_on(c.devices().list())
        .unwrap()
        .into_iter()
        .filter(|d| d.this_device)
        .count();
    assert_eq!(this, 1, "{condition:?}");
    devices_named(&*c, &me.name)
}

#[test]
fn a_lost_enroll_response_is_resolved_by_the_bootstrap_check() {
    // A repeat after a lost response gets `401` (the token was spent with
    // the append) or, racing the first, `ChainConflict`; the client finds
    // its own entry and is enrolled. Never a second device.
    for recovery in [false, true] {
        let normal = enrol(ServerCondition::Honest, recovery);
        assert_eq!(normal.1, 1);
        for condition in [
            ServerCondition::LoseNextResponse,
            ServerCondition::RacingRepeat,
        ] {
            assert_eq!(
                enrol(condition, recovery),
                normal,
                "{condition:?}, recovery: {recovery}"
            );
        }
    }
}

#[test]
fn a_repeated_account_creation_gets_the_same_account() {
    for condition in [
        ServerCondition::LoseNextResponse,
        ServerCondition::RacingRepeat,
    ] {
        let f = fixture();
        let [valid, ..] = f.invites();
        let c = f.fresh();
        f.server(condition);
        let kit = block_on(c.onboarding().create_account(
            valid,
            SecretString::from("a long enough master password"),
            device("Work laptop"),
        ))
        .unwrap_or_else(|e| panic!("{condition:?}: {e:?}"));
        let st = c.status();
        assert!(st.is_unlocked());
        assert_eq!(st.account.unwrap().account_id, kit.account_id);
        // The invitation is consumed by that request; any other gets
        // `InviteUsed`.
        let other = f.fresh();
        assert_eq!(
            block_on(other.onboarding().create_account(
                valid,
                SecretString::from("a long enough master password"),
                device("Work laptop"),
            ))
            .unwrap_err(),
            ClientError::InviteUsed,
            "{condition:?}"
        );
        assert_eq!(other.status().lock, LockState::NoAccount);
    }
}
