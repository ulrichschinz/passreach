// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Which devices stay when one is revoked or the keys are rotated
//! (`spec/protocol.md` §5.6, SCR-15): what the assistant shows before the
//! user confirms, and the check of the confirmed list.

use alloc::collections::BTreeSet;
use alloc::vec::Vec;

use pr_format::Id16;

use crate::chain::{ChainState, DeviceOrigin, DeviceRecord, DeviceStatus};

/// Why a device is left out by default. "Suspect" devices are the ones being
/// removed and every device revoked since the latest rotation: they hold, or
/// held, the current `IK_sig`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StayDoubt {
    /// Added by a suspect device, directly or through a device that one
    /// added (and so on).
    AddedBySuspect,
    /// Enrolled with the emergency kit or recovery code after a suspect
    /// device had joined. Only `IK_sig` signs that entry, and the suspect
    /// device has it: nothing in the chain shows who wrote it.
    Unattributed,
}

/// An active device that stays if the user confirms it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StayCandidate {
    /// The device.
    pub device_id: Id16,
    /// When it was added (the entry's time, set by the signer).
    pub added_at: u64,
    /// How it was added.
    pub origin: DeviceOrigin,
    /// The device that added it; `None` for a kit or recovery login. For the
    /// first device this is the device itself.
    pub added_by: Option<Id16>,
    /// Why it is left out by default; `None`: it stays by default.
    pub doubt: Option<StayDoubt>,
}

/// Every active device except `removing`, oldest first, with who added it
/// and whether it is left out by default (`spec/protocol.md` §5.6).
///
/// `signer` is the device in the user's hand, which will sign the change. It
/// always stays and is not suspect, however it joined, so the devices it
/// added stay by default too.
#[must_use]
pub fn stay_candidates(state: &ChainState, signer: &Id16, removing: &[Id16]) -> Vec<StayCandidate> {
    let mut devices: Vec<&DeviceRecord> = state.devices().collect();
    devices.sort_by_key(|d| d.added_seq);
    let rotated = state.last_identity_rotate().unwrap_or(0);
    let is_root = |d: &DeviceRecord| {
        removing.contains(&d.cert.device_id)
            || matches!(d.status, DeviceStatus::Revoked { seq, .. } if seq > rotated)
    };
    let first_root = devices
        .iter()
        .filter(|d| is_root(d))
        .map(|d| d.added_seq)
        .min();
    let mut suspects: BTreeSet<Id16> = BTreeSet::new();
    let mut out = Vec::new();
    // A device is always added after the one that added it, so one pass in
    // chain order finds every descendant.
    for d in devices {
        let id = d.cert.device_id;
        let event = usize::try_from(d.added_seq)
            .ok()
            .and_then(|i| state.events().get(i));
        let added_by = event.and_then(|e| e.signer);
        let doubt = match d.origin {
            _ if id == *signer => None,
            DeviceOrigin::Paired if added_by.is_some_and(|s| suspects.contains(&s)) => {
                Some(StayDoubt::AddedBySuspect)
            }
            DeviceOrigin::Recovery if first_root.is_some_and(|r| r < d.added_seq) => {
                Some(StayDoubt::Unattributed)
            }
            _ => None,
        };
        if doubt.is_some() || is_root(d) {
            suspects.insert(id);
        }
        if d.is_active() && !removing.contains(&id) {
            out.push(StayCandidate {
                device_id: id,
                added_at: event.map_or(0, |e| e.time),
                origin: d.origin,
                added_by,
                doubt,
            });
        }
    }
    out
}

/// Whether the set of active devices is the same as when the chain head was
/// at `seq`: a list confirmed then names every device that is active now.
/// `false` for a `seq` beyond the head.
#[must_use]
pub fn devices_unchanged_since(state: &ChainState, seq: u64) -> bool {
    seq <= state.head_seq()
        && state
            .devices()
            .all(|d| d.added_seq <= seq && d.inactive_from().is_none_or(|s| s <= seq))
}

/// Whether a device has left since the open rotation began: it has the keys of
/// that rotation, so only a new one helps (ADR 0809). `false` if none is open.
#[must_use]
pub fn left_open_rotation(state: &ChainState) -> bool {
    state.rotation().is_some_and(|rotation| {
        let mut left = state.devices().filter_map(DeviceRecord::inactive_from);
        left.any(|s| s > rotation.begin_seq)
    })
}

/// Whether the open rotation already does what a list confirmed at `seq`
/// asks for: exactly the devices in `remaining` are active, and no device has
/// left since the rotation began. One that has left later has its keys,
/// whether the user saw it leave or not (ADR 0809). Only then may a client
/// resume the rotation for that list; otherwise a new one replaces it.
#[must_use]
pub fn open_rotation_matches(state: &ChainState, seq: u64, remaining: &[Id16]) -> bool {
    state.rotation().is_some()
        && seq <= state.head_seq()
        && !left_open_rotation(state)
        && state
            .devices()
            .all(|d| remaining.contains(&d.cert.device_id) == d.is_active())
}
