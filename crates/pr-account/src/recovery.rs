// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Recovery on a device that is already in the account (ADR 0125,
//! `spec/protocol.md` §4.4).
//!
//! The device keeps its `device_id` only if the id is **active at the head
//! of the verified chain** and its local device keys open under the URK the
//! recovery envelope yields; it then sets a new password envelope with
//! [`crate::change_password`]. Otherwise it enrols as a new device
//! ([`crate::device_add_recovery`]) and revokes its old id only if that id
//! is still active.

use pr_format::Id16;

use crate::chain::ChainState;

/// What a device does after the recovery code opened the URK.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecoveryPath {
    /// Keep the id: log in with the own `DK_sig` and change the password.
    KeepDevice,
    /// Enrol a new device id through the identity login.
    Enrol {
        /// The old id to revoke with the new one, if it is still active.
        revoke_old: Option<Id16>,
    },
}

/// Decide the path of ADR 0125 for a device whose id was `own` (if it had
/// one) and whose local device keys did or did not open under the URK.
#[must_use]
pub fn recovery_path(state: &ChainState, own: Option<&Id16>, keys_open: bool) -> RecoveryPath {
    match own {
        Some(id) if state.is_active(id) && keys_open => RecoveryPath::KeepDevice,
        Some(id) if state.is_active(id) => RecoveryPath::Enrol {
            revoke_old: Some(*id),
        },
        _ => RecoveryPath::Enrol { revoke_old: None },
    }
}
