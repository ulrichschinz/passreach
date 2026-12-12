// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The client's state machine (ADR 0570).
//!
//! Two independent axes: whether there is an account and whether it is
//! unlocked ([`LockState`]), and whether the server's data is trusted
//! ([`TrustState`], `spec/protocol.md` §14). Connection and pending writes
//! complete the status line of `09` §6.6.

use crate::{AccountId, DeviceId, UntrustedReason};

wire! {
    /// Whether an account exists on this device and whether it is unlocked.
    ///
    /// ```text
    /// NoAccount --create_account / pairing / emergency kit--> Unlocked
    /// Locked    --unlock_with_*-->                            Unlocked
    /// Unlocked  --lock / idle timeout / browser start-->      Locked
    /// ```
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum LockState {
        /// No account on this device: only onboarding is possible.
        NoAccount,
        /// An account exists; no item data or secret is available.
        Locked,
        /// The vault is open.
        Unlocked,
    }
}

wire! {
    /// Whether the server's data is trusted (`spec/errors.md` §2).
    ///
    /// Independent of [`LockState`]; local data stays usable in every state.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum TrustState {
        /// Everything from the server verified.
        Ok,
        /// The server's head is an ancestor of the local one, e.g. after a
        /// backup restore; the client re-uploads, nothing is lost.
        ServerBehind,
        /// Server behind, and this device lacks records another device has;
        /// waiting for that device.
        Restoring,
        /// Verification failed: nothing more is taken over from the server.
        ServerUntrusted {
            /// The sub-code.
            reason: UntrustedReason,
        },
        /// The server's signature key is not the pinned one.
        ServerIdentityMismatch,
        /// A key-rotation grant failed its checks (`spec/errors.md` §2):
        /// it was discarded and the old keys stay in use until a valid
        /// grant arrives. Sync continues with the old keys.
        GrantRejected,
    }
}

wire! {
    /// The connection to the server as the status line shows it.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum Connection {
        /// Connected; live sync (SSE) is running.
        Online,
        /// No connection; changes wait in the outbox.
        Offline,
        /// A sync is running.
        Syncing,
    }
}

wire! {
    /// The account as far as it is known without unlocking.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AccountInfo {
        /// The account id.
        pub account_id: AccountId,
        /// This device's id.
        pub device_id: DeviceId,
        /// The server's endpoints in the order they are tried
        /// (`04` §3.2: failover; every endpoint must present the same
        /// server identity). 1–8 values `https://host[:port]`
        /// (`spec/protocol.md` §9.3).
        pub server_urls: Vec<String>,
        /// The pinned server fingerprint as four word groups (`09` §6.5).
        pub server_fingerprint: Vec<String>,
    }
}

wire! {
    /// The complete client status; cheap to read at any time.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Status {
        /// Account and lock state.
        pub lock: LockState,
        /// The account, unless `lock` is `NoAccount`.
        pub account: Option<AccountInfo>,
        /// Trust in the server's data.
        pub trust: TrustState,
        /// The connection.
        pub connection: Connection,
        /// Local changes not yet accepted by the server (0 while locked or
        /// without account).
        pub pending_writes: u32,
        /// Items with unresolved conflicts (0 while locked).
        pub conflicts: u32,
    }
}

impl Status {
    /// Whether item data may be read.
    pub fn is_unlocked(&self) -> bool {
        self.lock == LockState::Unlocked
    }
}
