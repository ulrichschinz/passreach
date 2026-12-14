// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Sharing structures (`spec/cddl/60-sharing.cddl`, PROVISIONAL, Phase 4).

use crate::codec::{Signed, TextLen, U32};
use crate::common::{ChainSeqAny, Hash32, Id16, KemPub, SealedVaultKey, SigPub};
use alloc::string::String;

text_enum! {
    /// Role of a vault member.
    pub enum MemberRole {
        /// `read`
        Read = "read",
        /// `write`
        Write = "write",
        /// `admin`
        Admin = "admin",
    }
}

closed_map! {
    /// Payload of a member-log entry.
    pub struct MemberPayload {
        /// The member concerned.
        req 1 => pub account_id: Id16,
        /// Role; absent for `member_remove`.
        opt 2 => pub role: MemberRole,
        /// Vault epoch that starts with a `member_remove`.
        opt 3 => pub epoch: u32 as U32,
    }
}

text_enum! {
    /// Type of a member-log entry.
    pub enum MemberLogType {
        /// `member_add`
        MemberAdd = "member_add",
        /// `member_remove`
        MemberRemove = "member_remove",
        /// `role_change`
        RoleChange = "role_change",
    }
}

closed_array! {
    /// One entry of a shared vault's member log.
    pub struct MemberLogEntry: "member" {
        /// Vault.
        pub vault_id: Id16,
        /// Sequence number.
        pub seq: u64,
        /// Hash of the previous entry's embedded bytes.
        pub prev_hash: Hash32,
        /// Entry type.
        pub entry_type: MemberLogType,
        /// Payload.
        pub payload: MemberPayload,
        /// Time.
        pub time: u64,
        /// Signing account.
        pub signer_account_id: Id16,
    }
}

/// A member-log entry signed by the signer's `IK_sig`.
pub type SignedMemberLogEntry = Signed<MemberLogEntry>;

closed_array! {
    /// A vault key sealed to a member.
    pub struct VaultKeyGrant: "vault-grant" {
        /// Vault.
        pub vault_id: Id16,
        /// Vault epoch.
        pub epoch: u32 as U32,
        /// Recipient account.
        pub recipient_account_id: Id16,
        /// Sending account.
        pub sender_account_id: Id16,
        /// `seal_to(recipient IK_kem, VK)`.
        pub sealed: SealedVaultKey,
    }
}

/// A vault-key grant signed by the sender's `IK_sig`.
pub type SignedVaultKeyGrant = Signed<VaultKeyGrant>;

closed_array! {
    /// A contact card.
    pub struct ContactCard: "contact-card" {
        /// Account.
        pub account_id: Id16,
        /// Genesis hash.
        pub genesis_hash: Hash32,
        /// `IK_sig_pub`.
        pub ik_sig_pub: SigPub,
        /// `IK_kem_pub`.
        pub ik_kem_pub: KemPub,
        /// Chain sequence of the keys.
        pub chain_seq: u64 as ChainSeqAny,
        /// Display name, 0 … 64 bytes.
        pub display_name: String as TextLen<0, 64>,
    }
}

/// A contact card signed by its owner's `IK_sig`.
pub type SignedContactCard = Signed<ContactCard>;
