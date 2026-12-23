// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Limits of `spec/protocol.md` §2.1 and §2.4, and the caps of ADR 0522. A
//! structure's own bound, derived from its CDDL, is `Wire::MAX_BYTES`
//! (at most these caps).

/// `protocol.md` §2.1 rule 8: an item at depth 33 or more is rejected.
pub const MAX_DEPTH: u32 = 32;
/// `protocol.md` §2.1 rule 5: a map keyed by 16-byte ids holds at most 1024 entries.
pub const MAX_ID_MAP_ENTRIES: u64 = 1024;
/// `protocol.md` §2.4: `enc(ItemBody)` before padding is at most 256 KiB. Applies to
/// every open item-body structure and its elements.
pub const MAX_ITEM_BODY_BYTES: usize = 256 * 1024;
/// `protocol.md` §2.4: an encoded `Record` is at most 279 KiB.
pub const MAX_RECORD_BYTES: usize = 279 * 1024;
/// `protocol.md` §2.4: a commit is at most 8 MiB.
pub const MAX_COMMIT_BYTES: usize = 8 * 1024 * 1024;
/// `protocol.md` §2.4: a request body is at most 9 MiB.
pub const MAX_REQUEST_BYTES: usize = 9 * 1024 * 1024;
/// `protocol.md` §2.4: an encoded `CommitsResponse` or `SnapshotResponse` page is
/// at most 16 MiB (SCR-08).
pub const MAX_PAGE_RESPONSE_BYTES: usize = 16 * 1024 * 1024;
/// `protocol.md` §2.4: a vault holds at most 100 000 items, tombstones included;
/// this bounds `StateList` (SCR-08).
pub const MAX_VAULT_ITEMS: usize = 100_000;
/// `protocol.md` §2.4: an encoded `LocalSealed` is at most 64 MiB + 128 bytes
/// (a 64 MiB local index, its tag and the fixed fields; SCR-08). Equal to the
/// bound derived from the CDDL.
pub const MAX_LOCAL_SEALED_BYTES: usize = 64 * 1024 * 1024 + 128;
/// `protocol.md` §2.4: an encoded `RekeyPending` is at most 9 MiB + 236 bytes
/// (the request plus the fixed fields; SCR-08). Equal to the bound derived
/// from the CDDL.
pub const MAX_REKEY_PENDING_BYTES: usize = MAX_REQUEST_BYTES + 236;
/// Cap of every other structure (ADR 0522): a safety net above every derived
/// bound. Since SCR-08 no structure reaches it; the largest bound is
/// `ChainListResponse` (about 38.9 MB).
pub const MAX_MESSAGE_BYTES: usize = 160 * 1024 * 1024;
/// `protocol.md` §2.4: a commit carries at most 500 records.
pub const MAX_OPS: usize = 500;
/// `protocol.md` §2.4: pages hold at most 500 entries.
pub const MAX_PAGE: usize = 500;
/// `protocol.md` §2.4: password history per item.
pub const MAX_PASSWORD_HISTORY: usize = 20;
/// `protocol.md` §2.4: the account chain holds at most 10 000 entries (seq ≤ 9999).
pub const MAX_CHAIN_SEQ: u64 = 9999;
/// `protocol.md` §4.3: at most 4999 vault roots in a key envelope; a chain has
/// room for no more rotations (SCR-22).
pub const MAX_VAULT_ROOTS: usize = 4999;
/// Spec `sealed-key`: a sealed 32-byte key has a 48-byte ciphertext.
pub const SEALED_KEY_CT: usize = 48;
/// Spec `sealed-body`: 512-byte padded minimum plus the 16-byte tag.
pub const MIN_BODY_CT: usize = 528;
/// Spec `sealed-body` and `AeadSealed`: upper bound of a body ciphertext.
pub const MAX_BODY_CT: usize = 278_544;
/// Spec `signature`: shortest composite signature.
pub const MIN_SIGNATURE: usize = 4635;
/// Spec `signature`: longest composite signature.
pub const MAX_SIGNATURE: usize = 4730;
/// Spec `sig-pub`.
pub const SIG_PUB: usize = 2689;
/// Spec `sig-priv`.
pub const SIG_PRIV: usize = 80;
/// Spec `kem-pub` and `kem-ct`.
pub const KEM_PUB: usize = 1665;
