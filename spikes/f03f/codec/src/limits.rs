//! Resource limits (provisional values; `spec/protocol.md` fixes them in F-02).

/// Spec `protocol.md` §2.1 rule 8: the top-level item has depth 1, every array element and map
/// key/value adds 1, tag 24 together with its byte string counts as exactly one level (the
/// embedded item is at the tag's depth + 1). Any item at depth 33 or more is rejected.
pub const MAX_DEPTH: u32 = 32;
/// 08 §1: a commit carries at most 500 records.
pub const MAX_OPS: u64 = 500;
/// Provisional: purged tombstones per commit.
pub const MAX_PURGED: u64 = 500;
/// Provisional: vaults named in one `vault_heads` map.
pub const MAX_HEADS: u64 = 4096;
/// 08 §1: commit ≤ 8 MiB.
pub const MAX_COMMIT_BYTES: usize = 8 * 1024 * 1024;
/// Item plaintext ≤ 256 KiB, padded to 16 KiB steps, sealed twice-wrapped → 320 KiB is ample.
pub const MAX_RECORD_BYTES: usize = 320 * 1024;
/// 08 §1: item plaintext ≤ 256 KiB.
pub const MAX_ITEM_BODY_BYTES: usize = 256 * 1024;
/// Provisional: `vault_heads` map (4096 × 60 bytes fits easily).
pub const MAX_HEADS_BYTES: usize = 512 * 1024;
/// Spec `chain-seq-any`: the account chain holds at most 10 000 entries.
pub const MAX_CHAIN_SEQ: u64 = 9999;
/// Spec `sealed-key`: a sealed 32-byte key has a 48-byte ciphertext.
pub const SEALED_KEY_CT: usize = 48;
/// Spec `sealed-body`: 512-byte padded minimum + 16-byte tag.
pub const MIN_BODY_CT: usize = 528;
/// Spec `sealed-body`: upper bound of the body ciphertext.
pub const MAX_BODY_CT: usize = 278_544;
/// Spec `ItemBody` key 14: at most 20 password history entries.
pub const MAX_PASSWORD_HISTORY: u64 = 20;
