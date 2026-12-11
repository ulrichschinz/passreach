//! Resource limits (provisional values; `spec/protocol.md` fixes them in F-02).

/// Maximum nesting of arrays, maps and tag-24 content, counted from the top-level item (depth 1).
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
