// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Attachments (C-12, `spec/protocol.md` §6.8, `spec/api.md` §2.8).
//!
//! Each attachment has its own random 32-byte key, held in the item's
//! `Attachment` entry (so it is protected by the record encryption). The
//! file is padded with `pad` (§3.7), cut into 64 KiB chunks and each chunk
//! is sealed with `aead_seal(key, aad = AttachmentChunkAad, chunk)`; the
//! blob is the concatenation of `commit ‖ nonce ‖ ct` of all chunks. The
//! item stores `H(blob)`, the integrity anchor of the unsigned download.
//! Removing an attachment never deletes the blob (a re-created item can
//! still name it, §6.8).

use std::sync::Arc;

use pr_crypto::limits::ATTACHMENT_CHUNK;
use pr_crypto::{COMMIT_LEN, NONCE_LEN, SymmetricKey, TAG_LEN};
use pr_format::{Attachment, AttachmentChunkAad, ItemBody, Wire};
use pr_sync::{Api, SyncError};
use sha2::{Digest, Sha512};
use zeroize::Zeroizing;

use super::{RealClient, internal, now_secs, sync_err};
use crate::*;

/// The largest file (`ServerLimits` key 4, protocol ceiling): 100 MiB.
pub(crate) const MAX_FILE: usize = 100 * 1024 * 1024;
/// Upload chunk size (`ServerLimits` key 6): 4 MiB.
const UPLOAD_CHUNK: usize = 4 * 1024 * 1024;
/// One sealed chunk on the wire: `commit ‖ nonce ‖ ct`, ct = chunk + tag.
const SEALED_CHUNK: usize = COMMIT_LEN + NONCE_LEN + ATTACHMENT_CHUNK + TAG_LEN;
const OVERHEAD: usize = COMMIT_LEN + NONCE_LEN + TAG_LEN;

/// Bytes per download request (resume granularity).
const DOWNLOAD_RANGE: usize = 8 * 1024 * 1024;

/// The blob size of a file of `len` bytes (§6.8).
fn blob_len(len: usize) -> usize {
    let t = padded_total(len);
    t + t.div_ceil(ATTACHMENT_CHUNK) * OVERHEAD
}

/// `T` of `pad` (§3.7) without the item-plaintext bound.
fn padded_total(len: usize) -> usize {
    let total = len + 4;
    if total <= 512 {
        512
    } else if total <= 16 * 1024 {
        total.next_power_of_two()
    } else {
        total.div_ceil(16 * 1024) * 16 * 1024
    }
}

fn chunk_aad(blob_id: &[u8; 16], index: usize, last: bool) -> ClientResult<Vec<u8>> {
    AttachmentChunkAad {
        blob_id: *blob_id,
        index: index as u64,
        last,
    }
    .encode()
    .map_err(internal)
}

/// Seals `file` into a blob (§6.8).
pub(crate) fn seal_blob(
    blob_id: &[u8; 16],
    key: &SymmetricKey,
    file: &[u8],
) -> ClientResult<Vec<u8>> {
    if file.len() > MAX_FILE {
        return Err(ClientError::invalid("content", InvalidReason::OutOfRange));
    }
    let total = padded_total(file.len());
    let mut padded = Zeroizing::new(Vec::new());
    padded
        .try_reserve_exact(total)
        .map_err(|_| internal("out of memory"))?;
    padded.extend_from_slice(&(file.len() as u32).to_be_bytes());
    padded.extend_from_slice(file);
    padded.resize(total, 0);
    let count = total.div_ceil(ATTACHMENT_CHUNK);
    let mut blob = Vec::new();
    blob.try_reserve_exact(total + count * OVERHEAD)
        .map_err(|_| internal("out of memory"))?;
    for (i, chunk) in padded.chunks(ATTACHMENT_CHUNK).enumerate() {
        let aad = chunk_aad(blob_id, i, i + 1 == count)?;
        let s =
            pr_crypto::aead_seal_bounded(key, &aad, chunk, ATTACHMENT_CHUNK).map_err(internal)?;
        blob.extend_from_slice(&s.commit);
        blob.extend_from_slice(&s.nonce);
        blob.extend_from_slice(&s.ct);
    }
    Ok(blob)
}

/// Opens a blob (§6.8): every chunk must open with its index and the
/// `last` flag, and the padding must be exact. Any failure is
/// `AttachmentDamaged`; nothing is returned then.
pub(crate) fn open_blob(
    blob_id: &[u8; 16],
    key: &SymmetricKey,
    blob: &[u8],
) -> ClientResult<Zeroizing<Vec<u8>>> {
    let damaged = || ClientError::AttachmentDamaged;
    if blob.is_empty() {
        return Err(damaged());
    }
    let count = blob.len().div_ceil(SEALED_CHUNK);
    let mut padded = Zeroizing::new(Vec::new());
    padded
        .try_reserve_exact(blob.len())
        .map_err(|_| internal("out of memory"))?;
    for (i, part) in blob.chunks(SEALED_CHUNK).enumerate() {
        if part.len() < OVERHEAD {
            return Err(damaged());
        }
        let (commit, rest) = part.split_at(COMMIT_LEN);
        let (nonce, ct) = rest.split_at(NONCE_LEN);
        let aad = chunk_aad(blob_id, i, i + 1 == count)?;
        let pt = pr_crypto::aead_open_bounded(key, &aad, commit, nonce, ct, ATTACHMENT_CHUNK)
            .map_err(|_| damaged())?;
        padded.extend_from_slice(pt.expose());
    }
    let (prefix, rest) = padded.split_first_chunk::<4>().ok_or_else(damaged)?;
    let len = u32::from_be_bytes(*prefix) as usize;
    if len > rest.len() || padded_total(len) != padded.len() || rest[len..].iter().any(|b| *b != 0)
    {
        return Err(damaged());
    }
    Ok(Zeroizing::new(rest[..len].to_vec()))
}

fn find(b: &pr_format::ItemBody, att: &AttachmentId) -> ClientResult<Attachment> {
    b.attachments
        .as_deref()
        .unwrap_or_default()
        .iter()
        .find(|a| a.blob_id == att.to_bytes())
        .cloned()
        .ok_or(ClientError::NotFound {
            what: NotFoundKind::Attachment,
        })
}

/// The attachment views of a body.
pub(super) fn views(b: &pr_format::ItemBody) -> Vec<AttachmentView> {
    b.attachments
        .as_deref()
        .unwrap_or_default()
        .iter()
        .map(|a| AttachmentView {
            id: AttachmentId::from_bytes(a.blob_id),
            name: a.file_name.expose().to_owned(),
            size: a.size,
        })
        .collect()
}

/// A guess of the media type from the file name (shown, not trusted).
fn media_type(name: &str) -> Option<String> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let t = match ext.as_str() {
        "txt" | "md" => "text/plain",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "json" => "application/json",
        "zip" => "application/zip",
        _ => return None,
    };
    Some(t.to_owned())
}

fn is_401(e: &SyncError) -> bool {
    matches!(e, SyncError::Api { status: 401, .. } | SyncError::NoSession)
}

impl RealClient {
    /// The API with a session, signing in first when none is held.
    async fn session_api(&self, fresh: bool) -> ClientResult<Arc<Api>> {
        let (api, server_id, device) = self.with_account(|a| {
            if a.vaults.is_none() {
                return Err(ClientError::Locked);
            }
            let dev = a.device.clone().ok_or(ClientError::Locked)?;
            Ok((a.api.clone(), a.server_id, dev))
        })?;
        if fresh {
            api.clear_token();
        }
        if !api.has_token() {
            api.login_device(&server_id, &device)
                .await
                .map_err(sync_err)?;
        }
        Ok(api)
    }

    async fn upload_blob(
        &self,
        api: &Api,
        blob_id: &[u8; 16],
        vault_id: &[u8; 16],
        blob: &[u8],
        sha512: [u8; 64],
    ) -> Result<(), SyncError> {
        let stored = api
            .blob_create(blob_id, vault_id, blob.len() as u64)
            .await?;
        let count = blob.len().div_ceil(UPLOAD_CHUNK) as u64;
        // Resume from the server's point (`spec/api.md` §2.8).
        for n in stored.min(count)..count {
            let start = n as usize * UPLOAD_CHUNK;
            let end = (start + UPLOAD_CHUNK).min(blob.len());
            api.blob_chunk(blob_id, n, blob[start..end].to_vec())
                .await?;
        }
        api.blob_complete(blob_id, sha512).await
    }

    pub(super) async fn add_attachment_impl(
        &self,
        id: ItemId,
        name: String,
        content: SecretBytes,
    ) -> ClientResult<AttachmentView> {
        let name = name.trim().to_owned();
        if name.is_empty() || name.len() > 255 {
            return Err(ClientError::invalid("name", InvalidReason::OutOfRange));
        }
        let file = content.expose();
        if file.len() > MAX_FILE {
            return Err(ClientError::invalid("content", InvalidReason::OutOfRange));
        }
        // The item must exist before anything is uploaded.
        let vault_id = self.with_vaults(|v, _| {
            super::items::get_body(&v.personal, &id)?;
            Ok(*v.personal.state().vault_id())
        })?;
        let mut blob_id = [0u8; 16];
        pr_crypto::random_bytes(&mut blob_id).map_err(internal)?;
        let key = SymmetricKey::generate().map_err(internal)?;
        let blob = seal_blob(&blob_id, &key, file)?;
        let blob_hash = pr_crypto::h(&blob);
        let sha512: [u8; 64] = Sha512::digest(&blob).into();
        let api = self.session_api(false).await?;
        match self
            .upload_blob(&api, &blob_id, &vault_id, &blob, sha512)
            .await
        {
            Ok(()) => {}
            Err(e) if is_401(&e) => {
                let api = self.session_api(true).await?;
                self.upload_blob(&api, &blob_id, &vault_id, &blob, sha512)
                    .await
                    .map_err(sync_err)?;
            }
            Err(e) => return Err(sync_err(e)),
        }
        let entry = Attachment {
            blob_id,
            file_name: pr_format::SecretString::from(name.as_str()),
            size: file.len() as u64,
            key: pr_format::Key32::new(*key.as_bytes()),
            blob_hash,
            media_type: media_type(&name),
            unknown: Default::default(),
        };
        let undo = self.with_vaults(|v, _| {
            let (_, mut b) = super::items::get_body(&v.personal, &id)?;
            b.attachments.get_or_insert_with(Vec::new).push(entry);
            b.modified_at = now_secs();
            v.personal
                .edit_undoable(&id.to_bytes(), b)
                .map_err(super::change_err)
        })?;
        let view = AttachmentView {
            id: AttachmentId::from_bytes(blob_id),
            name,
            size: file.len() as u64,
        };
        self.saved_or_undone(Ok((view, undo))).await
    }

    pub(super) async fn attachment_impl(
        &self,
        id: ItemId,
        att: AttachmentId,
    ) -> ClientResult<SecretBytes> {
        let confirmed = self.access_confirmed();
        let a = self.with_vaults(|v, _| {
            let (_, b) = super::items::get_body(&v.personal, &id)?;
            super::items::check_reprompt(&b, confirmed)?;
            find(&b, &att)
        })?;
        let blob = self.download_blob(&a).await?;
        // The integrity anchor first: nothing of a blob that does not match
        // `H(blob)` in the item is opened.
        if pr_crypto::h(&blob) != a.blob_hash {
            return Err(ClientError::AttachmentDamaged);
        }
        let key = SymmetricKey::from_bytes(a.key.expose());
        let file = open_blob(&a.blob_id, &key, &blob)?;
        if file.len() as u64 != a.size {
            return Err(ClientError::AttachmentDamaged);
        }
        Ok(SecretBytes::new(file.to_vec()))
    }

    /// Downloads a blob in ranges of [`DOWNLOAD_RANGE`] bytes; a range that
    /// fails on the way is fetched again (up to 3 tries), so a broken
    /// connection resumes where it stopped. The blob size follows from the
    /// file size in the item; a shorter blob is damaged (`spec/api.md`
    /// §2.8).
    async fn download_blob(&self, a: &Attachment) -> ClientResult<Vec<u8>> {
        let size = usize::try_from(a.size).map_err(|_| ClientError::AttachmentDamaged)?;
        if size > MAX_FILE {
            return Err(ClientError::AttachmentDamaged);
        }
        let total = blob_len(size);
        let mut api = self.session_api(false).await?;
        let mut blob = Vec::new();
        blob.try_reserve_exact(total)
            .map_err(|_| internal("out of memory"))?;
        let mut tries = 0u32;
        while blob.len() < total {
            let start = blob.len();
            let end = (start + DOWNLOAD_RANGE).min(total) - 1;
            match api
                .blob_get(&a.blob_id, Some((start as u64, end as u64)))
                .await
            {
                Ok(part) => {
                    // Exactly the asked range, or the blob is damaged.
                    if part.len() != end + 1 - start {
                        return Err(ClientError::AttachmentDamaged);
                    }
                    blob.extend_from_slice(&part);
                    tries = 0;
                }
                Err(e) if is_401(&e) && tries == 0 => {
                    api = self.session_api(true).await?;
                    tries += 1;
                }
                Err(SyncError::Api { status: 404, .. }) => {
                    return Err(ClientError::NotFound {
                        what: NotFoundKind::Attachment,
                    });
                }
                // A range inside the known size that the server cannot
                // serve: the blob is shorter than the item says.
                Err(SyncError::Api { status: 416, .. }) => {
                    return Err(ClientError::AttachmentDamaged);
                }
                Err(SyncError::Offline | SyncError::Transport(_)) if tries < 3 => {
                    tries += 1;
                }
                Err(e) => return Err(sync_err(e)),
            }
        }
        Ok(blob)
    }

    pub(super) async fn remove_attachment_impl(
        &self,
        id: ItemId,
        att: AttachmentId,
    ) -> ClientResult<()> {
        let undo = self.with_vaults(|v, _| {
            let (_, mut b) = super::items::get_body(&v.personal, &id)?;
            find(&b, &att)?;
            remove(&mut b, &att);
            b.modified_at = now_secs();
            v.personal
                .edit_undoable(&id.to_bytes(), b)
                .map_err(super::change_err)
        })?;
        self.saved_or_undone(Ok(((), undo))).await
    }
}

/// Take `att` out of the body. Without the last one the key is absent, not an
/// empty list: writers omit defaults (`spec/protocol.md` §7.1).
fn remove(b: &mut ItemBody, att: &AttachmentId) {
    b.attachments.take_if(|list| {
        list.retain(|a| a.blob_id != att.to_bytes());
        list.is_empty()
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key() -> SymmetricKey {
        SymmetricKey::from_bytes(&[7; 32])
    }

    #[test]
    fn the_last_attachment_leaves_no_empty_list() {
        let attachment = |n: u8| Attachment {
            blob_id: [n; 16],
            file_name: pr_format::SecretString::from("a.txt"),
            size: 1,
            key: pr_format::Key32::new([n; 32]),
            blob_hash: [n; 32],
            media_type: None,
            unknown: Default::default(),
        };
        let mut b = ItemBody::new("note".into(), "n".into(), 1, 1);
        let plain = b.clone();
        b.attachments = Some(vec![attachment(1), attachment(2)]);
        remove(&mut b, &AttachmentId::from_bytes([1; 16]));
        assert_eq!(b.attachments, Some(vec![attachment(2)]));
        remove(&mut b, &AttachmentId::from_bytes([2; 16]));
        assert_eq!(b, plain);
    }

    #[test]
    fn round_trip_sizes_and_blob_bounds() {
        let id = [1u8; 16];
        for len in [0usize, 1, 508, 509, 70_000, 3 * ATTACHMENT_CHUNK + 5] {
            let file: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let blob = seal_blob(&id, &key(), &file).unwrap();
            assert_eq!(blob.len(), blob_len(len));
            assert!(blob.len() >= 584, "blob size floor (spec/api.md §2.8)");
            let back = open_blob(&id, &key(), &blob).unwrap();
            assert_eq!(&back[..], &file[..]);
        }
    }

    #[test]
    fn largest_file_matches_the_protocol_maximum() {
        let t = padded_total(MAX_FILE);
        let count = t.div_ceil(ATTACHMENT_CHUNK);
        assert_eq!(t + count * OVERHEAD, 104_989_256);
        assert_eq!(count - 1, 1600);
    }

    #[test]
    fn truncation_reordering_and_wrong_blob_are_detected() {
        let id = [2u8; 16];
        let file = vec![9u8; 3 * ATTACHMENT_CHUNK];
        let blob = seal_blob(&id, &key(), &file).unwrap();
        // Cut off the last chunk: the new last chunk is not marked final.
        let cut = &blob[..blob.len() - (blob.len() % SEALED_CHUNK).max(SEALED_CHUNK)];
        assert!(matches!(
            open_blob(&id, &key(), cut),
            Err(ClientError::AttachmentDamaged)
        ));
        // Swap the first two chunks.
        let mut swapped = blob.clone();
        swapped[..SEALED_CHUNK].copy_from_slice(&blob[SEALED_CHUNK..2 * SEALED_CHUNK]);
        swapped[SEALED_CHUNK..2 * SEALED_CHUNK].copy_from_slice(&blob[..SEALED_CHUNK]);
        assert!(open_blob(&id, &key(), &swapped).is_err());
        // Another blob id.
        assert!(open_blob(&[3u8; 16], &key(), &blob).is_err());
        // A flipped byte.
        let mut flip = blob.clone();
        flip[100] ^= 1;
        assert!(open_blob(&id, &key(), &flip).is_err());
        assert!(open_blob(&id, &key(), &[]).is_err());
    }

    /// Seals an arbitrary padded plaintext as one final chunk, so the
    /// length prefix and padding checks can be reached with a valid AEAD.
    fn seal_raw(id: &[u8; 16], padded: &[u8]) -> Vec<u8> {
        let aad = chunk_aad(id, 0, true).unwrap();
        let s = pr_crypto::aead_seal_bounded(&key(), &aad, padded, ATTACHMENT_CHUNK).unwrap();
        let mut blob = s.commit.to_vec();
        blob.extend_from_slice(&s.nonce);
        blob.extend_from_slice(&s.ct);
        blob
    }

    /// The padding must be exact (§3.7): a length prefix past the end, a
    /// wrong padded size or non-zero padding bytes are all damage, even
    /// when every chunk authenticates.
    #[test]
    fn padding_must_be_exact() {
        let id = [4u8; 16];
        let mut good = vec![0u8; 512];
        good[..4].copy_from_slice(&3u32.to_be_bytes());
        good[4..7].copy_from_slice(b"abc");
        assert_eq!(
            &open_blob(&id, &key(), &seal_raw(&id, &good)).unwrap()[..],
            b"abc"
        );

        let mut too_long = good.clone();
        too_long[..4].copy_from_slice(&600u32.to_be_bytes());
        let mut dirty = good.clone();
        dirty[511] = 1;
        let mut wrong_size = good.clone();
        wrong_size.truncate(500);
        for padded in [too_long, dirty, wrong_size, vec![0u8; 3]] {
            assert!(matches!(
                open_blob(&id, &key(), &seal_raw(&id, &padded)),
                Err(ClientError::AttachmentDamaged)
            ));
        }
    }

    #[test]
    fn a_short_tail_is_damage_not_a_panic() {
        let id = [5u8; 16];
        let blob = seal_blob(&id, &key(), b"hello").unwrap();
        for len in [1, OVERHEAD - 1] {
            assert!(matches!(
                open_blob(&id, &key(), &blob[..len]),
                Err(ClientError::AttachmentDamaged)
            ));
        }
        // A tail shorter than one chunk's overhead after a full chunk.
        let big = seal_blob(&id, &key(), &vec![1u8; ATTACHMENT_CHUNK]).unwrap();
        let cut = &big[..SEALED_CHUNK + OVERHEAD - 1];
        assert!(matches!(
            open_blob(&id, &key(), cut),
            Err(ClientError::AttachmentDamaged)
        ));
        // Another key opens nothing.
        let other = SymmetricKey::from_bytes(&[8; 32]);
        assert!(matches!(
            open_blob(&id, &other, &blob),
            Err(ClientError::AttachmentDamaged)
        ));
    }

    #[test]
    fn media_type_is_a_guess_from_the_extension() {
        for (name, want) in [
            ("notes.TXT", Some("text/plain")),
            ("readme.md", Some("text/plain")),
            ("scan.pdf", Some("application/pdf")),
            ("a.png", Some("image/png")),
            ("a.JPG", Some("image/jpeg")),
            ("a.jpeg", Some("image/jpeg")),
            ("a.gif", Some("image/gif")),
            ("a.webp", Some("image/webp")),
            ("a.json", Some("application/json")),
            ("a.zip", Some("application/zip")),
            ("a.exe", None),
            ("no-extension", None),
        ] {
            assert_eq!(media_type(name).as_deref(), want, "{name}");
        }
    }
}
