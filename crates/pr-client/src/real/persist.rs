// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What the real client keeps on the device (`spec/protocol.md` §11.1,
//! sprint cut): the account metadata and pinned chain head in `meta`, the
//! device keys as `LocalSealed` under `HKDF(URK, "passreach/v1/device-keys")`,
//! and the ASK in the platform's secure slot (§4.5). Verified commit pages
//! are kept in `commits` as received (signed, sealed under the vault key)
//! and replayed on unlock (ADR 0680); the outbox and offline unlock are not
//! persisted yet.

use std::sync::Arc;

use pr_account::{DeviceKeys, Urk};
use pr_crypto::{KemPrivateKey, SigningKey, SymmetricKey};
use pr_format::{Id16, LocalPurpose, LocalSealed, LocalSealedHeader, Sealed, Secret, Wire};
use pr_store::{Store, StoreOp, Table};

use super::internal;
use crate::platform::Platform;
use crate::{ClientError, ClientResult};

/// The store and platform of a persistent client.
pub(super) struct Storage {
    pub store: Arc<dyn Store>,
    pub platform: Arc<dyn Platform>,
}

/// Non-secret account metadata.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Saved {
    pub account_id: Id16,
    pub device_id: Id16,
    pub personal_vault_id: Id16,
    pub server_id: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub head_seq: u64,
    pub head_hash: [u8; 32],
    pub urls: Vec<String>,
}

const META_ACCOUNT: &[u8] = b"account";
const META_DEVICE_KEYS: &[u8] = b"device-keys";
const META_BOOT: &[u8] = b"boot/";
/// Time (Unix seconds, u64 big-endian) of the last successful sync; not
/// secret, kept next to the pinned chain head so it survives restarts.
const META_LAST_SYNC: &[u8] = b"last-sync";
/// The password envelope this device last opened, with its account epoch
/// (R-02): lets a device that was locked during a key rotation open its
/// device keys and accept its grant. Not secret (sealed under the password
/// and the ASK), and never trusted beyond that.
const META_LOCAL_PW_ENV: &[u8] = b"local-pw-envelope";
/// The write-ahead record of a key rotation (`LocalSealed`, purpose
/// `rekey-pending`, ADR 0121).
const META_REKEY_PENDING: &[u8] = b"rekey-pending";
const VERSION: u8 = 1;

impl Saved {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION];
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.device_id);
        out.extend_from_slice(&self.personal_vault_id);
        out.extend_from_slice(&self.server_id);
        out.extend_from_slice(&self.genesis_hash);
        out.extend_from_slice(&self.head_seq.to_be_bytes());
        out.extend_from_slice(&self.head_hash);
        out.push(self.urls.len() as u8);
        for u in &self.urls {
            out.extend_from_slice(&(u.len() as u16).to_be_bytes());
            out.extend_from_slice(u.as_bytes());
        }
        out
    }

    fn decode(b: &[u8]) -> Option<Self> {
        fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
            let (h, t) = b.split_at_checked(n)?;
            *b = t;
            Some(h)
        }
        let mut b = b;
        if take(&mut b, 1)? != [VERSION] {
            return None;
        }
        let account_id = take(&mut b, 16)?.try_into().ok()?;
        let device_id = take(&mut b, 16)?.try_into().ok()?;
        let personal_vault_id = take(&mut b, 16)?.try_into().ok()?;
        let server_id = take(&mut b, 32)?.try_into().ok()?;
        let genesis_hash = take(&mut b, 32)?.try_into().ok()?;
        let head_seq = u64::from_be_bytes(take(&mut b, 8)?.try_into().ok()?);
        let head_hash = take(&mut b, 32)?.try_into().ok()?;
        let n = take(&mut b, 1)?[0];
        let mut urls = Vec::new();
        for _ in 0..n {
            let len = u16::from_be_bytes(take(&mut b, 2)?.try_into().ok()?);
            urls.push(String::from_utf8(take(&mut b, usize::from(len))?.to_vec()).ok()?);
        }
        Some(Self {
            account_id,
            device_id,
            personal_vault_id,
            server_id,
            genesis_hash,
            head_seq,
            head_hash,
            urls,
        })
    }
}

fn ask_slot(account_id: &Id16) -> String {
    format!("passreach-ask-{}", pr_sync::hex(account_id))
}

fn device_key(urk: &Urk) -> ClientResult<SymmetricKey> {
    let mut out = [0u8; 32];
    pr_crypto::hkdf(
        urk.as_bytes(),
        &[],
        pr_crypto::labels::DEVICE_KEYS,
        &[],
        &mut out,
    )
    .map_err(internal)?;
    let k = SymmetricKey::from_bytes(&out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(k)
}

fn header(account_id: &Id16) -> ClientResult<Vec<u8>> {
    LocalSealedHeader {
        account_id: *account_id,
        purpose: LocalPurpose::DeviceKeys,
    }
    .encode()
    .map_err(internal)
}

/// `LocalSealed` with purpose `device-keys`.
pub(super) fn seal_device(account_id: &Id16, urk: &Urk, dk: &DeviceKeys) -> ClientResult<Vec<u8>> {
    let plain = zeroize::Zeroizing::new(
        pr_format::DeviceKeys {
            device_id: dk.device_id,
            dk_sig_priv: Secret::new(*dk.sig.to_seed_bytes()),
            dk_kem_priv: Secret::new(*dk.kem.to_seed()),
        }
        .encode()
        .map_err(internal)?,
    );
    let s =
        pr_crypto::aead_seal(&device_key(urk)?, &header(account_id)?, &plain).map_err(internal)?;
    LocalSealed {
        account_id: *account_id,
        purpose: LocalPurpose::DeviceKeys,
        sealed: Sealed {
            commit: s.commit,
            nonce: s.nonce,
            ct: s.ct,
        },
    }
    .encode()
    .map_err(internal)
}

/// `LocalSealed` with purpose `rekey-pending`, sealed under
/// `HKDF(OLD URK, "passreach/v1/rekey-pending")` (`spec/protocol.md` §8.1).
pub(super) fn seal_rekey_pending(
    account_id: &Id16,
    old_urk: &Urk,
    rp: &pr_format::RekeyPending,
) -> ClientResult<Vec<u8>> {
    let plain = zeroize::Zeroizing::new(rp.encode().map_err(internal)?);
    let hdr = LocalSealedHeader {
        account_id: *account_id,
        purpose: LocalPurpose::RekeyPending,
    }
    .encode()
    .map_err(internal)?;
    let s = pr_crypto::aead_seal(&pending_key(old_urk)?, &hdr, &plain).map_err(internal)?;
    LocalSealed {
        account_id: *account_id,
        purpose: LocalPurpose::RekeyPending,
        sealed: Sealed {
            commit: s.commit,
            nonce: s.nonce,
            ct: s.ct,
        },
    }
    .encode()
    .map_err(internal)
}

/// Opens a `rekey-pending` record with the old URK.
pub(super) fn open_rekey_pending(
    account_id: &Id16,
    old_urk: &Urk,
    bytes: &[u8],
) -> ClientResult<pr_format::RekeyPending> {
    let ls = LocalSealed::decode(bytes).map_err(internal)?;
    if ls.account_id != *account_id || ls.purpose != LocalPurpose::RekeyPending {
        return Err(internal("rekey-pending record of another account"));
    }
    let hdr = LocalSealedHeader {
        account_id: *account_id,
        purpose: LocalPurpose::RekeyPending,
    }
    .encode()
    .map_err(internal)?;
    let plain = pr_crypto::aead_open(
        &pending_key(old_urk)?,
        &hdr,
        &ls.sealed.commit,
        &ls.sealed.nonce,
        &ls.sealed.ct,
    )
    .map_err(internal)?;
    pr_format::RekeyPending::decode(plain.expose()).map_err(internal)
}

fn pending_key(urk: &Urk) -> ClientResult<SymmetricKey> {
    let mut out = [0u8; 32];
    pr_crypto::hkdf(
        urk.as_bytes(),
        &[],
        pr_crypto::labels::REKEY_PENDING,
        &[],
        &mut out,
    )
    .map_err(internal)?;
    let k = SymmetricKey::from_bytes(&out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(k)
}

/// Opens the sealed device keys with the URK.
pub(super) fn open_device(account_id: &Id16, urk: &Urk, bytes: &[u8]) -> ClientResult<DeviceKeys> {
    let ls = LocalSealed::decode(bytes).map_err(internal)?;
    if ls.account_id != *account_id || ls.purpose != LocalPurpose::DeviceKeys {
        return Err(internal("sealed device keys of another account"));
    }
    let plain = pr_crypto::aead_open(
        &device_key(urk)?,
        &header(account_id)?,
        &ls.sealed.commit,
        &ls.sealed.nonce,
        &ls.sealed.ct,
    )
    .map_err(internal)?;
    let dk = pr_format::DeviceKeys::decode(plain.expose()).map_err(internal)?;
    Ok(DeviceKeys::from_parts(
        dk.device_id,
        SigningKey::from_seed_bytes(dk.dk_sig_priv.expose()).map_err(internal)?,
        KemPrivateKey::from_seed(dk.dk_kem_priv.expose()).map_err(internal)?,
    ))
}

impl Storage {
    /// Writes everything of a newly set-up device.
    pub async fn save_new(
        &self,
        saved: &Saved,
        sealed_device: Vec<u8>,
        ask: &[u8; 32],
    ) -> ClientResult<()> {
        self.platform
            .secure_slot_put(
                &ask_slot(&saved.account_id),
                crate::SecretBytes::from(ask.to_vec()),
            )
            .await
            .map_err(internal)?;
        self.store
            .commit(vec![
                StoreOp::Put {
                    table: Table::Meta,
                    key: META_DEVICE_KEYS.to_vec(),
                    value: sealed_device,
                },
                StoreOp::Put {
                    table: Table::Meta,
                    key: META_ACCOUNT.to_vec(),
                    value: saved.encode(),
                },
            ])
            .await
            .map_err(internal)
    }

    /// Stores the time of the last successful sync.
    pub async fn save_last_sync(&self, secs: u64) -> ClientResult<()> {
        self.store
            .commit(vec![StoreOp::Put {
                table: Table::Meta,
                key: META_LAST_SYNC.to_vec(),
                value: secs.to_be_bytes().to_vec(),
            }])
            .await
            .map_err(internal)
    }

    /// The stored time of the last successful sync; `None` if none or the
    /// value is malformed.
    pub async fn load_last_sync(&self) -> ClientResult<Option<u64>> {
        let v = self
            .store
            .get(Table::Meta, META_LAST_SYNC)
            .await
            .map_err(internal)?;
        Ok(v.and_then(|b| {
            <[u8; 8]>::try_from(b.as_slice())
                .ok()
                .map(u64::from_be_bytes)
        }))
    }

    /// Stores the password envelope this device opened, with its epoch.
    pub async fn save_local_envelope(&self, epoch: u32, env: &[u8]) -> ClientResult<()> {
        let mut value = epoch.to_be_bytes().to_vec();
        value.extend_from_slice(env);
        self.store
            .commit(vec![StoreOp::Put {
                table: Table::Meta,
                key: META_LOCAL_PW_ENV.to_vec(),
                value,
            }])
            .await
            .map_err(internal)
    }

    /// The stored local password envelope and its epoch, if any.
    pub async fn load_local_envelope(&self) -> ClientResult<Option<(u32, Vec<u8>)>> {
        let v = self
            .store
            .get(Table::Meta, META_LOCAL_PW_ENV)
            .await
            .map_err(internal)?;
        Ok(v.and_then(|b| {
            let (e, rest) = b.split_first_chunk::<4>()?;
            Some((u32::from_be_bytes(*e), rest.to_vec()))
        }))
    }

    /// Stores (`Some`) or deletes (`None`) the rekey-pending record.
    pub async fn put_rekey_pending(&self, bytes: Option<Vec<u8>>) -> ClientResult<()> {
        let op = match bytes {
            Some(value) => StoreOp::Put {
                table: Table::Meta,
                key: META_REKEY_PENDING.to_vec(),
                value,
            },
            None => StoreOp::Delete {
                table: Table::Meta,
                key: META_REKEY_PENDING.to_vec(),
            },
        };
        self.store.commit(vec![op]).await.map_err(internal)
    }

    /// The stored rekey-pending record, if any.
    pub async fn load_rekey_pending(&self) -> ClientResult<Option<Vec<u8>>> {
        self.store
            .get(Table::Meta, META_REKEY_PENDING)
            .await
            .map_err(internal)
    }

    /// Updates the metadata (pinned chain head).
    pub async fn save_meta(&self, saved: &Saved) -> ClientResult<()> {
        self.store
            .commit(vec![StoreOp::Put {
                table: Table::Meta,
                key: META_ACCOUNT.to_vec(),
                value: saved.encode(),
            }])
            .await
            .map_err(internal)
    }

    /// Replaces the stored outbox of a vault (ADR 0680) with `commits`
    /// (prepared, signed and sealed, each encoded as a one-commit page), and
    /// stores `page` (an applied or accepted page: `head`, bytes) in the
    /// same transaction, so the outbox never lags behind or runs ahead of
    /// the commits it is based on.
    pub async fn save_outbox(
        &self,
        vault_id: &Id16,
        commits: Vec<Vec<u8>>,
        page: Option<(u64, Vec<u8>)>,
    ) -> ClientResult<()> {
        let old = self
            .store
            .scan(Table::Outbox, vault_id)
            .await
            .map_err(internal)?;
        let mut ops: Vec<StoreOp> = old
            .into_iter()
            .map(|(key, _)| StoreOp::Delete {
                table: Table::Outbox,
                key,
            })
            .collect();
        for (i, value) in commits.into_iter().enumerate() {
            let mut key = vault_id.to_vec();
            key.extend_from_slice(&(i as u64).to_be_bytes());
            ops.push(StoreOp::Put {
                table: Table::Outbox,
                key,
                value,
            });
        }
        if let Some((head, value)) = page {
            let mut key = vault_id.to_vec();
            key.extend_from_slice(&head.to_be_bytes());
            ops.push(StoreOp::Put {
                table: Table::Commits,
                key,
                value,
            });
        }
        if ops.is_empty() {
            return Ok(());
        }
        self.store.commit(ops).await.map_err(internal)
    }

    /// The stored outbox of a vault, in order.
    pub async fn load_outbox(&self, vault_id: &Id16) -> ClientResult<Vec<Vec<u8>>> {
        let rows = self
            .store
            .scan(Table::Outbox, vault_id)
            .await
            .map_err(internal)?;
        Ok(rows
            .into_iter()
            .filter(|(k, _)| k.len() == 24)
            .map(|(_, v)| v)
            .collect())
    }

    /// The stored commit pages of a vault, oldest first.
    pub async fn load_pages(&self, vault_id: &Id16) -> ClientResult<Vec<Vec<u8>>> {
        let rows = self
            .store
            .scan(Table::Commits, vault_id)
            .await
            .map_err(internal)?;
        Ok(rows
            .into_iter()
            .filter(|(k, _)| k.len() == 24)
            .map(|(_, v)| v)
            .collect())
    }

    /// Drops the stored pages of a vault (after a failed replay).
    pub async fn clear_pages(&self, vault_id: &Id16) -> ClientResult<()> {
        let rows = self
            .store
            .scan(Table::Commits, vault_id)
            .await
            .map_err(internal)?;
        let ops = rows
            .into_iter()
            .map(|(key, _)| StoreOp::Delete {
                table: Table::Commits,
                key,
            })
            .collect();
        self.store.commit(ops).await.map_err(internal)
    }

    /// Replaces the stored bootstrap pages (ADR 0680 step 4): the
    /// `BootstrapResponse` pages as received, verified again from the pinned
    /// Genesis hash on every offline `load`.
    pub async fn save_boot(&self, pages: &[Vec<u8>]) -> ClientResult<()> {
        let old = self
            .store
            .scan(Table::Meta, META_BOOT)
            .await
            .map_err(internal)?;
        let mut ops: Vec<StoreOp> = old
            .into_iter()
            .map(|(key, _)| StoreOp::Delete {
                table: Table::Meta,
                key,
            })
            .collect();
        for (i, value) in pages.iter().enumerate() {
            let mut key = META_BOOT.to_vec();
            key.extend_from_slice(&(i as u32).to_be_bytes());
            ops.push(StoreOp::Put {
                table: Table::Meta,
                key,
                value: value.clone(),
            });
        }
        self.store.commit(ops).await.map_err(internal)
    }

    /// The stored bootstrap pages, in order (empty if none).
    pub async fn load_boot(&self) -> ClientResult<Vec<Vec<u8>>> {
        let rows = self
            .store
            .scan(Table::Meta, META_BOOT)
            .await
            .map_err(internal)?;
        Ok(rows
            .into_iter()
            .filter(|(k, _)| k.len() == META_BOOT.len() + 4)
            .map(|(_, v)| v)
            .collect())
    }

    /// The stored account: metadata, sealed device keys, ASK.
    pub async fn load(&self) -> ClientResult<Option<(Saved, Vec<u8>, [u8; 32])>> {
        let Some(meta) = self
            .store
            .get(Table::Meta, META_ACCOUNT)
            .await
            .map_err(internal)?
        else {
            return Ok(None);
        };
        let saved = Saved::decode(&meta).ok_or_else(|| internal("stored account unreadable"))?;
        let sealed = self
            .store
            .get(Table::Meta, META_DEVICE_KEYS)
            .await
            .map_err(internal)?
            .ok_or_else(|| internal("sealed device keys missing"))?;
        let ask = self
            .platform
            .secure_slot_get(&ask_slot(&saved.account_id))
            .await
            .map_err(internal)?
            .ok_or_else(|| ClientError::InvalidState {
                reason: "Account Secret Key missing from the secure slot".to_owned(),
            })?;
        let ask: [u8; 32] = ask
            .expose()
            .try_into()
            .map_err(|_| internal("bad ASK slot"))?;
        Ok(Some((saved, sealed, ask)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn saved_round_trip() {
        let s = Saved {
            account_id: [1; 16],
            device_id: [2; 16],
            personal_vault_id: [3; 16],
            server_id: [4; 32],
            genesis_hash: [5; 32],
            head_seq: 7,
            head_hash: [6; 32],
            urls: vec!["http://127.0.0.1:8787".to_owned()],
        };
        assert_eq!(Saved::decode(&s.encode()), Some(s));
    }

    /// The last-sync time survives a restart: a second `Storage` over the
    /// same store reads it back; a malformed value reads as none.
    #[tokio::test]
    async fn last_sync_survives_restart() {
        let store: Arc<dyn Store> = Arc::new(pr_store::MemoryStore::new());
        let open = || Storage {
            store: store.clone(),
            platform: Arc::new(crate::platform::FixedPlatform::new(1_000, 1)),
        };
        assert_eq!(open().load_last_sync().await.unwrap(), None);
        open().save_last_sync(1_234_567).await.unwrap();
        assert_eq!(open().load_last_sync().await.unwrap(), Some(1_234_567));
        store
            .commit(vec![StoreOp::Put {
                table: Table::Meta,
                key: META_LAST_SYNC.to_vec(),
                value: vec![1, 2, 3],
            }])
            .await
            .unwrap();
        assert_eq!(open().load_last_sync().await.unwrap(), None);
    }
}
