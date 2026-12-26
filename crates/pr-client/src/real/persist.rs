// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What the real client keeps on the device (`spec/protocol.md` §11.1,
//! sprint cut): the account metadata and pinned chain head in `meta`, the
//! device keys as `LocalSealed` under `HKDF(URK, "passreach/v1/device-keys")`,
//! and the ASK in the platform's secure slot (§4.5). The vaults (verified
//! commit pages, unsent changes) are in the module `outbox` (ADR 0720).

use std::sync::Arc;

use pr_account::{ChainState, DeviceKeys, Urk};
use pr_crypto::{KemPrivateKey, SigningKey, SymmetricKey};
use pr_format::{
    BootstrapResponse, Hash32, Id16, LocalPurpose, LocalSealed, LocalSealedHeader, PwEnvelope,
    RekeyRequest, Sealed, Secret, StoredGrant, Wire,
};
use pr_store::{Guard, Store, StoreOp, Table};

use super::chainstate::KitMark;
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
    pub server_id: [u8; 32],
    pub genesis_hash: [u8; 32],
    pub head_seq: u64,
    pub head_hash: [u8; 32],
    pub urls: Vec<String>,
}

const META_ACCOUNT: &[u8] = b"account";
const META_DEVICE_KEYS: &[u8] = b"device-keys";
/// `key-set/‖epoch`: a [`KeySet`] of a new epoch, while the switch of the
/// ASK in the secure slot is under way ([`Storage::switch_keys`]).
const META_KEY_SET: &[u8] = b"key-set/";
/// Rounds of losing against another process before giving up.
const MAX_ROUNDS: usize = 5;
/// The vault roots of all epochs ([`super::keys`], `local_seal`, ADR 0800).
/// Written with the chain and the key set of a new epoch, never deleted.
pub(super) const META_VAULT_ROOTS: &[u8] = b"vault-roots";
/// This device's own grant for the newest rotation of the stored chain,
/// written with that chain: a server that came back from a backup may have
/// lost it (ADR 0803). Sealed to this device by the one that rotated.
const META_GRANT: &[u8] = b"rekey-grant";
const META_BOOT: &[u8] = b"boot/";
/// A random id that changes when the device joins another branch of the
/// account (`spec/protocol.md` §6.9, ADR 0777). Nothing until then.
const META_BRANCH: &[u8] = b"branch";
/// Time (Unix seconds, u64 big-endian) of the last successful sync; not
/// secret, kept next to the pinned chain head so it survives restarts.
const META_LAST_SYNC: &[u8] = b"last-sync";
/// The newest password envelope of the epoch this device's keys are sealed
/// in, with that epoch (R-02, ADR 0726): lets a device that was locked during
/// a key rotation open its device keys and accept its grant. Written with the
/// device keys and moved on with the stored chain, in the same transaction.
/// Not secret (sealed under the password and the ASK), and never trusted
/// beyond that.
const META_LOCAL_PW_ENV: &[u8] = b"local-pw-envelope";
/// The [`KeySet`] of the last password envelope that counts here: the one
/// this device was set up with, made itself, or opened with a password typed
/// here. Another device of the account can put one in its place that the
/// user's password does not open, alone or with new keys; until someone opens
/// that one here, this set still opens the device (ADR 0805, 0808). The ASK
/// that belongs to it is in a slot of its own ([`known_slot`]).
const META_KNOWN_KEYS: &[u8] = b"known-keys";
/// The newest URK this device has taken over with a password envelope nobody
/// has opened here yet, and its epoch, under the device keys: the set above
/// opens an older one (ADR 0808). Gone once that envelope was opened.
pub(super) const META_HELD_URK: &[u8] = b"held-urk";
/// `rekey-pending/‖H(request)`: the write-ahead record of a key rotation
/// ([`PendingRekey`], ADR 0121). One per request, never overwritten (ADR
/// 0803).
const META_REKEY_PENDING: &[u8] = b"rekey-pending/";
/// The epoch whose keys the user wants replaced, because somebody else may
/// know the master password (ADR 0830). Done once the chain has a newer one.
const META_NEW_KEYS_DUE: &[u8] = b"new-keys-due";
/// For what this device has set the server's emergency-kit verifier
/// ([`super::chainstate::kit_mark`]), as far as it knows still in place (ADR
/// 0818, 0836). Older versions wrote the first half only, which counts for
/// nothing any more.
const META_K_AUTH_SET: &[u8] = b"k-auth-set";
/// Present once this device has refused a chain that continues its own,
/// because the others had gone on without its commits (ADR 0838). Gone when
/// it joins them, when the user decides for its line, or when a sync has found
/// it on the server's line. Every refusal writes a new random value: a process
/// whose sync began before it does not remove it then.
const META_GIVEN_UP: &[u8] = b"given-up";
const VERSION: u8 = 1;
/// The row `account`. 1 was the format before SCR-22, whose accounts nothing
/// can use any more (ADR 0804).
const ACCOUNT_VERSION: u8 = 2;

/// A write-ahead record as it is stored. What is outside the sealed part
/// tells from the chain alone what became of the request.
pub(super) struct PendingRekey {
    key: Vec<u8>,
    /// The entry the request continues.
    base_seq: u64,
    /// `H(embedded content)` of its two entries.
    begin: Hash32,
    rotate: Hash32,
    /// `LocalSealed`, purpose `rekey-pending`, under the URK before.
    pub sealed: Vec<u8>,
}

impl PendingRekey {
    pub fn new(request: &RekeyRequest, sealed: Vec<u8>) -> ClientResult<Self> {
        let bytes = zeroize::Zeroizing::new(request.encode().map_err(internal)?);
        let begin = &request.rotation_begin;
        Ok(Self {
            key: [META_REKEY_PENDING, &pr_crypto::h(&bytes)].concat(),
            base_seq: begin.entry().seq.saturating_sub(1),
            begin: pr_crypto::h(begin.hash_input()),
            rotate: pr_crypto::h(request.identity_rotate.hash_input()),
            sealed,
        })
    }

    fn row(&self) -> StoreOp {
        let seq = self.base_seq.to_be_bytes();
        StoreOp::Put {
            table: Table::Meta,
            key: self.key.clone(),
            value: [
                &[VERSION][..],
                &seq,
                &self.begin,
                &self.rotate,
                &self.sealed,
            ]
            .concat(),
        }
    }

    fn from_row(key: Vec<u8>, value: &[u8]) -> Option<Self> {
        let (seq, rest) = value.strip_prefix(&[VERSION])?.split_first_chunk::<8>()?;
        let (begin, rest) = rest.split_first_chunk::<32>()?;
        let (rotate, sealed) = rest.split_first_chunk::<32>()?;
        Some(Self {
            key,
            base_seq: u64::from_be_bytes(*seq),
            begin: *begin,
            rotate: *rotate,
            sealed: sealed.to_vec(),
        })
    }

    fn at(&self, chain: &ChainState, offset: u64) -> Option<Hash32> {
        let seq = self.base_seq.checked_add(offset)?;
        chain.entry_hash(seq).copied()
    }

    /// The epoch the request began, if `chain` has it.
    pub fn epoch_in(&self, chain: &ChainState) -> Option<u32> {
        (self.at(chain, 2) == Some(self.rotate))
            .then(|| chain.epoch_at(self.base_seq.saturating_add(2)))
    }

    /// Nothing can need the record any more: its rotation is finished or
    /// replaced, or another entry follows the one the request continues.
    fn settled(&self, chain: &ChainState) -> bool {
        match self.epoch_in(chain) {
            Some(epoch) => chain.epoch() > epoch || chain.rotation().is_none(),
            None => self.at(chain, 1).is_some_and(|h| h != self.begin),
        }
    }
}

/// The entry that began `chain`'s epoch; `None` in epoch 0.
fn epoch_entry(chain: &ChainState) -> Option<Hash32> {
    chain.entry_hash(chain.last_identity_rotate()?).copied()
}

/// What turns one ASK and the master password into this device's keys.
#[derive(Clone)]
pub(super) struct KeySet {
    pub epoch: u32,
    /// The password envelope: opens the URK.
    pub envelope: PwEnvelope,
    /// The device keys, sealed under that URK.
    pub device: Vec<u8>,
}

impl KeySet {
    fn row(&self) -> ClientResult<StoreOp> {
        let envelope = self.envelope.encode().map_err(internal)?;
        let len = u32::try_from(envelope.len()).map_err(internal)?;
        Ok(StoreOp::Put {
            table: Table::Meta,
            key: [META_KEY_SET, &self.epoch.to_be_bytes()].concat(),
            value: [&[VERSION][..], &len.to_be_bytes(), &envelope, &self.device].concat(),
        })
    }

    /// The writes that make this the set that counts here.
    fn known_ops(&self) -> ClientResult<[StoreOp; 2]> {
        let StoreOp::Put { value, .. } = self.row()? else {
            return Err(internal("a key set is a row"));
        };
        Ok([
            StoreOp::Put {
                table: Table::Meta,
                key: META_KNOWN_KEYS.to_vec(),
                value: [&self.epoch.to_be_bytes()[..], &value].concat(),
            },
            StoreOp::Delete {
                table: Table::Meta,
                key: META_HELD_URK.to_vec(),
            },
        ])
    }

    fn from_row(key: &[u8], value: &[u8]) -> Option<Self> {
        Self::of(key.strip_prefix(META_KEY_SET)?, value)
    }

    fn of(epoch: &[u8], value: &[u8]) -> Option<Self> {
        let epoch = epoch.try_into().ok()?;
        let (len, rest) = value.strip_prefix(&[VERSION])?.split_first_chunk::<4>()?;
        let len = usize::try_from(u32::from_be_bytes(*len)).ok()?;
        let (envelope, device) = rest.split_at_checked(len)?;
        Some(Self {
            epoch: u32::from_be_bytes(epoch),
            envelope: PwEnvelope::decode(envelope).ok()?,
            device: device.to_vec(),
        })
    }
}

impl Saved {
    fn encode(&self) -> Vec<u8> {
        let mut out = vec![ACCOUNT_VERSION];
        out.extend_from_slice(&self.account_id);
        out.extend_from_slice(&self.device_id);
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
        if take(&mut b, 1)? != [ACCOUNT_VERSION] {
            return None;
        }
        let account_id = take(&mut b, 16)?.try_into().ok()?;
        let device_id = take(&mut b, 16)?.try_into().ok()?;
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

/// The slot of the ASK that belongs to the set that counts here
/// ([`META_KNOWN_KEYS`]). Always written before that row: whoever writes it
/// has just opened or made the envelope of the new set, so the old one is not
/// needed any more.
fn known_slot(account_id: &Id16) -> String {
    format!("passreach-known-ask-{}", pr_sync::hex(account_id))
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

/// The password envelope current at the end of bootstrap pages, with its
/// account epoch.
fn envelope_at(pages: &[Vec<u8>]) -> Option<(u32, PwEnvelope)> {
    let last = BootstrapResponse::decode(pages.last()?).ok()?;
    Some((last.key_envelope.epoch, last.pw_envelope))
}

/// The local password envelope after the stored chain moved on from `old`
/// to `new`, if it changes. `kept` is the stored one. While the device's
/// keys are sealed in an older epoch than the new chain's, the last
/// envelope of that older epoch stays: no other one opens them.
fn next_local_envelope(
    kept: Option<(u32, PwEnvelope)>,
    old: Option<(u32, PwEnvelope)>,
    new: (u32, PwEnvelope),
) -> Option<(u32, PwEnvelope)> {
    // A store of an older version may not have one: its chain then tells.
    let own = kept.as_ref().or(old.as_ref())?.0;
    if new.0 == own {
        return Some(new);
    }
    let kept_version = kept.map_or(0, |k| k.1.envelope_version);
    old.filter(|o| o.0 == own && o.1.envelope_version > kept_version)
}

fn local_envelope_op((epoch, env): (u32, PwEnvelope)) -> ClientResult<StoreOp> {
    let mut value = epoch.to_be_bytes().to_vec();
    value.extend_from_slice(&env.encode().map_err(internal)?);
    Ok(StoreOp::Put {
        table: Table::Meta,
        key: META_LOCAL_PW_ENV.to_vec(),
        value,
    })
}

impl Storage {
    /// Writes everything of a newly set-up device, with the bootstrap pages
    /// of its chain and the password envelope that opens the device keys.
    /// `AccountExists` if the store has a device already.
    pub async fn save_new(
        &self,
        saved: &Saved,
        sealed_device: Vec<u8>,
        ask: &[u8; 32],
        boot: &[Vec<u8>],
    ) -> ClientResult<()> {
        let mut ops = vec![
            StoreOp::Put {
                table: Table::Meta,
                key: META_DEVICE_KEYS.to_vec(),
                value: sealed_device.clone(),
            },
            StoreOp::Put {
                table: Table::Meta,
                key: META_ACCOUNT.to_vec(),
                value: saved.encode(),
            },
        ];
        if !boot.is_empty() {
            ops.extend(self.boot_ops(boot).await?);
        }
        if let Some((epoch, envelope)) = envelope_at(boot) {
            let set = KeySet {
                epoch,
                envelope: envelope.clone(),
                device: sealed_device,
            };
            ops.extend(set.known_ops()?);
            ops.push(local_envelope_op((epoch, envelope))?);
        }
        self.save_first(&saved.account_id, ask, ask, ops).await
    }

    /// Stores a device where there is none: the ASK and the one of the set
    /// that counts (`known`), then `ops` in one
    /// transaction, which is refused if another process has set a device up
    /// meanwhile. An existing one is never replaced: its keys are the only
    /// ones that open its unsent changes (ADR 0727).
    pub async fn save_first(
        &self,
        account_id: &Id16,
        ask: &[u8; 32],
        known: &[u8; 32],
        ops: Vec<StoreOp>,
    ) -> ClientResult<()> {
        if self.has_device().await? {
            return Err(ClientError::AccountExists);
        }
        self.put_ask(&ask_slot(account_id), ask).await?;
        self.put_ask(&known_slot(account_id), known).await?;
        if self.commit_meta(META_ACCOUNT, None, ops).await? {
            Ok(())
        } else {
            Err(ClientError::AccountExists)
        }
    }

    /// Whether a device was set up in this store, readable or not.
    pub async fn has_device(&self) -> ClientResult<bool> {
        Ok(
            self.meta(META_ACCOUNT).await?.is_some()
                || self.meta(META_DEVICE_KEYS).await?.is_some(),
        )
    }

    /// Replaces the keys of a set-up device after a rotation (ADR 0722).
    /// Store and secure slot cannot change in one step, so the new key set
    /// goes next to the old one first: until the slot holds the new ASK the
    /// old set opens, from then on the new one. A set stays until a switch
    /// has completed, so every ASK the slot may hold has its set, however
    /// many switches in a row were cut off. The chain `boot` that names the
    /// new epoch is on disk with the new set already (ADR 0725); the local
    /// envelope of the old epoch stays with the old keys. Empty `boot`: a
    /// cut-off switch is finished, the stored chain stays. `more` goes with
    /// the new chain and the new set in one transaction.
    ///
    /// `known`: this device has made the envelope of the set. Otherwise the
    /// set that counted before still does ([`META_KNOWN_KEYS`]).
    pub async fn switch_keys(
        &self,
        saved: &Saved,
        set: &KeySet,
        ask: &[u8; 32],
        boot: &[Vec<u8>],
        more: Vec<StoreOp>,
        known: bool,
    ) -> ClientResult<()> {
        for _ in 0..MAX_ROUNDS {
            let current = self.meta(META_DEVICE_KEYS).await?;
            let account = self.meta(META_ACCOUNT).await?;
            let mut ops = Vec::new();
            if !boot.is_empty() {
                ops = self.chain_ops(account.as_deref(), saved, boot).await?;
            }
            ops.push(set.row()?);
            if !known && let Some(before) = self.count_current(&saved.account_id).await? {
                ops.extend(before);
            }
            ops.extend(more.iter().cloned());
            if !self.commit_meta(META_ACCOUNT, account, ops).await? {
                continue;
            }
            self.put_ask(&ask_slot(&saved.account_id), ask).await?;
            let mut ops = vec![
                StoreOp::Put {
                    table: Table::Meta,
                    key: META_DEVICE_KEYS.to_vec(),
                    value: set.device.clone(),
                },
                local_envelope_op((set.epoch, set.envelope.clone()))?,
            ];
            if known {
                self.put_ask(&known_slot(&saved.account_id), ask).await?;
                ops.extend(set.known_ops()?);
            }
            ops.extend(self.drop_key_sets().await?);
            // Another process that switched meanwhile may have removed the
            // set the slot needs now: then once more from the start.
            if self.commit_meta(META_DEVICE_KEYS, current, ops).await? {
                return Ok(());
            }
        }
        Err(internal("the local store is busy"))
    }

    /// A store from before [`META_KNOWN_KEYS`]: the current set is the one
    /// that counts. `None`: the row is there.
    async fn count_current(&self, account_id: &Id16) -> ClientResult<Option<[StoreOp; 2]>> {
        if self.meta(META_KNOWN_KEYS).await?.is_some() {
            return Ok(None);
        }
        let slot = self.platform.secure_slot_get(&ask_slot(account_id)).await;
        let ask = slot.map_err(internal)?;
        let ask = ask.and_then(|s| Some(zeroize::Zeroizing::new(s.expose().try_into().ok()?)));
        let (Some(ask), Some(set)) = (ask, self.key_sets().await?.into_iter().next()) else {
            return Ok(None);
        };
        self.put_ask(&known_slot(account_id), &ask).await?;
        set.known_ops().map(Some)
    }

    async fn put_ask(&self, slot: &str, ask: &[u8; 32]) -> ClientResult<()> {
        let value = crate::SecretBytes::from(ask.to_vec());
        let put = self.platform.secure_slot_put(slot, value).await;
        put.map_err(internal)
    }

    async fn meta(&self, key: &[u8]) -> ClientResult<Option<Vec<u8>>> {
        self.store.get(Table::Meta, key).await.map_err(internal)
    }

    /// Writes `ops` if the row `key` of `meta` still holds `value`.
    async fn commit_meta(
        &self,
        key: &[u8],
        value: Option<Vec<u8>>,
        ops: Vec<StoreOp>,
    ) -> ClientResult<bool> {
        let guard = Guard {
            table: Table::Meta,
            key: key.to_vec(),
            value,
        };
        self.store.commit_if(guard, ops).await.map_err(internal)
    }

    async fn drop_key_sets(&self) -> ClientResult<impl Iterator<Item = StoreOp>> {
        let rows = self.store.scan(Table::Meta, META_KEY_SET).await;
        Ok(rows
            .map_err(internal)?
            .into_iter()
            .map(|(key, _)| StoreOp::Delete {
                table: Table::Meta,
                key,
            }))
    }

    /// Every key set on the disk: the current one, then those of switches
    /// that were cut off. The one that fits the ASK in the slot opens.
    pub async fn key_sets(&self) -> ClientResult<Vec<KeySet>> {
        let mut sets = Vec::new();
        let device = self.store.get(Table::Meta, META_DEVICE_KEYS).await;
        if let (Some((epoch, envelope)), Some(device)) =
            (self.load_local_envelope().await?, device.map_err(internal)?)
        {
            sets.push(KeySet {
                epoch,
                envelope,
                device,
            });
        }
        sets.extend(self.cut_off_sets().await?);
        Ok(sets)
    }

    async fn cut_off_sets(&self) -> ClientResult<Vec<KeySet>> {
        let rows = self.store.scan(Table::Meta, META_KEY_SET).await;
        Ok(rows
            .map_err(internal)?
            .iter()
            .filter_map(|(k, v)| KeySet::from_row(k, v))
            .collect())
    }

    /// Notes for what the kit login's verifier was set; `None`: it has to be
    /// set again.
    pub async fn note_k_auth(&self, mark: Option<&KitMark>) -> ClientResult<()> {
        let key = META_K_AUTH_SET.to_vec();
        let table = Table::Meta;
        let op = match mark {
            Some(mark) => StoreOp::Put {
                table,
                key,
                value: mark.to_vec(),
            },
            None => StoreOp::Delete { table, key },
        };
        self.store.commit(vec![op]).await.map_err(internal)
    }

    /// Whether the kit login's verifier was set for exactly this.
    pub async fn k_auth_noted(&self, mark: &KitMark) -> ClientResult<bool> {
        let noted = self.store.get(Table::Meta, META_K_AUTH_SET).await;
        Ok(noted.map_err(internal)?.as_deref() == Some(&mark[..]))
    }

    /// Notes that the others went on without what this device has, unless
    /// another process has left `branch`, on which that was judged.
    pub async fn note_given_up(&self, branch: Option<Vec<u8>>) -> ClientResult<()> {
        let mut value = vec![VERSION; 17];
        pr_crypto::random_bytes(&mut value[1..]).map_err(internal)?;
        let (table, key) = (Table::Meta, META_GIVEN_UP.to_vec());
        let op = StoreOp::Put { table, key, value };
        // Refused: the device is on another branch, and nothing is to note.
        self.commit_meta(META_BRANCH, branch, vec![op])
            .await
            .map(drop)
    }

    /// The note of [`Self::note_given_up`], for [`Self::clear_given_up`].
    pub async fn given_up(&self) -> ClientResult<Option<Vec<u8>>> {
        self.meta(META_GIVEN_UP).await
    }

    /// Removes the note, unless there is a newer one than `note`.
    pub async fn clear_given_up(&self, note: Vec<u8>) -> ClientResult<()> {
        let (table, key) = (Table::Meta, META_GIVEN_UP.to_vec());
        let op = StoreOp::Delete { table, key };
        self.commit_meta(META_GIVEN_UP, Some(note), vec![op])
            .await
            .map(drop)
    }

    /// Notes (or, with `None`, clears) that the keys of `epoch` are to be
    /// replaced.
    pub async fn set_new_keys_due(&self, epoch: Option<u32>) -> ClientResult<()> {
        let key = META_NEW_KEYS_DUE.to_vec();
        let table = Table::Meta;
        let op = match epoch {
            Some(epoch) => StoreOp::Put {
                table,
                key,
                value: epoch.to_be_bytes().to_vec(),
            },
            None => StoreOp::Delete { table, key },
        };
        self.store.commit(vec![op]).await.map_err(internal)
    }

    /// The epoch of [`Self::set_new_keys_due`].
    pub async fn new_keys_due(&self) -> ClientResult<Option<u32>> {
        let row = self.meta(META_NEW_KEYS_DUE).await?;
        Ok(row.and_then(|b| b.try_into().ok()).map(u32::from_be_bytes))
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

    /// From now on `set` counts here: this device has opened its envelope with
    /// `ask` and a password typed here, or made it. Nothing happens if another
    /// process has switched to another ASK meanwhile.
    pub async fn save_known(
        &self,
        account_id: &Id16,
        ask: &[u8; 32],
        set: &KeySet,
    ) -> ClientResult<()> {
        let slot = self.platform.secure_slot_get(&ask_slot(account_id)).await;
        if slot.map_err(internal)?.is_none_or(|s| s.expose() != ask) {
            return Ok(());
        }
        self.put_ask(&known_slot(account_id), ask).await?;
        let mut ops = vec![local_envelope_op((set.epoch, set.envelope.clone()))?];
        ops.extend(set.known_ops()?);
        // Only next to the device keys that fit: if they are others by now,
        // the next unlock does this.
        let device = Some(set.device.clone());
        self.commit_meta(META_DEVICE_KEYS, device, ops).await?;
        Ok(())
    }

    /// The set that counts here ([`META_KNOWN_KEYS`]).
    pub async fn known_set(&self) -> ClientResult<Option<KeySet>> {
        let row = self.meta(META_KNOWN_KEYS).await?;
        Ok(row.and_then(|b| {
            let (epoch, value) = b.split_at_checked(4)?;
            KeySet::of(epoch, value)
        }))
    }

    /// The ASK of [`Self::known_set`].
    pub async fn known_ask(&self, account_id: &Id16) -> ClientResult<Option<[u8; 32]>> {
        let slot = self.platform.secure_slot_get(&known_slot(account_id)).await;
        let slot = slot.map_err(internal)?;
        Ok(slot.and_then(|s| s.expose().try_into().ok()))
    }

    /// The stored local password envelope and its epoch, if any.
    pub async fn load_local_envelope(&self) -> ClientResult<Option<(u32, PwEnvelope)>> {
        let v = self.meta(META_LOCAL_PW_ENV).await?;
        Ok(v.and_then(|b| {
            let (e, rest) = b.split_first_chunk::<4>()?;
            Some((u32::from_be_bytes(*e), PwEnvelope::decode(rest).ok()?))
        }))
    }

    /// Stores the write-ahead record of a request, next to those of others.
    pub async fn put_rekey_pending(&self, pending: &PendingRekey) -> ClientResult<()> {
        self.store
            .commit(vec![pending.row()])
            .await
            .map_err(internal)
    }

    /// Every write-ahead record on the disk.
    pub async fn load_rekey_pending(&self) -> ClientResult<Vec<PendingRekey>> {
        let rows = self.store.scan(Table::Meta, META_REKEY_PENDING).await;
        Ok(rows
            .map_err(internal)?
            .into_iter()
            .filter_map(|(k, v)| PendingRekey::from_row(k, &v))
            .collect())
    }

    /// Deletes the write-ahead records whose outcome `chain` tells. Only for
    /// a device that holds the keys of its epoch (ADR 0803).
    pub async fn drop_settled(&self, chain: &ChainState) -> ClientResult<()> {
        let rows = self.load_rekey_pending().await?;
        let gone = rows.into_iter().filter(|p| p.settled(chain));
        let ops: Vec<_> = gone
            .map(|p| StoreOp::Delete {
                table: Table::Meta,
                key: p.key,
            })
            .collect();
        if ops.is_empty() {
            return Ok(());
        }
        self.store.commit(ops).await.map_err(internal)
    }

    /// The write that keeps `grant`, for the epoch of `chain`.
    pub fn grant_op(chain: &ChainState, grant: &StoredGrant) -> ClientResult<Option<StoreOp>> {
        let Some(entry) = epoch_entry(chain).filter(|_| grant.epoch == chain.epoch()) else {
            return Ok(None);
        };
        let grant = grant.encode().map_err(internal)?;
        Ok(Some(StoreOp::Put {
            table: Table::Meta,
            key: META_GRANT.to_vec(),
            value: [&[VERSION][..], &entry, &grant].concat(),
        }))
    }

    /// The kept grant, if it is one for the epoch of `chain`.
    pub async fn load_grant(&self, chain: &ChainState) -> ClientResult<Option<StoredGrant>> {
        let row = self.meta(META_GRANT).await?;
        Ok(row.and_then(|b| {
            let (entry, grant) = b.strip_prefix(&[VERSION])?.split_first_chunk::<32>()?;
            (Some(*entry) == epoch_entry(chain)).then(|| StoredGrant::decode(grant).ok())?
        }))
    }

    /// The newest epoch whose keys this device has taken over.
    pub async fn held_epoch(&self) -> ClientResult<u32> {
        let sets = self.key_sets().await?;
        Ok(sets.iter().map(|s| s.epoch).max().unwrap_or(0))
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

    /// Replaces the stored chain: the metadata with the pinned head and the
    /// bootstrap pages that reach it, in one transaction (ADR 0726), so the
    /// pin never runs ahead of what an offline start can verify. The local
    /// password envelope moves on with it ([`next_local_envelope`]). If
    /// another process has stored a longer chain, that one stays (ADR 0721).
    /// `more` is written with it.
    pub async fn save_chain(
        &self,
        saved: &Saved,
        pages: &[Vec<u8>],
        more: Vec<StoreOp>,
    ) -> ClientResult<()> {
        for _ in 0..MAX_ROUNDS {
            let account = self.meta(META_ACCOUNT).await?;
            let mut ops = self.chain_ops(account.as_deref(), saved, pages).await?;
            if !ops.is_empty() {
                ops.extend(more.iter().cloned());
            }
            if self.commit_meta(META_ACCOUNT, account, ops).await? {
                return Ok(());
            }
        }
        Err(internal("the local store is busy"))
    }

    /// The head position of the stored chain.
    pub async fn stored_seq(&self) -> ClientResult<Option<u64>> {
        let account = self.meta(META_ACCOUNT).await?;
        Ok(account.and_then(|b| Saved::decode(&b)).map(|s| s.head_seq))
    }

    /// The writes that put another branch of the chain, named `branch`, in
    /// the place of the stored one, however long that is
    /// (`spec/protocol.md` §6.9 "Deliberate re-anchoring").
    pub async fn replace_chain_ops(
        &self,
        saved: &Saved,
        pages: &[Vec<u8>],
        branch: &[u8],
    ) -> ClientResult<Vec<StoreOp>> {
        let mut ops = self.chain_ops(None, saved, pages).await?;
        ops.push(StoreOp::Put {
            table: Table::Meta,
            key: META_BRANCH.to_vec(),
            value: branch.to_vec(),
        });
        ops.push(StoreOp::Delete {
            table: Table::Meta,
            key: META_GIVEN_UP.to_vec(),
        });
        Ok(ops)
    }

    /// The branch the stored chain and vaults belong to.
    pub async fn branch(&self) -> ClientResult<Option<Vec<u8>>> {
        self.meta(META_BRANCH).await
    }

    /// The writes of [`Self::save_chain`]; `account` is the stored metadata.
    async fn chain_ops(
        &self,
        account: Option<&[u8]>,
        saved: &Saved,
        pages: &[Vec<u8>],
    ) -> ClientResult<Vec<StoreOp>> {
        let stored = account.and_then(Saved::decode);
        if stored.is_some_and(|s| s.head_seq > saved.head_seq) {
            return Ok(Vec::new());
        }
        let old = envelope_at(&self.load_boot().await?);
        let mut ops = self.boot_ops(pages).await?;
        if let Some(new) = envelope_at(pages) {
            // The key sets of cut-off switches move on like the current one.
            for mut set in self.cut_off_sets().await? {
                let kept = Some((set.epoch, set.envelope.clone()));
                if let Some((_, env)) = next_local_envelope(kept, old.clone(), new.clone()) {
                    set.envelope = env;
                    ops.push(set.row()?);
                }
            }
            if let Some(env) = next_local_envelope(self.load_local_envelope().await?, old, new) {
                ops.push(local_envelope_op(env)?);
            }
        }
        ops.push(StoreOp::Put {
            table: Table::Meta,
            key: META_ACCOUNT.to_vec(),
            value: saved.encode(),
        });
        Ok(ops)
    }

    /// Replaces the stored bootstrap pages (ADR 0680 step 4): the
    /// `BootstrapResponse` pages as received, verified again from the pinned
    /// Genesis hash on every offline `load`.
    async fn boot_ops(&self, pages: &[Vec<u8>]) -> ClientResult<Vec<StoreOp>> {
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
        Ok(ops)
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
        if meta.first() == Some(&VERSION) {
            return Err(ClientError::AccountFormatOld);
        }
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
            server_id: [4; 32],
            genesis_hash: [5; 32],
            head_seq: 7,
            head_hash: [6; 32],
            urls: vec!["http://127.0.0.1:8787".to_owned()],
        };
        assert_eq!(Saved::decode(&s.encode()), Some(s));
    }

    /// ADR 0804: a store of an older test version is told apart from a
    /// damaged one, and stays as it is.
    #[tokio::test]
    async fn an_account_of_the_old_format_is_refused_untouched() {
        let store: Arc<dyn Store> = Arc::new(pr_store::MemoryStore::new());
        let mut old = vec![1];
        old.extend_from_slice(&[7; 153]);
        let ops = [(META_ACCOUNT, old), (META_DEVICE_KEYS, vec![1, 2])].map(|(key, value)| {
            StoreOp::Put {
                table: Table::Meta,
                key: key.to_vec(),
                value,
            }
        });
        store.commit(ops.to_vec()).await.unwrap();
        let before = store.scan(Table::Meta, &[]).await.unwrap();
        let client = super::super::RealClient::with_storage(
            Arc::new(pr_sync::native::HyperHttp::new()),
            store.clone(),
            Arc::new(crate::platform::FixedPlatform::new(1_000, 1)),
        );
        let r = client.load().await;
        assert_eq!(r.err(), Some(ClientError::AccountFormatOld));
        assert!(client.require_unused().await.is_err());
        assert_eq!(store.scan(Table::Meta, &[]).await.unwrap(), before);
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

    /// ADR 0726: the local password envelope is always the newest one of the
    /// epoch the device keys are sealed in.
    #[test]
    fn the_local_envelope_stays_in_the_epoch_of_the_device_keys() {
        let env = |epoch: u32, version: u64| {
            let e = PwEnvelope {
                account_id: [1; 16],
                kdf: pr_format::KdfParams {
                    m_kib: 262_144,
                    t: 3,
                },
                salt: [0; 32],
                created_at: 0,
                envelope_version: version,
                sealed_urk: Sealed {
                    commit: [0; 32],
                    nonce: [0; 24],
                    ct: vec![0; 48],
                },
            };
            (epoch, e)
        };
        let next = |kept: Option<(u32, u64)>, old: Option<(u32, u64)>, new: (u32, u64)| {
            let f = |x: (u32, u64)| env(x.0, x.1);
            next_local_envelope(kept.map(f), old.map(f), f(new))
                .map(|e| (e.0, e.1.envelope_version))
        };
        // A new password in the same epoch replaces the envelope.
        assert_eq!(next(Some((0, 1)), Some((0, 1)), (0, 2)), Some((0, 2)));
        // A rotation does not, whatever chain was stored before.
        assert_eq!(next(Some((0, 2)), Some((0, 2)), (1, 3)), None);
        assert_eq!(next(Some((0, 2)), Some((1, 3)), (1, 4)), None);
        // Stores of older versions: no envelope, or one older than the chain.
        assert_eq!(next(None, Some((0, 2)), (1, 3)), Some((0, 2)));
        assert_eq!(next(Some((0, 1)), Some((0, 2)), (1, 3)), Some((0, 2)));
        assert_eq!(next(None, None, (1, 3)), None);
    }

    /// ADR 0722 and 0726 together: a chain that moves on takes the envelope
    /// of a cut-off key set of its epoch along, and leaves the one of the
    /// older epoch. A chain shorter than the stored one is not written (ADR
    /// 0721).
    #[tokio::test]
    async fn a_stored_chain_moves_every_envelope_of_its_epoch_on() {
        let kdf = pr_crypto::KdfParams::DEFAULT;
        let key = SymmetricKey::generate().unwrap();
        let password = pr_account::DerivedPassword::new([1; 32], &kdf, key);
        let a = pr_account::new_account(pr_account::NewAccountInput {
            device: DeviceKeys::generate().unwrap(),
            device_name: "a".into(),
            platform: "cli".into(),
            password: &password,
            kdf,
            time: 1,
        })
        .unwrap();
        // The pages of a chain in `epoch` whose envelope has `version`.
        let page = |epoch: u32, version: u64| {
            let mut p = BootstrapResponse {
                chain: vec![a.genesis.clone()],
                pw_envelope: a.pw_envelope.clone(),
                key_envelope: a.key_envelope.clone(),
                head_seq: 0,
                recovery_envelope: None,
            };
            p.key_envelope.epoch = epoch;
            p.pw_envelope.envelope_version = version;
            vec![p.encode().unwrap()]
        };
        let env = |version: u64| {
            let mut e = a.pw_envelope.clone();
            e.envelope_version = version;
            e
        };
        let saved = |head_seq: u64| Saved {
            account_id: *a.state.account_id(),
            device_id: [2; 16],
            server_id: [4; 32],
            genesis_hash: [5; 32],
            head_seq,
            head_hash: [6; 32],
            urls: Vec::new(),
        };
        let storage = Storage {
            store: Arc::new(pr_store::MemoryStore::new()),
            platform: Arc::new(crate::platform::FixedPlatform::new(1_000, 1)),
        };
        storage
            .save_new(&saved(0), vec![0], &[7; 32], &page(0, 1))
            .await
            .unwrap();
        let set = KeySet {
            epoch: 1,
            envelope: env(2),
            device: vec![1],
        };
        storage
            .store
            .commit(vec![set.row().unwrap()])
            .await
            .unwrap();
        let versions = async || {
            let sets = storage.key_sets().await.unwrap();
            let of = |s: &KeySet| (s.epoch, s.envelope.envelope_version, s.device.clone());
            sets.iter().map(of).collect::<Vec<_>>()
        };
        storage
            .save_chain(&saved(3), &page(1, 3), Vec::new())
            .await
            .unwrap();
        assert_eq!(versions().await, [(0, 1, vec![0]), (1, 3, vec![1])]);
        storage
            .save_chain(&saved(2), &page(1, 9), Vec::new())
            .await
            .unwrap();
        assert_eq!(versions().await, [(0, 1, vec![0]), (1, 3, vec![1])]);
        assert_eq!(storage.load_boot().await.unwrap(), page(1, 3));
        let (stored, ..) = storage.load().await.unwrap().unwrap();
        assert_eq!(stored.head_seq, 3);
    }

    /// ADR 0803 no. 5: a kept grant counts only next to the rotation it was
    /// stored with, not next to another one of the same epoch.
    #[tokio::test]
    async fn a_kept_grant_belongs_to_one_rotation() {
        let kdf = pr_crypto::KdfParams::DEFAULT;
        let key = SymmetricKey::generate().unwrap();
        let password = pr_account::DerivedPassword::new([1; 32], &kdf, key);
        let a = pr_account::new_account(pr_account::NewAccountInput {
            device: DeviceKeys::generate().unwrap(),
            device_name: "a".into(),
            platform: "cli".into(),
            password: &password,
            kdf,
            time: 1,
        })
        .unwrap();
        let b = DeviceKeys::generate().unwrap();
        let cert = b.cert("b", "cli").unwrap();
        let sig = &pr_account::Composite;
        let (_, chain) =
            pr_account::device_add_recovery(&a.state, &a.identity_sig, cert, 2, sig).unwrap();
        let rotation = || {
            let input = pr_account::RekeyInput {
                state: &chain,
                signer: a.device.signer(),
                current_ik: &a.identity_sig,
                old_ask: &a.ask,
                roots: &a.roots,
                remaining: chain.active_devices(),
                vault_heads: pr_format::VaultHeads::default(),
                password: &password,
                kdf,
                envelope_version: 2,
                time: 3,
            };
            pr_account::prepare_rekey(input, sig).unwrap()
        };
        let (mine, other) = (rotation(), rotation());
        assert_eq!(mine.state.epoch(), other.state.epoch());
        let grant = StoredGrant {
            epoch: mine.epoch,
            sealed: mine.request.grants[0].sealed.clone(),
        };
        let storage = Storage {
            store: Arc::new(pr_store::MemoryStore::new()),
            platform: Arc::new(crate::platform::FixedPlatform::new(1_000, 1)),
        };
        let op = Storage::grant_op(&mine.state, &grant).unwrap().unwrap();
        storage.store.commit(vec![op]).await.unwrap();
        let kept = async |chain| storage.load_grant(chain).await.unwrap().is_some();
        assert!(kept(&mine.state).await);
        assert!(!kept(&other.state).await);
        assert!(!kept(&chain).await);
    }

    /// ADR 0808: the set that counts moves on only if the slot still has the
    /// ASK that opened it and the disk the device keys that fit; another
    /// process may have switched both meanwhile. The held URK goes with it.
    #[tokio::test]
    async fn the_set_that_counts_moves_only_with_its_ask_and_its_keys() {
        let kdf = pr_crypto::KdfParams::DEFAULT;
        let key = SymmetricKey::generate().unwrap();
        let password = pr_account::DerivedPassword::new([1; 32], &kdf, key);
        let a = pr_account::new_account(pr_account::NewAccountInput {
            device: DeviceKeys::generate().unwrap(),
            device_name: "a".into(),
            platform: "cli".into(),
            password: &password,
            kdf,
            time: 1,
        })
        .unwrap();
        let id = *a.state.account_id();
        let storage = Storage {
            store: Arc::new(pr_store::MemoryStore::new()),
            platform: Arc::new(crate::platform::FixedPlatform::new(1_000, 1)),
        };
        let put = |key: &[u8]| StoreOp::Put {
            table: Table::Meta,
            key: key.to_vec(),
            value: vec![7],
        };
        let rows = vec![put(META_DEVICE_KEYS), put(META_HELD_URK)];
        storage.store.commit(rows).await.unwrap();
        storage.put_ask(&ask_slot(&id), &[1; 32]).await.unwrap();
        storage.put_ask(&known_slot(&id), &[9; 32]).await.unwrap();
        let set = |device: u8| KeySet {
            epoch: 1,
            envelope: a.pw_envelope.clone(),
            device: vec![device],
        };
        let now = async || {
            let known = storage.known_set().await.unwrap().is_some();
            let held = storage.meta(META_HELD_URK).await.unwrap().is_some();
            (known, held, storage.known_ask(&id).await.unwrap().unwrap())
        };
        storage.save_known(&id, &[2; 32], &set(7)).await.unwrap();
        assert_eq!(now().await, (false, true, [9; 32]), "another ASK");
        storage.save_known(&id, &[1; 32], &set(8)).await.unwrap();
        let (known, held, _) = now().await;
        assert_eq!((known, held), (false, true), "other device keys");
        storage.save_known(&id, &[1; 32], &set(7)).await.unwrap();
        assert_eq!(now().await, (true, false, [1; 32]));
    }
}
