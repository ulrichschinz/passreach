// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The verified account chain (`spec/protocol.md` §5).
//!
//! [`ChainState`] is the state after a run of entries that verified: the
//! devices with their status, the current identity key, the account epoch,
//! an open rotation, the anchored envelope hashes and the hash of every
//! entry. It is only ever built by verification ([`ChainState::verify_full`])
//! and grown by verification ([`ChainState::extend`],
//! [`ChainState::verify_page`]); both return a new state and leave the old
//! one untouched when anything fails, so a client never keeps a half-checked
//! chain (ADR 0661).

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec::Vec;

use pr_crypto::{SignatureLabel, h, labels};
use pr_format::{
    BootstrapResponse, ChainEntry, ChainHead, ChainPayload, DeviceCert, Hash32, Id16, KemPub,
    SigPub, SignedChainEntry, VaultHeads,
};

use crate::error::{ChainError, ChainRule};
use crate::sig::SignatureCheck;

/// The suite this implementation speaks (`spec/protocol.md` §1.3).
pub const SUITE: u64 = pr_crypto::SUITE_ID;

/// At most 10 000 entries in a chain (`spec/protocol.md` §2.4).
pub const MAX_CHAIN_ENTRIES: usize = 10_000;

/// The signature label of every chain entry.
const LABEL: SignatureLabel = labels::CHAIN;

/// How a device entered the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeviceOrigin {
    /// The first device, in the genesis entry.
    Genesis,
    /// Paired by another device (`device_add`).
    Paired,
    /// Enrolled with the emergency kit or the recovery code
    /// (`device_add_recovery`, signed by the identity key only).
    Recovery,
}

/// Whether a device may still sign, and if not, from where on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeviceStatus {
    /// Signs chain entries and commits.
    Active,
    /// Revoked by `device_revoke` at `seq`. Its commits count only up to
    /// `vault_heads` (`spec/protocol.md` §5.2).
    Revoked {
        /// `seq` of the `device_revoke` entry.
        seq: u64,
        /// The vault heads recorded in that entry.
        vault_heads: VaultHeads,
    },
    /// Left off `remaining` by the `rotation_begin` at `seq`
    /// (`spec/protocol.md` §5.3 rule 1). Its commits count only up to
    /// `vault_heads`.
    Excluded {
        /// `seq` of the `rotation_begin` entry.
        seq: u64,
        /// The epoch that rotation started.
        epoch: u32,
        /// The vault heads recorded in that entry.
        vault_heads: VaultHeads,
    },
}

/// One device of the chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceRecord {
    /// Its certificate as added: id, `DK_sig_pub`, `DK_kem_pub`, name,
    /// platform. The name here is the one confirmed when the device joined;
    /// for display use [`DeviceRecord::name`].
    pub cert: DeviceCert,
    /// The current display name: that of the latest `device_rename`, else
    /// the certificate's (SCR-10).
    pub name: String,
    /// `seq` of the entry that added it.
    pub added_seq: u64,
    /// How it was added.
    pub origin: DeviceOrigin,
    /// Its status at the head of the verified chain.
    pub status: DeviceStatus,
}

impl DeviceRecord {
    /// Whether it may sign at the head.
    #[must_use]
    pub fn is_active(&self) -> bool {
        self.status == DeviceStatus::Active
    }

    /// The vault heads up to which its commits count, if it was revoked or
    /// excluded (`None` while active).
    #[must_use]
    pub fn cutoff(&self) -> Option<&VaultHeads> {
        match &self.status {
            DeviceStatus::Active => None,
            DeviceStatus::Revoked { vault_heads, .. }
            | DeviceStatus::Excluded { vault_heads, .. } => Some(vault_heads),
        }
    }

    /// `seq` from which it signs nothing any more, if revoked or excluded.
    #[must_use]
    pub fn inactive_from(&self) -> Option<u64> {
        match &self.status {
            DeviceStatus::Active => None,
            DeviceStatus::Revoked { seq, .. } | DeviceStatus::Excluded { seq, .. } => Some(*seq),
        }
    }
}

/// A rotation between its `rotation_begin` and its `rotation_end`. The next
/// rotation may begin before the end; it takes the place of this one (SCR-22).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenRotation {
    /// The new account epoch.
    pub epoch: u32,
    /// The device that signed `rotation_begin` (and `identity_rotate`).
    pub signer: Id16,
    /// `seq` of `rotation_begin`.
    pub begin_seq: u64,
    /// Whether `identity_rotate` followed (always, except at the very end
    /// of a page that is not the head).
    pub rotated: bool,
}

/// Where the server's head stands relative to the verified chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeadStatus {
    /// The verified chain ends at the server's head.
    Current,
    /// The server's head is further on: fetch the next page.
    More,
    /// The server's head is an ancestor of the verified head: the server is
    /// behind (restore from backup, standby; `spec/protocol.md` §6.9).
    Behind {
        /// The server's head `seq`.
        server_seq: u64,
    },
}

/// One verified chain entry as the security log shows it: what happened,
/// when (the entry's informational time), signed by which device and, for
/// device entries, which device it concerns. No secret material.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChainEvent {
    /// `seq` of the entry.
    pub seq: u64,
    /// The entry type as encoded (`device_add`, `device_revoke`, ...).
    pub kind: &'static str,
    /// The entry's time (Unix seconds; informational, set by the signer).
    pub time: u64,
    /// The signing device; `None` for `device_add_recovery`.
    pub signer: Option<Id16>,
    /// The device added, revoked or renamed, for device entries.
    pub subject: Option<Id16>,
}

impl ChainEvent {
    fn of(e: &ChainEntry) -> Self {
        let subject = match &e.payload {
            ChainPayload::Genesis(g) => Some(g.device.device_id),
            ChainPayload::DeviceAdd(c) | ChainPayload::DeviceAddRecovery(c) => Some(c.device_id),
            ChainPayload::DeviceRevoke(r) => Some(r.device_id),
            ChainPayload::DeviceRename(r) => Some(r.device_id),
            _ => None,
        };
        Self {
            seq: e.seq,
            kind: e.payload.type_name(),
            time: e.time,
            signer: e.signer,
            subject,
        }
    }
}

/// The state of a verified account chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    /// Every verified entry as a [`ChainEvent`], indexed by `seq`.
    events: Vec<ChainEvent>,
    account_id: Id16,
    genesis_hash: Hash32,
    account_vault_id: Id16,
    personal_vault_id: Id16,
    /// `(seq of the entry that starts it, vault_root_hash)` of every account
    /// epoch, indexed by epoch (SCR-22).
    epochs: Vec<(u64, Hash32)>,
    /// `H(embedded bytes)` of every entry, indexed by `seq`.
    hashes: Vec<Hash32>,
    ik_sig_pub: Box<SigPub>,
    ik_kem_pub: Box<KemPub>,
    epoch: u32,
    rotation: Option<OpenRotation>,
    devices: BTreeMap<Id16, DeviceRecord>,
    pw_envelope_hash: Hash32,
    key_envelope_hash: Hash32,
    recovery_envelope_hash: Option<Hash32>,
    min_suite: u64,
    last_identity_rotate: Option<u64>,
    first_revoke_since_rotation: Option<u64>,
}

/// Signature `i` of `se` verifies under `public_key`.
fn signed_by(
    se: &SignedChainEntry,
    i: usize,
    public_key: &[u8],
    sig: &impl SignatureCheck,
) -> bool {
    se.signatures
        .get(i)
        .is_some_and(|s| sig.verify(public_key, LABEL, se.hash_input(), &s.0))
}

impl ChainState {
    /// Verify a whole chain from genesis (`spec/protocol.md` §5.5, first
    /// use): the genesis entry and its two signatures, the genesis hash
    /// against `pinned_genesis` (from the kit, the pairing link or the
    /// device's own account creation), then every further entry.
    ///
    /// `entries` may end before the server's head; check the head with
    /// [`ChainState::check_head`] or use [`ChainState::verify_page`].
    ///
    /// # Errors
    /// The first [`ChainError`] found.
    pub fn verify_full(
        entries: &[SignedChainEntry],
        pinned_genesis: &Hash32,
        sig: &impl SignatureCheck,
    ) -> Result<Self, ChainError> {
        let (first, rest) = entries
            .split_first()
            .ok_or(ChainError::new(ChainRule::NotGenesis, 0))?;
        let mut st = Self::from_genesis(first, pinned_genesis, sig)?;
        st.apply_all(rest, sig, false)?;
        Ok(st)
    }

    /// The state after the genesis entry alone.
    fn from_genesis(
        se: &SignedChainEntry,
        pinned_genesis: &Hash32,
        sig: &impl SignatureCheck,
    ) -> Result<Self, ChainError> {
        let e = se.entry();
        let ChainPayload::Genesis(g) = &e.payload else {
            return Err(ChainError::new(ChainRule::NotGenesis, e.seq));
        };
        // pr-format guarantees seq 0, a zero prev_hash and signer = the
        // first device; checked again because a SignedChainEntry can also
        // be built in memory.
        if e.seq != 0
            || e.prev_hash != [0; 32]
            || e.signer != Some(g.device.device_id)
            || g.account_vault_id == g.personal_vault_id
        {
            return Err(ChainError::new(ChainRule::NotGenesis, e.seq));
        }
        if se.signatures.len() != 2
            || !signed_by(se, 0, &g.ik_sig_pub, sig)
            || !signed_by(se, 1, &g.device.sig_pub, sig)
        {
            return Err(ChainError::new(ChainRule::Signature, 0));
        }
        let hash = h(se.hash_input());
        if hash != *pinned_genesis {
            return Err(ChainError::new(ChainRule::GenesisMismatch, 0));
        }
        let mut devices = BTreeMap::new();
        devices.insert(
            g.device.device_id,
            DeviceRecord {
                cert: g.device.clone(),
                name: g.device.name.clone(),
                added_seq: 0,
                origin: DeviceOrigin::Genesis,
                status: DeviceStatus::Active,
            },
        );
        Ok(Self {
            events: alloc::vec![ChainEvent::of(e)],
            account_id: e.account_id,
            genesis_hash: hash,
            account_vault_id: g.account_vault_id,
            personal_vault_id: g.personal_vault_id,
            epochs: alloc::vec![(0, g.vault_root_hash)],
            hashes: alloc::vec![hash],
            ik_sig_pub: Box::new(g.ik_sig_pub),
            ik_kem_pub: Box::new(g.ik_kem_pub),
            epoch: 0,
            rotation: None,
            devices,
            pw_envelope_hash: g.pw_envelope_hash,
            key_envelope_hash: g.key_envelope_hash,
            recovery_envelope_hash: None,
            min_suite: 0,
            last_identity_rotate: None,
            first_revoke_since_rotation: None,
        })
    }

    /// Verify entries that follow the verified head (`spec/protocol.md`
    /// §5.5, "afterwards only new entries") and return the grown state.
    ///
    /// Entries at a `seq` this state already holds may lead the batch and
    /// are accepted only with the same hash (else [`ChainRule::Fork`]);
    /// after the first new entry, `seq` must be consecutive
    /// ([`ChainRule::PageLinked`]). The first new entry must
    /// link to the verified head ([`ChainRule::Fork`] if it does not,
    /// [`ChainRule::Gap`] if its `seq` jumps).
    ///
    /// # Errors
    /// The first [`ChainError`] found; `self` is unchanged.
    pub fn extend(
        &self,
        entries: &[SignedChainEntry],
        sig: &impl SignatureCheck,
    ) -> Result<Self, ChainError> {
        let mut st = self.clone();
        st.apply_all(entries, sig, true)?;
        Ok(st)
    }

    /// [`ChainState::extend`] with one page and the server's head
    /// (`ChainListResponse`): verifies the entries, then the head.
    ///
    /// # Errors
    /// As [`ChainState::extend`] and [`ChainState::check_head`];
    /// [`ChainRule::HeadHash`] if the head names the last delivered entry
    /// with another hash.
    pub fn verify_page(
        &self,
        entries: &[SignedChainEntry],
        head: &ChainHead,
        sig: &impl SignatureCheck,
    ) -> Result<(Self, HeadStatus), ChainError> {
        let st = self.extend(entries, sig)?;
        let progressed = st.head_seq() > self.head_seq();
        let status = st.head_after_page(entries, progressed, head.seq, Some(&head.entry_hash))?;
        Ok((st, status))
    }

    /// [`ChainState::verify_full`] on a first page that starts at genesis,
    /// then the server's head (`ChainListResponse` with `after` unset).
    ///
    /// # Errors
    /// As [`ChainState::verify_full`] and [`ChainState::verify_page`].
    pub fn verify_full_page(
        entries: &[SignedChainEntry],
        head: &ChainHead,
        pinned_genesis: &Hash32,
        sig: &impl SignatureCheck,
    ) -> Result<(Self, HeadStatus), ChainError> {
        let st = Self::verify_full(entries, pinned_genesis, sig)?;
        let status = st.head_after_page(entries, true, head.seq, Some(&head.entry_hash))?;
        Ok((st, status))
    }

    /// Verify the chain page of a `BootstrapResponse` from genesis (kit
    /// login and recovery login on a new device, `spec/protocol.md` §9.2):
    /// the page must start at genesis.
    ///
    /// # Errors
    /// As [`ChainState::verify_full`]; [`ChainRule::Gap`] if the page is
    /// empty although the head lies beyond it.
    pub fn verify_bootstrap(
        resp: &BootstrapResponse,
        pinned_genesis: &Hash32,
        sig: &impl SignatureCheck,
    ) -> Result<(Self, HeadStatus), ChainError> {
        let st = Self::verify_full(&resp.chain, pinned_genesis, sig)?;
        let status = st.head_after_page(&resp.chain, true, resp.head_seq, None)?;
        Ok((st, status))
    }

    /// The head check after a page: see [`HeadStatus`].
    fn head_after_page(
        &self,
        entries: &[SignedChainEntry],
        progressed: bool,
        head_seq: u64,
        head_hash: Option<&Hash32>,
    ) -> Result<HeadStatus, ChainError> {
        let ours = self.head_seq();
        let last = entries.last().map(|e| e.entry().seq);
        if head_seq > ours {
            // A page that delivers nothing new while the head is further on
            // withholds entries (and a client asking again would loop).
            return if progressed {
                Ok(HeadStatus::More)
            } else {
                Err(ChainError::new(ChainRule::Gap, head_seq))
            };
        }
        if last.is_some_and(|l| l > head_seq) {
            return Err(ChainError::new(ChainRule::HeadHash, head_seq));
        }
        if let Some(want) = head_hash
            && self.entry_hash(head_seq) != Some(want)
        {
            let rule = if last == Some(head_seq) {
                ChainRule::HeadHash
            } else {
                ChainRule::Fork
            };
            return Err(ChainError::new(rule, head_seq));
        }
        if head_seq < ours {
            return Ok(HeadStatus::Behind {
                server_seq: head_seq,
            });
        }
        if self.rotation.is_some_and(|r| !r.rotated) {
            return Err(ChainError::new(ChainRule::RotationOrder, head_seq));
        }
        Ok(HeadStatus::Current)
    }

    /// Compare the server's head with the verified chain without new
    /// entries.
    ///
    /// # Errors
    /// [`ChainRule::Fork`] if the head names a `seq` this state holds with
    /// another hash; [`ChainRule::RotationOrder`] if the head is an unpaired
    /// `rotation_begin`.
    pub fn check_head(&self, head: &ChainHead) -> Result<HeadStatus, ChainError> {
        if head.seq > self.head_seq() {
            return Ok(HeadStatus::More);
        }
        self.head_after_page(&[], false, head.seq, Some(&head.entry_hash))
    }

    /// Require that the verified chain reaches at least `min` (the head the
    /// device remembers, or the chain head of a pairing payload,
    /// `spec/protocol.md` §5.5 and §9.1 step 5).
    ///
    /// # Errors
    /// [`ChainRule::Rollback`] if the chain ends before `min.seq`;
    /// [`ChainRule::Fork`] if the entry at `min.seq` has another hash.
    pub fn require_at_least(&self, min: &ChainHead) -> Result<(), ChainError> {
        match self.entry_hash(min.seq) {
            None => Err(ChainError::new(ChainRule::Rollback, min.seq)),
            Some(h) if *h != min.entry_hash => Err(ChainError::new(ChainRule::Fork, min.seq)),
            Some(_) => Ok(()),
        }
    }

    fn apply_all(
        &mut self,
        entries: &[SignedChainEntry],
        sig: &impl SignatureCheck,
        first_links_to_state: bool,
    ) -> Result<(), ChainError> {
        // Whether the previous entry came from `entries` (a broken link is
        // then a broken page) or from the verified state (a fork).
        let mut prev_in_page = !first_links_to_state;
        // Entries the state already holds may only lead a batch that
        // continues a verified state (a page that overlaps the remembered
        // head); after the first new entry `seq` must be consecutive.
        let mut overlap_allowed = first_links_to_state;
        for se in entries {
            let e = se.entry();
            let next = self.hashes.len() as u64;
            if e.account_id != self.account_id {
                return Err(ChainError::new(ChainRule::AccountMismatch, e.seq));
            }
            if e.seq < next {
                if !overlap_allowed {
                    return Err(ChainError::new(ChainRule::PageLinked, e.seq));
                }
                if self.entry_hash(e.seq) != Some(&h(se.hash_input())) {
                    return Err(ChainError::new(ChainRule::Fork, e.seq));
                }
                prev_in_page = false;
                continue;
            }
            overlap_allowed = false;
            if e.seq > next {
                return Err(ChainError::new(ChainRule::Gap, e.seq));
            }
            if Some(&e.prev_hash) != self.hashes.last() {
                let rule = if prev_in_page {
                    ChainRule::PageLinked
                } else {
                    ChainRule::Fork
                };
                return Err(ChainError::new(rule, e.seq));
            }
            if self.hashes.len() >= MAX_CHAIN_ENTRIES {
                return Err(ChainError::new(ChainRule::TooLong, e.seq));
            }
            self.apply_entry(se, sig)?;
            self.hashes.push(h(se.hash_input()));
            self.events.push(ChainEvent::of(e));
            prev_in_page = true;
        }
        Ok(())
    }

    /// The signer and type rules of one entry that links to the head
    /// (`spec/protocol.md` §5.3).
    fn apply_entry(
        &mut self,
        se: &SignedChainEntry,
        sig: &impl SignatureCheck,
    ) -> Result<(), ChainError> {
        let e = se.entry();
        let seq = e.seq;
        let fail = |rule| Err(ChainError::new(rule, seq));
        // pr-format decodes exactly this many; an entry built in memory may
        // carry others, and none may be ignored.
        if se.signatures.len() != e.payload.signature_count() {
            return fail(ChainRule::Signature);
        }
        // Who signs (rules 1 and 2).
        match (&e.payload, e.signer) {
            (ChainPayload::Genesis(_), _) => return fail(ChainRule::Fork),
            (ChainPayload::DeviceAddRecovery(_), _) => {
                if !signed_by(se, 0, &self.ik_sig_pub[..], sig) {
                    return fail(ChainRule::CurrentIk);
                }
            }
            (_, signer) => {
                let Some(d) = signer
                    .and_then(|s| self.devices.get(&s))
                    .filter(|d| d.is_active())
                else {
                    return fail(ChainRule::SignerValid);
                };
                if !signed_by(se, 0, &d.cert.sig_pub, sig) {
                    return fail(ChainRule::Signature);
                }
            }
        }
        // rotation_begin and identity_rotate are one atomic step (rule 5).
        if self.rotation.is_some_and(|r| !r.rotated)
            && !matches!(e.payload, ChainPayload::IdentityRotate(_))
        {
            return fail(ChainRule::RotationOrder);
        }
        match &e.payload {
            ChainPayload::Genesis(_) => return fail(ChainRule::Fork),
            ChainPayload::DeviceAdd(cert) | ChainPayload::DeviceAddRecovery(cert) => {
                if self.devices.contains_key(&cert.device_id) {
                    return fail(ChainRule::DeviceUnique);
                }
                let origin = if matches!(e.payload, ChainPayload::DeviceAdd(_)) {
                    DeviceOrigin::Paired
                } else {
                    DeviceOrigin::Recovery
                };
                self.devices.insert(
                    cert.device_id,
                    DeviceRecord {
                        cert: (**cert).clone(),
                        name: cert.name.clone(),
                        added_seq: seq,
                        origin,
                        status: DeviceStatus::Active,
                    },
                );
            }
            ChainPayload::DeviceRevoke(p) => {
                let Some(d) = self.devices.get_mut(&p.device_id).filter(|d| d.is_active()) else {
                    return fail(ChainRule::RevokeTarget);
                };
                d.status = DeviceStatus::Revoked {
                    seq,
                    vault_heads: p.vault_heads.clone(),
                };
                self.first_revoke_since_rotation.get_or_insert(seq);
            }
            // The signer is active (checked above) and renames itself only.
            ChainPayload::DeviceRename(p) => {
                if e.signer != Some(p.device_id) {
                    return fail(ChainRule::RenameSelf);
                }
                if let Some(d) = self.devices.get_mut(&p.device_id) {
                    d.name.clone_from(&p.name);
                }
            }
            ChainPayload::PwEnvelopeHash(p) => self.pw_envelope_hash = p.pw_envelope_hash,
            ChainPayload::SecurityState(p) => {
                if p.min_suite > SUITE {
                    return fail(ChainRule::MinSuite);
                }
                self.min_suite = p.min_suite;
            }
            ChainPayload::IdentityRotate(p) => {
                let Some(r) = self
                    .rotation
                    .as_mut()
                    .filter(|r| !r.rotated && r.epoch == p.epoch && Some(r.signer) == e.signer)
                else {
                    return fail(ChainRule::RotationOrder);
                };
                if !signed_by(se, 1, &self.ik_sig_pub[..], sig) {
                    return fail(ChainRule::CurrentIk);
                }
                if !signed_by(se, 2, &p.ik_sig_pub, sig) {
                    return fail(ChainRule::Signature);
                }
                r.rotated = true;
                *self.ik_sig_pub = p.ik_sig_pub;
                *self.ik_kem_pub = p.ik_kem_pub;
                self.pw_envelope_hash = p.pw_envelope_hash;
                self.key_envelope_hash = p.key_envelope_hash;
                // rotation_begin made sure that the epochs have no gap.
                self.epoch = p.epoch;
                self.epochs.push((seq, p.vault_root_hash));
                // A rotation invalidates the recovery code (§4.4).
                self.recovery_envelope_hash = None;
                self.last_identity_rotate = Some(seq);
                self.first_revoke_since_rotation = None;
            }
            ChainPayload::RecoverySet(p) => {
                self.recovery_envelope_hash = Some(p.recovery_envelope_hash);
            }
            ChainPayload::RecoveryRevoke => self.recovery_envelope_hash = None,
            ChainPayload::RotationBegin(p) => {
                let signer = e.signer.unwrap_or_default();
                // An open rotation with its identity_rotate is replaced
                // (SCR-22); one without was refused above.
                if Some(p.epoch) != self.epoch.checked_add(1)
                    || !p.remaining.iter().all(|d| self.is_active(d))
                    || !p.remaining.contains(&signer)
                {
                    return fail(ChainRule::RotationOrder);
                }
                for (id, d) in &mut self.devices {
                    if d.is_active() && !p.remaining.contains(id) {
                        d.status = DeviceStatus::Excluded {
                            seq,
                            epoch: p.epoch,
                            vault_heads: p.vault_heads.clone(),
                        };
                    }
                }
                self.rotation = Some(OpenRotation {
                    epoch: p.epoch,
                    signer,
                    begin_seq: seq,
                    rotated: false,
                });
            }
            ChainPayload::RotationEnd(p) => {
                if !self
                    .rotation
                    .is_some_and(|r| r.rotated && r.epoch == p.epoch)
                {
                    return fail(ChainRule::RotationOrder);
                }
                self.rotation = None;
            }
        }
        Ok(())
    }

    // ------------------------------------------------------- accessors --

    /// The account.
    #[must_use]
    pub fn account_id(&self) -> &Id16 {
        &self.account_id
    }

    /// The Genesis hash, the account's anchor.
    #[must_use]
    pub fn genesis_hash(&self) -> &Hash32 {
        &self.genesis_hash
    }

    /// The account vault named in the genesis entry.
    #[must_use]
    pub fn account_vault_id(&self) -> &Id16 {
        &self.account_vault_id
    }

    /// The personal vault named in the genesis entry (SCR-22).
    #[must_use]
    pub fn personal_vault_id(&self) -> &Id16 {
        &self.personal_vault_id
    }

    /// The commitment to the vault root of `epoch` (SCR-22); `None` for an
    /// epoch this chain has not reached.
    #[must_use]
    pub fn vault_root_hash(&self, epoch: u32) -> Option<&Hash32> {
        self.epochs.get(epoch as usize).map(|(_, h)| h)
    }

    /// The account epoch after the entry at `seq`.
    #[must_use]
    pub fn epoch_at(&self, seq: u64) -> u32 {
        let begun = self.epochs.partition_point(|(s, _)| *s <= seq);
        u32::try_from(begun.saturating_sub(1)).unwrap_or(u32::MAX)
    }

    /// Every epoch with the `seq` of the entry it began with.
    pub fn epoch_starts(&self) -> impl Iterator<Item = (u64, u32)> {
        self.epochs.iter().map(|(seq, _)| *seq).zip(0..)
    }

    /// The device that started `epoch`: the first device, or the signer of
    /// its `identity_rotate`.
    #[must_use]
    pub fn epoch_signer(&self, epoch: u32) -> Option<Id16> {
        let (seq, _) = self.epochs.get(epoch as usize)?;
        self.events.get(usize::try_from(*seq).ok()?)?.signer
    }

    /// `seq` of the last verified entry.
    #[must_use]
    pub fn head_seq(&self) -> u64 {
        (self.hashes.len() as u64).saturating_sub(1)
    }

    /// `(seq, hash)` of the last verified entry, to remember between runs.
    #[must_use]
    pub fn head(&self) -> ChainHead {
        ChainHead {
            seq: self.head_seq(),
            entry_hash: self.hashes.last().copied().unwrap_or_default(),
        }
    }

    /// `H(embedded bytes)` of the entry at `seq`, if verified.
    #[must_use]
    pub fn entry_hash(&self, seq: u64) -> Option<&Hash32> {
        usize::try_from(seq).ok().and_then(|i| self.hashes.get(i))
    }

    /// Every verified entry, oldest first, as the security log shows it.
    #[must_use]
    pub fn events(&self) -> &[ChainEvent] {
        &self.events
    }

    /// Number of verified entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.hashes.len()
    }

    /// Always `false`: a state holds at least the genesis entry.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.hashes.is_empty()
    }

    /// The account epoch: that of the latest `identity_rotate`, 0 before.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.epoch
    }

    /// The rotation between `rotation_begin` and `rotation_end`, if any.
    #[must_use]
    pub fn rotation(&self) -> Option<&OpenRotation> {
        self.rotation.as_ref()
    }

    /// `seq` of the latest `identity_rotate`.
    #[must_use]
    pub fn last_identity_rotate(&self) -> Option<u64> {
        self.last_identity_rotate
    }

    /// `seq` of the first `device_revoke` since the latest rotation (a
    /// "revoke only", `spec/protocol.md` §5.6).
    #[must_use]
    pub fn first_revoke_since_rotation(&self) -> Option<u64> {
        self.first_revoke_since_rotation
    }

    /// Every device ever added, by id.
    pub fn devices(&self) -> impl Iterator<Item = &DeviceRecord> {
        self.devices.values()
    }

    /// One device.
    #[must_use]
    pub fn device(&self, id: &Id16) -> Option<&DeviceRecord> {
        self.devices.get(id)
    }

    /// Whether `id` is in the chain and active at the head.
    #[must_use]
    pub fn is_active(&self, id: &Id16) -> bool {
        self.devices.get(id).is_some_and(DeviceRecord::is_active)
    }

    /// The ids of the active devices, sorted.
    #[must_use]
    pub fn active_devices(&self) -> Vec<Id16> {
        self.devices
            .values()
            .filter(|d| d.is_active())
            .map(|d| d.cert.device_id)
            .collect()
    }

    /// The current `IK_sig_pub` (genesis or latest `identity_rotate`).
    #[must_use]
    pub fn ik_sig_pub(&self) -> &SigPub {
        &self.ik_sig_pub
    }

    /// The current `IK_kem_pub`.
    #[must_use]
    pub fn ik_kem_pub(&self) -> &KemPub {
        &self.ik_kem_pub
    }

    /// `H(enc(PwEnvelope))` of the latest entry that names one (genesis,
    /// `pw_envelope_hash`, `identity_rotate`).
    #[must_use]
    pub fn pw_envelope_hash(&self) -> &Hash32 {
        &self.pw_envelope_hash
    }

    /// `H(enc(KeyEnvelope))` of genesis or the latest `identity_rotate`.
    #[must_use]
    pub fn key_envelope_hash(&self) -> &Hash32 {
        &self.key_envelope_hash
    }

    /// `H(enc(RecoveryEnvelope))` of the latest `recovery_set`, if it is
    /// valid at the head (after the latest `identity_rotate`, not revoked).
    #[must_use]
    pub fn recovery_envelope_hash(&self) -> Option<&Hash32> {
        self.recovery_envelope_hash.as_ref()
    }

    /// The signed minimum suite (`security_state`), 0 if never set.
    #[must_use]
    pub fn min_suite(&self) -> u64 {
        self.min_suite
    }

    /// The next entry after the head, unsigned: `seq` and `prev_hash` are
    /// filled in.
    #[must_use]
    pub fn next_entry(&self, payload: ChainPayload, signer: Option<Id16>, time: u64) -> ChainEntry {
        let head = self.head();
        ChainEntry {
            account_id: self.account_id,
            seq: head.seq.saturating_add(1),
            prev_hash: head.entry_hash,
            payload,
            time,
            signer,
        }
    }
}
