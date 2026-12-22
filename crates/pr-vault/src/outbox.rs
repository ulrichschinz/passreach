// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What a client keeps on disk of a vault's unsent changes (ADR 0720): one
//! [`OutboxEntry`] per changed item, and the one commit that was handed to
//! the network without a verified answer yet ([`InFlight`]).
//!
//! Both encode to a versioned plaintext that holds item content in clear.
//! The client seals it before it reaches a store.

use alloc::boxed::Box;
use alloc::vec::Vec;

use pr_format::{CommitPushRequest, CommitsResponse, Hash32, Id16, ItemBody, VaultHead, Wire};
use zeroize::Zeroizing;

use crate::record::RecordContent;
use crate::state::commit_hash;

/// Version of the encodings in this module.
const VERSION: u8 = 1;
const KIND_CHANGE: u8 = 1;
const KIND_IN_FLIGHT: u8 = 2;

const TOMBSTONE: u8 = 0;
const ITEM: u8 = 1;
const NONE: u8 = 2;

/// Earlier contents of a change that are remembered by hash.
pub(crate) const MAX_LINEAGE: usize = 32;

/// The hash under which a change remembers an earlier content of itself.
/// Never leaves the sealed entry.
pub(crate) fn content_hash(c: &RecordContent) -> Option<Hash32> {
    match c {
        RecordContent::Tombstone => Some([0; 32]),
        RecordContent::Item(b) => {
            let bytes = Zeroizing::new(b.encode().ok()?);
            Some(pr_crypto::h(&bytes))
        }
    }
}

/// One unsent local change of one item, with everything a restart or
/// another process needs to merge it as if it had never left memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxEntry {
    /// The item.
    pub item_id: Id16,
    /// The revision the change is based on; `None` for a new item.
    pub base_revision: Option<u64>,
    /// The content of that revision, if this device could open it.
    pub base: Option<RecordContent>,
    /// The new content.
    pub content: RecordContent,
    /// Re-encryption for a key rotation: the epoch to reach.
    pub reseal_to: Option<u32>,
    /// The vault head the base was read at: a replica that has not reached
    /// it yet cannot judge the change and leaves it alone.
    pub seen: Option<u64>,
    /// Hashes of earlier contents of this change, oldest first. If this
    /// device's own upload of one of them turns up, the change continues it
    /// instead of conflicting with it.
    pub lineage: Vec<Hash32>,
}

/// The commit of this device that was given to the network and whose fate is
/// not verified. At most one per vault exists; it is sent again unchanged
/// until a commit with its counter is known.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InFlight {
    pub(crate) request: CommitPushRequest,
    pub(crate) head: VaultHead,
    /// What each record of the commit holds: `(item, revision, content)`.
    /// Kept in clear (inside the seal) because the vault key of the
    /// commit's epoch may be gone when the answer is known.
    pub(crate) sent: Vec<(Id16, u64, RecordContent)>,
}

impl InFlight {
    /// The upload as it was first sent.
    #[must_use]
    pub const fn request(&self) -> &CommitPushRequest {
        &self.request
    }

    /// Counter and hash of the commit.
    #[must_use]
    pub const fn head(&self) -> &VaultHead {
        &self.head
    }

    /// The vault epoch the commit was sealed under.
    #[must_use]
    pub fn epoch(&self) -> u32 {
        self.request.commit.content.value().epoch
    }

    /// The commit as a one-commit page, as a pull would deliver it.
    #[must_use]
    pub fn page(&self) -> CommitsResponse {
        CommitsResponse {
            commits: alloc::vec![self.request.commit.clone()],
            records: self.request.records.clone(),
            head: self.head.clone(),
        }
    }

    pub(crate) fn covers(&self, item_id: &Id16) -> bool {
        self.sent.iter().any(|(id, _, _)| id == item_id)
    }

    /// The plaintext to seal. `None` if a part does not encode.
    #[must_use]
    pub fn encode(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut w = Writer::new(KIND_IN_FLIGHT);
        w.block(&self.request.encode().ok()?)?;
        w.u32(u32::try_from(self.sent.len()).ok()?);
        for (id, revision, content) in &self.sent {
            w.raw(id);
            w.raw(&revision.to_be_bytes());
            w.content(Some(content))?;
        }
        Some(w.0)
    }

    /// Reads [`InFlight::encode`]'s bytes; `None` if they are not that.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, KIND_IN_FLIGHT)?;
        let request = CommitPushRequest::decode(r.block()?).ok()?;
        let n = r.u32()?;
        let mut sent = Vec::new();
        for _ in 0..n {
            sent.push((r.array()?, r.u64()?, r.content()??));
        }
        r.end()?;
        let head = VaultHead {
            counter: request.commit.content.value().counter,
            commit_hash: commit_hash(&request.commit),
        };
        Some(Self {
            request,
            head,
            sent,
        })
    }
}

impl OutboxEntry {
    /// The plaintext to seal. `None` if a part does not encode.
    #[must_use]
    pub fn encode(&self) -> Option<Zeroizing<Vec<u8>>> {
        let mut w = Writer::new(KIND_CHANGE);
        w.raw(&self.item_id);
        w.option(self.base_revision.map(u64::to_be_bytes));
        w.content(self.base.as_ref())?;
        w.content(Some(&self.content))?;
        w.option(self.reseal_to.map(u32::to_be_bytes));
        w.option(self.seen.map(u64::to_be_bytes));
        w.u32(u32::try_from(self.lineage.len()).ok()?);
        for h in &self.lineage {
            w.raw(h);
        }
        Some(w.0)
    }

    /// Reads [`OutboxEntry::encode`]'s bytes; `None` if they are not that.
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader::new(bytes, KIND_CHANGE)?;
        let entry = Self {
            item_id: r.array()?,
            base_revision: r.option()?.map(u64::from_be_bytes),
            base: r.content()?,
            content: r.content()??,
            reseal_to: r.option()?.map(u32::from_be_bytes),
            seen: r.option()?.map(u64::from_be_bytes),
            lineage: {
                let n = r.u32()?;
                let mut v = Vec::new();
                for _ in 0..n {
                    v.push(r.array()?);
                }
                v
            },
        };
        r.end()?;
        Some(entry)
    }
}

struct Writer(Zeroizing<Vec<u8>>);

impl Writer {
    fn new(kind: u8) -> Self {
        Self(Zeroizing::new(alloc::vec![VERSION, kind]))
    }

    /// Appends without leaving a copy behind when the buffer has to grow.
    fn raw(&mut self, b: &[u8]) {
        if self.0.capacity() - self.0.len() < b.len() {
            let mut bigger = Vec::with_capacity((self.0.len() + b.len()) * 2);
            bigger.extend_from_slice(&self.0);
            self.0 = Zeroizing::new(bigger);
        }
        self.0.extend_from_slice(b);
    }

    fn u32(&mut self, n: u32) {
        self.raw(&n.to_be_bytes());
    }

    fn block(&mut self, b: &[u8]) -> Option<()> {
        self.u32(u32::try_from(b.len()).ok()?);
        self.raw(b);
        Some(())
    }

    fn option<const N: usize>(&mut self, v: Option<[u8; N]>) {
        match v {
            Some(b) => {
                self.raw(&[1]);
                self.raw(&b);
            }
            None => self.raw(&[0]),
        }
    }

    fn content(&mut self, c: Option<&RecordContent>) -> Option<()> {
        match c {
            None => self.raw(&[NONE]),
            Some(RecordContent::Tombstone) => self.raw(&[TOMBSTONE]),
            Some(RecordContent::Item(b)) => {
                self.raw(&[ITEM]);
                self.block(&Zeroizing::new(b.encode().ok()?))?;
            }
        }
        Some(())
    }
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8], kind: u8) -> Option<Self> {
        let mut r = Self(bytes);
        (r.array()? == [VERSION, kind]).then_some(r)
    }

    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n)?;
        self.0 = tail;
        Some(head)
    }

    fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }

    fn u32(&mut self) -> Option<u32> {
        self.array().map(u32::from_be_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.array().map(u64::from_be_bytes)
    }

    fn block(&mut self) -> Option<&'a [u8]> {
        let n = usize::try_from(self.u32()?).ok()?;
        self.take(n)
    }

    /// Outer `None`: malformed; inner: the value itself.
    fn option<const N: usize>(&mut self) -> Option<Option<[u8; N]>> {
        match self.array()? {
            [0] => Some(None),
            [1] => Some(Some(self.array()?)),
            _ => None,
        }
    }

    /// Outer `None`: malformed; inner: the value itself.
    fn content(&mut self) -> Option<Option<RecordContent>> {
        Some(match self.array()? {
            [TOMBSTONE] => Some(RecordContent::Tombstone),
            [ITEM] => Some(RecordContent::Item(Box::new(
                ItemBody::decode(self.block()?).ok()?,
            ))),
            [NONE] => None,
            _ => return None,
        })
    }

    /// Only zero padding may follow.
    fn end(&self) -> Option<()> {
        self.0.iter().all(|b| *b == 0).then_some(())
    }
}
