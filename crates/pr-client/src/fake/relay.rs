// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The fake's stand-in for the server's pairing mailboxes (`08` §7.1).
//!
//! Fakes in one process share these mailboxes, so a fake that starts a
//! pairing ([`crate::Devices::start_pairing`]) and a fake without account
//! that answers with the link ([`crate::Onboarding::pair_as_new_device`])
//! pair with each other like two real devices through a real server.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::Waker;

use crate::fake::data::ItemRecord;
use crate::fake::events::HubHandle;
use crate::platform::splitmix64;
use crate::{
    AccountInfo, ClientError, Device, DeviceId, DevicePlatform, ItemId, PairingId, Settings,
};

/// What the new device puts into the mailbox (`PairingHello`).
#[derive(Clone, Debug)]
pub(crate) struct Hello {
    pub device_id: DeviceId,
    pub name: String,
    pub platform: DevicePlatform,
}

/// What the existing device hands over after both confirmed
/// (`PairingPayload`; here the fake's whole account state).
#[derive(Clone)]
pub(crate) struct Handover {
    pub password: String,
    pub account: AccountInfo,
    pub items: BTreeMap<ItemId, ItemRecord>,
    pub settings: Settings,
    pub devices: Vec<Device>,
    pub account_key: String,
    pub kit_created_at: u64,
}

pub(crate) enum Answer {
    Pending,
    Accepted(Box<Handover>),
    /// The existing device rejected. The real protocol carries no such
    /// message; the new device's wait ends with the mailbox. The fake ends
    /// it at once (ADR 0577).
    Rejected,
}

pub(crate) struct Mailbox {
    pub pairing_id: PairingId,
    pub expires_at: u64,
    pub safety_number: String,
    pub hello: Option<Hello>,
    /// The stored decision on the safety number (`PairingConfirm`,
    /// ADR 0124): `Some(accept)` once one is stored. The fake's MAC is
    /// right by construction, so two decisions are identical exactly when
    /// they agree.
    pub decision: Option<bool>,
    /// What the existing device left for the new device.
    pub answer: Answer,
    pub existing: HubHandle,
    /// The new device waiting for the hand-over.
    pub waker: Option<Waker>,
    /// The existing device waiting for the decision.
    pub existing_waker: Option<Waker>,
}

impl Mailbox {
    /// Wakes both waiting devices.
    pub fn wake_all(&mut self) {
        for w in [self.waker.take(), self.existing_waker.take()]
            .into_iter()
            .flatten()
        {
            w.wake();
        }
    }
}

static MAILBOXES: Mutex<BTreeMap<String, Mailbox>> = Mutex::new(BTreeMap::new());
static COUNTER: AtomicU64 = AtomicU64::new(1);

pub(crate) fn mailboxes() -> MutexGuard<'static, BTreeMap<String, Mailbox>> {
    MAILBOXES.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A pairing secret unique in this process (Base32, 32 characters).
pub(crate) fn new_secret(random: [u8; 20]) -> String {
    let mut state = COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut bytes = random;
    for b in &mut bytes {
        *b ^= splitmix64(&mut state).to_le_bytes()[0];
    }
    base32(&bytes)
}

fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let mut buffer = 0u32;
    let mut bits = 0;
    for &b in bytes {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(ALPHABET[((buffer >> bits) & 31) as usize]));
        }
    }
    if bits > 0 {
        out.push(char::from(ALPHABET[((buffer << (5 - bits)) & 31) as usize]));
    }
    out
}

/// The pairing id derived from the secret (`H("passreach/v1/pairing-id" ‖ ps)`
/// in the real client).
pub(crate) fn pairing_id(secret: &str) -> PairingId {
    let mut out = [0u8; 16];
    let mut h = 0x9A12_u64;
    for b in secret.bytes() {
        h = h.rotate_left(7) ^ u64::from(b);
    }
    for chunk in out.chunks_mut(8) {
        chunk.copy_from_slice(&splitmix64(&mut h).to_le_bytes());
    }
    PairingId::from_bytes(out)
}

/// Six words, as the safety number of `spec/protocol.md` §9.1 step 3.
pub(crate) fn safety_number(secret: &str) -> String {
    const WORDS: &[&str] = &[
        "amber", "birch", "cloud", "dune", "ember", "fern", "grove", "heron", "iris", "juniper",
        "kelp", "linden", "moss", "nettle", "oak", "pebble", "quill", "reed", "sage", "thistle",
        "umber", "vale", "willow", "yarrow",
    ];
    let mut h = 0x5A5_u64;
    for b in secret.bytes() {
        h = h.rotate_left(5) ^ u64::from(b);
    }
    (0..6)
        .map(|_| {
            let i = usize::try_from(splitmix64(&mut h) % WORDS.len() as u64).unwrap_or(0);
            WORDS[i]
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// Stores a decision on the safety number in the mailbox of `secret`
/// (`PUT /v1/pairing/{id}/confirm`, `spec/api.md` §2.3) and wakes the
/// existing device. Errors as the server's: no mailbox or an expired one
/// (`NotFound`/`Expired`: `PairingExpired`), no hello yet (`BadRequest`:
/// `InvalidState`), a different decision already stored (`AlreadySet`:
/// `PairingAlreadyAnswered`); the same decision again is a repeat.
pub(crate) fn decide(secret: &str, accept: bool, now: u64) -> Result<(), ClientError> {
    let mut boxes = mailboxes();
    let m = boxes
        .get_mut(secret)
        .filter(|m| now < m.expires_at)
        .ok_or(ClientError::PairingExpired)?;
    if m.hello.is_none() {
        return Err(ClientError::InvalidState {
            reason: "the decision answers a hello; there is none yet".into(),
        });
    }
    match m.decision {
        Some(stored) if stored != accept => Err(ClientError::PairingAlreadyAnswered),
        Some(_) => Ok(()),
        None => {
            m.decision = Some(accept);
            if let Some(w) = m.existing_waker.take() {
                w.wake();
            }
            Ok(())
        }
    }
}

/// Removes a mailbox and wakes the devices waiting on it (they then fail
/// with `PairingExpired`).
pub(crate) fn drop_mailbox(secret: &str) {
    if let Some(mut m) = mailboxes().remove(secret) {
        m.wake_all();
    }
}

/// The secret (`s=` parameter) of a pairing link.
pub(crate) fn secret_of(link: &str) -> Option<String> {
    let query = link.trim().strip_prefix("passreach:pair?")?;
    query
        .split('&')
        .find_map(|p| p.strip_prefix("s="))
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
}
