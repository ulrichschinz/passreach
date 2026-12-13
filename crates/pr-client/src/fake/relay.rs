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
    AccountInfo, ClientEvent, Device, DeviceId, DevicePlatform, ItemId, PairingId, Settings,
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
    Rejected,
}

pub(crate) struct Mailbox {
    pub pairing_id: PairingId,
    pub expires_at: u64,
    pub safety_number: String,
    pub hello: Option<Hello>,
    /// The new device rejected the safety number.
    pub new_rejected: bool,
    pub answer: Answer,
    pub existing: HubHandle,
    pub waker: Option<Waker>,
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

/// The new device rejected the safety number. Before the existing device
/// confirmed, its confirmation then fails with `PairingMismatch`. After
/// it, the existing device has already handed over URK and ASK to the
/// holder of the hello (`spec/protocol.md` §9.1 step 4): it learns of the
/// rejection ([`ClientEvent::PairingRejected`]) and keeps the device in
/// its list, because removing it would not take the keys back.
pub(crate) fn reject_by_new_device(secret: &str) {
    let mut boxes = mailboxes();
    let Some(m) = boxes.get_mut(secret) else {
        return;
    };
    m.new_rejected = true;
    if matches!(m.answer, Answer::Accepted(_))
        && let Some(hello) = &m.hello
    {
        m.existing.publish(vec![ClientEvent::PairingRejected {
            id: m.pairing_id.clone(),
            device_id: hello.device_id.clone(),
        }]);
        boxes.remove(secret);
    }
}

/// Removes a mailbox and wakes a new device waiting on it (it then fails
/// with `PairingExpired`).
pub(crate) fn drop_mailbox(secret: &str) {
    if let Some(mut m) = mailboxes().remove(secret)
        && let Some(w) = m.waker.take()
    {
        w.wake();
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
