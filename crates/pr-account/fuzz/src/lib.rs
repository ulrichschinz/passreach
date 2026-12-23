// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared parts of the pr-account fuzz targets (ADR 0667): an honest chain
//! with placeholder signatures (two rotations, every entry type), an
//! independent reference model of the chain rules (written from
//! `spec/protocol.md` §5 and `spec/tools/validate.py`, not from
//! `pr-account`), and the edit script the `tamper` target applies.

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "fuzz harness, not shipped: a broken fixture must stop the run"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use pr_account::{
    ChainState, EntrySigner, PlaceholderKey, PlaceholderSignatures, SignatureCheck, sign_entry,
};
use pr_crypto::h;
use pr_format::{
    ChainEntry, ChainPayload, DeviceCert, DeviceRenamePayload, DeviceRevokePayload, Embedded,
    GenesisPayload, Hash32, Id16, IdentityRotatePayload, PwEnvelopeHashPayload, RecoverySetPayload,
    RotationBeginPayload, RotationEndPayload, SecurityStatePayload, SignedChainEntry, VaultHeads,
};

pub const ACCOUNT: Id16 = [0xa1; 16];
pub const SIG: PlaceholderSignatures = PlaceholderSignatures;
const LABEL: pr_crypto::SignatureLabel = pr_crypto::labels::CHAIN;

/// Device `n`'s id; its placeholder key is `[n; 2689]`.
#[must_use]
pub fn device_id(n: u8) -> Id16 {
    [0xd0 + (n % 8); 16]
}

#[must_use]
pub fn cert(n: u8) -> DeviceCert {
    let n = n % 8;
    DeviceCert {
        device_id: device_id(n),
        sig_pub: [n; 2689],
        kem_pub: [n; 1665],
        name: format!("d{n}"),
        platform: "fuzz".into(),
    }
}

/// The placeholder key whose public bytes are `pub_bytes`.
#[must_use]
pub fn key(pub_bytes: &[u8]) -> PlaceholderKey {
    PlaceholderKey::new(pub_bytes)
}

/// The key of a device id as the fixture assigns it.
#[must_use]
pub fn device_key(id: &Id16) -> PlaceholderKey {
    key(&[id[0].wrapping_sub(0xd0); 2689])
}

/// Identity key generation `g`.
#[must_use]
pub fn ik_pub(g: u8) -> [u8; 2689] {
    [100 + (g % 4); 2689]
}

pub struct Fixture {
    pub entries: Vec<SignedChainEntry>,
    pub genesis: Hash32,
    /// `states[i]`: the verified state after entry `i`.
    pub states: Vec<ChainState>,
}

fn sign(e: ChainEntry, keys: &[&[u8]]) -> SignedChainEntry {
    let ks: Vec<PlaceholderKey> = keys.iter().map(|k| key(k)).collect();
    let refs: Vec<&dyn EntrySigner> = ks.iter().map(|k| k as &dyn EntrySigner).collect();
    sign_entry(e, &refs).unwrap()
}

fn begin(epoch: u32, remaining: &[u8]) -> ChainPayload {
    let mut r: Vec<Id16> = remaining.iter().map(|n| device_id(*n)).collect();
    r.sort_unstable();
    ChainPayload::RotationBegin(RotationBeginPayload {
        epoch,
        remaining: r,
        vault_heads: VaultHeads::default(),
    })
}

fn rotate(epoch: u32, g: u8) -> ChainPayload {
    ChainPayload::IdentityRotate(Box::new(IdentityRotatePayload {
        ik_sig_pub: ik_pub(g),
        ik_kem_pub: [100 + g; 1665],
        pw_envelope_hash: [g; 32],
        key_envelope_hash: [g + 1; 32],
        epoch,
        vault_root_hash: [g + 2; 32],
    }))
}

/// The honest chain: genesis (d0, IK 0), pairing, kit enrolment, revoke,
/// password change, recovery set, rotation 1 excluding d3, a device added
/// during it, `rotation_end`, recovery revoke, security state, rotation 2
/// excluding d0, kit enrolment with IK 2, `rotation_end`.
#[must_use]
pub fn fixture() -> &'static Fixture {
    static F: OnceLock<Fixture> = OnceLock::new();
    F.get_or_init(|| {
        let g = sign(
            ChainEntry {
                account_id: ACCOUNT,
                seq: 0,
                prev_hash: [0; 32],
                payload: ChainPayload::Genesis(Box::new(GenesisPayload {
                    ik_sig_pub: ik_pub(0),
                    ik_kem_pub: [100; 1665],
                    device: cert(0),
                    pw_envelope_hash: [1; 32],
                    key_envelope_hash: [2; 32],
                    account_vault_id: [0xb1; 16],
                    personal_vault_id: [0xb2; 16],
                    vault_root_hash: [3; 32],
                })),
                time: 1,
                signer: Some(device_id(0)),
            },
            &[&ik_pub(0), &[0; 2689]],
        );
        let genesis = h(g.hash_input());
        let mut states =
            vec![ChainState::verify_full(std::slice::from_ref(&g), &genesis, &SIG).unwrap()];
        let mut entries = vec![g];
        let steps: Vec<(ChainPayload, Option<u8>, Vec<[u8; 2689]>)> = vec![
            (
                ChainPayload::DeviceAdd(Box::new(cert(1))),
                Some(0),
                vec![[0; 2689]],
            ),
            (
                ChainPayload::DeviceAdd(Box::new(cert(2))),
                Some(1),
                vec![[1; 2689]],
            ),
            (
                ChainPayload::DeviceAddRecovery(Box::new(cert(3))),
                None,
                vec![ik_pub(0)],
            ),
            (
                ChainPayload::DeviceRevoke(DeviceRevokePayload {
                    device_id: device_id(2),
                    vault_heads: VaultHeads::default(),
                }),
                Some(0),
                vec![[0; 2689]],
            ),
            (
                ChainPayload::PwEnvelopeHash(PwEnvelopeHashPayload {
                    pw_envelope_hash: [5; 32],
                }),
                Some(1),
                vec![[1; 2689]],
            ),
            (
                ChainPayload::RecoverySet(RecoverySetPayload {
                    recovery_envelope_hash: [6; 32],
                }),
                Some(1),
                vec![[1; 2689]],
            ),
            (begin(1, &[0, 1]), Some(0), vec![[0; 2689]]),
            (rotate(1, 1), Some(0), vec![[0; 2689], ik_pub(0), ik_pub(1)]),
            (
                ChainPayload::DeviceAdd(Box::new(cert(4))),
                Some(1),
                vec![[1; 2689]],
            ),
            (
                ChainPayload::RotationEnd(RotationEndPayload { epoch: 1 }),
                Some(4),
                vec![[4; 2689]],
            ),
            (ChainPayload::RecoveryRevoke, Some(0), vec![[0; 2689]]),
            (
                ChainPayload::SecurityState(SecurityStatePayload {
                    min_suite: 0,
                    flags: 0,
                }),
                Some(0),
                vec![[0; 2689]],
            ),
            (begin(2, &[1, 4]), Some(1), vec![[1; 2689]]),
            (rotate(2, 2), Some(1), vec![[1; 2689], ik_pub(1), ik_pub(2)]),
            (
                ChainPayload::DeviceAddRecovery(Box::new(cert(5))),
                None,
                vec![ik_pub(2)],
            ),
            (
                ChainPayload::RotationEnd(RotationEndPayload { epoch: 2 }),
                Some(5),
                vec![[5; 2689]],
            ),
        ];
        for (payload, signer, keys) in steps {
            let st = states.last().unwrap();
            let e = st.next_entry(payload, signer.map(device_id), 1);
            let refs: Vec<&[u8]> = keys.iter().map(|k| &k[..]).collect();
            let se = sign(e, &refs);
            states.push(st.extend(std::slice::from_ref(&se), &SIG).unwrap());
            entries.push(se);
        }
        Fixture {
            entries,
            genesis,
            states,
        }
    })
}

// ------------------------------------------------------------- the model --

/// The reference model: does `entries` verify as a whole chain from the
/// pinned genesis hash? Written independently of `pr-account`, after
/// `spec/tools/validate.py` `rule_chain_history` and `rule_chain_page`, plus
/// the client rules of `protocol.md` §5.5 (genesis pin, minimum suite) and
/// the exact signature count of `10-account.cddl`.
#[must_use]
pub fn model_accepts(entries: &[SignedChainEntry], pinned: &Hash32) -> bool {
    let by = |se: &SignedChainEntry, i: usize, pk: &[u8]| {
        se.signatures
            .get(i)
            .is_some_and(|s| SIG.verify(pk, LABEL, se.hash_input(), &s.0))
    };
    let Some(first) = entries.first() else {
        return false;
    };
    let g = first.entry();
    let ChainPayload::Genesis(gp) = &g.payload else {
        return false;
    };
    if g.seq != 0
        || g.prev_hash != [0; 32]
        || g.signer != Some(gp.device.device_id)
        || gp.account_vault_id == gp.personal_vault_id
        || first.signatures.len() != 2
        || !by(first, 0, &gp.ik_sig_pub)
        || !by(first, 1, &gp.device.sig_pub)
        || h(first.hash_input()) != *pinned
    {
        return false;
    }
    if entries.len() > 10_000 {
        return false;
    }
    // device id -> (sig_pub, active)
    let mut devices: BTreeMap<Id16, (Vec<u8>, bool)> = BTreeMap::new();
    devices.insert(gp.device.device_id, (gp.device.sig_pub.to_vec(), true));
    let mut ik: Vec<u8> = gp.ik_sig_pub.to_vec();
    let mut epoch: u32 = 0;
    // (epoch, rotated, signer)
    let mut rot: Option<(u32, bool, Id16)> = None;
    for w in entries.windows(2) {
        let (prev, se) = (&w[0], &w[1]);
        let e = se.entry();
        if e.account_id != g.account_id
            || e.seq != prev.entry().seq + 1
            || e.prev_hash != h(prev.hash_input())
        {
            return false;
        }
        let want_sigs = match e.payload {
            ChainPayload::Genesis(_) => return false,
            ChainPayload::IdentityRotate(_) => 3,
            _ => 1,
        };
        if se.signatures.len() != want_sigs {
            return false;
        }
        if let ChainPayload::DeviceAddRecovery(_) = e.payload {
            if !by(se, 0, &ik) {
                return false;
            }
        } else {
            let Some((pk, true)) = e.signer.and_then(|s| devices.get(&s)).cloned() else {
                return false;
            };
            if !by(se, 0, &pk) {
                return false;
            }
        }
        if let Some((_, false, _)) = rot
            && !matches!(e.payload, ChainPayload::IdentityRotate(_))
        {
            return false;
        }
        match &e.payload {
            ChainPayload::Genesis(_) => return false,
            ChainPayload::DeviceAdd(c) | ChainPayload::DeviceAddRecovery(c) => {
                if devices.contains_key(&c.device_id) {
                    return false;
                }
                devices.insert(c.device_id, (c.sig_pub.to_vec(), true));
            }
            ChainPayload::DeviceRename(p) => {
                if Some(p.device_id) != e.signer {
                    return false;
                }
            }
            ChainPayload::DeviceRevoke(p) => match devices.get_mut(&p.device_id) {
                Some(d) if d.1 => d.1 = false,
                _ => return false,
            },
            ChainPayload::SecurityState(p) => {
                if p.min_suite > 0 {
                    return false;
                }
            }
            ChainPayload::RotationBegin(p) => {
                let signer = e.signer.unwrap_or_default();
                let remaining: BTreeSet<Id16> = p.remaining.iter().copied().collect();
                // An open rotation is replaced (SCR-22); one without its
                // identity_rotate was refused above.
                if p.epoch != epoch.wrapping_add(1)
                    || epoch == u32::MAX
                    || !remaining
                        .iter()
                        .all(|d| devices.get(d).is_some_and(|x| x.1))
                    || !remaining.contains(&signer)
                {
                    return false;
                }
                for (id, d) in &mut devices {
                    if !remaining.contains(id) {
                        d.1 = false;
                    }
                }
                rot = Some((p.epoch, false, signer));
            }
            ChainPayload::IdentityRotate(p) => {
                match rot {
                    Some((ep, false, s)) if ep == p.epoch && Some(s) == e.signer => {}
                    _ => return false,
                }
                if !by(se, 1, &ik) || !by(se, 2, &p.ik_sig_pub) {
                    return false;
                }
                ik = p.ik_sig_pub.to_vec();
                epoch = p.epoch;
                rot = rot.map(|(a, _, c)| (a, true, c));
            }
            ChainPayload::RotationEnd(p) => match rot {
                Some((ep, true, _)) if ep == p.epoch => rot = None,
                _ => return false,
            },
            ChainPayload::PwEnvelopeHash(_)
            | ChainPayload::RecoverySet(_)
            | ChainPayload::RecoveryRevoke => {}
        }
    }
    true
}

// ------------------------------------------------------------ edit script --

/// A payload of kind `k` built from `c`.
fn payload(k: u8, c: u8) -> ChainPayload {
    match k % 10 {
        // Above the range the committed corpus uses for the other kinds.
        _ if k >= 250 => ChainPayload::DeviceRename(DeviceRenamePayload {
            device_id: device_id(c),
            name: format!("device {c}"),
        }),
        0 => ChainPayload::DeviceAdd(Box::new(cert(c))),
        1 => ChainPayload::DeviceAddRecovery(Box::new(cert(c))),
        2 => ChainPayload::DeviceRevoke(DeviceRevokePayload {
            device_id: device_id(c),
            vault_heads: VaultHeads::default(),
        }),
        3 => ChainPayload::PwEnvelopeHash(PwEnvelopeHashPayload {
            pw_envelope_hash: [c; 32],
        }),
        4 => ChainPayload::SecurityState(SecurityStatePayload {
            min_suite: u64::from(c % 3),
            flags: 0,
        }),
        5 => rotate(u32::from(c % 4), c % 4),
        6 => ChainPayload::RecoverySet(RecoverySetPayload {
            recovery_envelope_hash: [c; 32],
        }),
        7 => ChainPayload::RecoveryRevoke,
        8 => {
            let mut r: Vec<u8> = (0..8).filter(|i| c & (1 << i) != 0).collect();
            if r.is_empty() {
                r.push(0);
            }
            begin(u32::from(c % 4), &r)
        }
        _ => ChainPayload::RotationEnd(RotationEndPayload {
            epoch: u32::from(c % 4),
        }),
    }
}

fn bump(x: u32, c: u8) -> u32 {
    match c % 3 {
        0 => x.wrapping_sub(1),
        1 => x.wrapping_add(1),
        _ => x,
    }
}

/// Change one field of a payload.
fn tweak(p: &mut ChainPayload, b: u8, c: u8) {
    match p {
        ChainPayload::Genesis(g) => g.pw_envelope_hash[0] ^= 1,
        ChainPayload::DeviceAdd(x) | ChainPayload::DeviceAddRecovery(x) => {
            if c & 1 == 0 {
                **x = cert(b);
            } else {
                x.device_id = device_id(b);
            }
        }
        ChainPayload::DeviceRevoke(x) => x.device_id = device_id(b),
        ChainPayload::DeviceRename(x) => x.device_id = device_id(b),
        ChainPayload::PwEnvelopeHash(x) => x.pw_envelope_hash[usize::from(b % 32)] ^= 1,
        ChainPayload::SecurityState(x) => x.min_suite = u64::from(b % 3),
        ChainPayload::IdentityRotate(x) => {
            x.epoch = bump(x.epoch, c);
            if b & 1 == 1 {
                x.ik_sig_pub = ik_pub(b >> 1);
            }
        }
        ChainPayload::RecoverySet(x) => x.recovery_envelope_hash[0] ^= 1,
        ChainPayload::RecoveryRevoke => {}
        ChainPayload::RotationBegin(x) => {
            x.epoch = bump(x.epoch, c);
            let d = device_id(b);
            if let Some(i) = x.remaining.iter().position(|r| *r == d) {
                if x.remaining.len() > 1 {
                    x.remaining.remove(i);
                }
            } else {
                x.remaining.push(d);
                x.remaining.sort_unstable();
            }
        }
        ChainPayload::RotationEnd(x) => x.epoch = bump(x.epoch, c),
    }
}

/// Re-encode `e` keeping or replacing the signatures; `None` if pr-format
/// refuses the entry (then the edit is dropped).
fn rebuild(e: ChainEntry, sigs: Vec<pr_format::Signature>) -> Option<SignedChainEntry> {
    Some(SignedChainEntry {
        content: Embedded::new(e).ok()?,
        signatures: sigs,
    })
}

/// The keys a plausible signer would use for `list[i]`: the declared
/// signer's key, the current IK from the entries before it, the new IK of
/// the payload.
fn plausible_keys(list: &[SignedChainEntry], i: usize) -> Vec<Vec<u8>> {
    let e = list[i].entry();
    let mut ik = ik_pub(0).to_vec();
    for se in &list[..i] {
        match &se.entry().payload {
            ChainPayload::Genesis(g) => ik = g.ik_sig_pub.to_vec(),
            ChainPayload::IdentityRotate(p) => ik = p.ik_sig_pub.to_vec(),
            _ => {}
        }
    }
    let dk = |id: Option<Id16>| device_key(&id.unwrap_or_default()).public_key().to_vec();
    match &e.payload {
        ChainPayload::Genesis(g) => vec![g.ik_sig_pub.to_vec(), g.device.sig_pub.to_vec()],
        ChainPayload::DeviceAddRecovery(_) => vec![ik],
        ChainPayload::IdentityRotate(p) => vec![dk(e.signer), ik, p.ik_sig_pub.to_vec()],
        _ => vec![dk(e.signer)],
    }
}

fn resign(list: &mut [SignedChainEntry], i: usize) {
    let keys = plausible_keys(list, i);
    let refs: Vec<&[u8]> = keys.iter().map(Vec::as_slice).collect();
    list[i] = sign(list[i].entry().clone(), &refs);
}

/// Link `list[i]` to `list[i-1]` (seq and `prev_hash`) and re-sign it.
fn relink(list: &mut [SignedChainEntry], i: usize) {
    if i == 0 || i >= list.len() {
        return;
    }
    let prev = &list[i - 1];
    let mut e = list[i].entry().clone();
    e.seq = (prev.entry().seq + 1).min(9999);
    e.prev_hash = h(prev.hash_input());
    if let Some(se) = rebuild(e, list[i].signatures.clone()) {
        list[i] = se;
        resign(list, i);
    }
}

/// Apply the edit script `ops` (4 bytes per edit) to the honest chain.
/// With `fix`, every entry is re-linked and plausibly re-signed at the end,
/// so the history rules decide.
#[must_use]
pub fn edit(ops: &[u8], fix: bool) -> Vec<SignedChainEntry> {
    let mut list = fixture().entries.clone();
    for op in ops.chunks_exact(4).take(64) {
        let (o, a, b, c) = (op[0], op[1], op[2], op[3]);
        let n = list.len();
        if n == 0 {
            break;
        }
        let i = usize::from(a) % n;
        let mut e = list[i].entry().clone();
        let sigs = list[i].signatures.clone();
        match o % 13 {
            0 => {
                list.remove(i);
            }
            1 => {
                let copy = list[i].clone();
                list.insert(usize::from(b) % (n + 1), copy);
            }
            2 => list.swap(i, usize::from(b) % n),
            3 => {
                e.signer = if b == 255 { None } else { Some(device_id(b)) };
                if let Some(se) = rebuild(e, sigs) {
                    list[i] = se;
                }
            }
            4 => {
                tweak(&mut e.payload, b, c);
                if let Some(se) = rebuild(e, sigs) {
                    list[i] = se;
                    if c & 0x80 != 0 {
                        resign(&mut list, i);
                    }
                }
            }
            5 => {
                e.seq = e.seq.saturating_add_signed(i64::from(b as i8)).min(9999);
                if let Some(se) = rebuild(e, sigs) {
                    list[i] = se;
                }
            }
            6 => {
                e.prev_hash[usize::from(b % 32)] ^= c | 1;
                if let Some(se) = rebuild(e, sigs) {
                    list[i] = se;
                }
            }
            7 => {
                e.account_id[0] ^= 1;
                if let Some(se) = rebuild(e, sigs) {
                    list[i] = se;
                }
            }
            8 => {
                e.payload = payload(b, c);
                e.signer = match e.payload {
                    ChainPayload::DeviceAddRecovery(_) => None,
                    _ => Some(e.signer.unwrap_or(device_id(c >> 3))),
                };
                if let Some(se) = rebuild(e, sigs) {
                    list[i] = se;
                    resign(&mut list, i);
                }
            }
            9 => {
                let s = &mut list[i].signatures;
                let k = usize::from(b % 3);
                match c % 4 {
                    0 => {
                        if let Some(x) = s.get_mut(k)
                            && !x.0.is_empty()
                        {
                            let at = usize::from(c) % x.0.len();
                            x.0[at] ^= 1;
                        }
                    }
                    1 => {
                        if k < s.len() {
                            s.remove(k);
                        }
                    }
                    2 => s.push(
                        s.first()
                            .cloned()
                            .unwrap_or(pr_format::Signature(vec![0; 4635])),
                    ),
                    _ => {
                        let raw = list[i].hash_input().to_vec();
                        let sig = device_key(&device_id(c >> 2)).sign(LABEL, &raw).unwrap();
                        if let Some(x) = list[i].signatures.get_mut(k) {
                            x.0 = sig;
                        }
                    }
                }
            }
            10 => {
                for j in i.max(1)..list.len() {
                    relink(&mut list, j);
                }
            }
            11 => resign(&mut list, i),
            _ => {
                let at = usize::from(a) % (n + 1);
                let p = payload(b, c);
                let signer = match p {
                    ChainPayload::DeviceAddRecovery(_) => None,
                    _ => Some(device_id(c >> 3)),
                };
                let template = list[at.saturating_sub(1).min(n - 1)].entry();
                let e = ChainEntry {
                    account_id: template.account_id,
                    seq: (template.seq + 1).min(9999),
                    prev_hash: h(list[at.saturating_sub(1).min(n - 1)].hash_input()),
                    payload: p,
                    time: 1,
                    signer,
                };
                if let Some(se) = rebuild(e, vec![]) {
                    list.insert(at, se);
                    resign(&mut list, at);
                }
            }
        }
    }
    if fix {
        for j in 1..list.len() {
            relink(&mut list, j);
        }
    }
    list
}
