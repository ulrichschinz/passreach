// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Snapshot of the durable part of [`Domain`] as CBOR (sprint addition for
//! `passreachd`, which stores the snapshot in SQLite).
//!
//! Kept: pepper, accounts (chain, envelopes, verifiers, devices, grants),
//! vaults (commits, records, state), invitations, sessions and audit
//! events, and open pairing mailboxes (element 8, optional so older
//! snapshots still load; F-pairing: a restart during a pairing must not
//! lose the mailbox). Mailboxes hold only public or sealed data (hello,
//! MAC'd decision, sealed hand-over). Dropped on restart: challenges,
//! unfinished uploads, pairing counters.
//!
//! Version 2 (ADR 0737) holds `H(token)` of an invitation and `H(request)`
//! of the last rekey where version 1 held the secrets themselves, and the
//! times retention needs, and the restore phase of an account (ADR 0765).
//! Version 1 is read and converted; every other
//! version, and an array with more or fewer elements than its version has,
//! is refused.

use std::collections::{BTreeMap, HashMap};

use super::restoring::{Claim, Restoring};
use super::{
    Account, AuditEvent, Device, Domain, Enroll, Invite, Pairing, Session, StoredCommit, Vault,
};
use crate::cbor::{Value, decode, encode};
use crate::parse::{Entry, Hash, Id};
use crate::util::Rng;

/// Version of the snapshot layout.
pub const SNAPSHOT_VERSION: u64 = 2;

/// The version of an encoded snapshot, `None` if it is not one.
pub fn snapshot_version(bytes: &[u8]) -> Option<u64> {
    ux(at(&decode(bytes).ok()?, 0)?)
}

/// Converts a snapshot of an older version to [`SNAPSHOT_VERSION`]; `None`
/// if it is malformed or newer. A current one comes back unchanged.
pub fn convert_snapshot(bytes: &[u8]) -> Option<Vec<u8>> {
    Some(loaded(bytes)?.to_snapshot())
}

/// Whether a snapshot holds an account that was made before SCR-22: a genesis
/// payload with exactly the keys 1 to 6. No client can use it any more, and
/// nothing converts it (ADR 0804).
pub fn has_account_before_scr22(bytes: &[u8]) -> bool {
    let old = |a: &Value| {
        let genesis = a.at(1).and_then(|c| c.at(0));
        genesis.and_then(|g| Entry::parse(g).ok()).is_some_and(
            |g| matches!(&g.payload, Value::Map(m) if m.len() == 6 && g.payload.get(7).is_none()),
        )
    };
    let root = decode(bytes).ok();
    let accounts = root.as_ref().and_then(|r| r.at(2)?.as_array());
    accounts.is_some_and(|a| a.iter().any(old))
}

fn loaded(bytes: &[u8]) -> Option<Domain> {
    let c = crate::Config::default();
    let settings = super::Settings {
        limits: c.limits,
        quota_bytes: c.quota_bytes,
        pairing_per_hour: c.pairing_per_hour,
    };
    let mut d = Domain::new(settings, crate::util::Rng::from_seed(b"convert"));
    d.load_snapshot(bytes)?;
    Some(d)
}

/// A current snapshot with every account in the restore phase (protocol.md
/// §6.9), which began at `now`; `None` if `bytes` is malformed.
pub fn begin_restoring_in(bytes: &[u8], now: u64) -> Option<Vec<u8>> {
    let mut d = loaded(bytes)?;
    d.begin_restoring(now, None);
    Some(d.to_snapshot())
}

/// [`begin_restoring_in`] for a snapshot that comes back from a backup: the
/// sessions and enrolment tokens in it end as well. A device states its heads
/// after a login, and one with a token from before the backup would have no
/// reason to log in. `backup_at`: when the backup was made, if known.
pub fn restored(bytes: &[u8], now: u64, backup_at: Option<u64>) -> Option<Vec<u8>> {
    let mut d = loaded(bytes)?;
    d.sessions.clear();
    d.enrolls.clear();
    d.begin_restoring(now, backup_at);
    Some(d.to_snapshot())
}

/// `Some(())` if `v` is an array of exactly `n` elements. Version 1 never
/// said how long its arrays are, so there the check is skipped.
fn len(v: &Value, version: u64, n: usize) -> Option<()> {
    (version == 1 || v.as_array()?.len() == n).then_some(())
}

fn b(x: &[u8]) -> Value {
    Value::bytes(x)
}

fn u(x: u64) -> Value {
    Value::Uint(x)
}

fn opt<T>(x: Option<T>, f: impl FnOnce(T) -> Value) -> Value {
    x.map(f).unwrap_or(Value::Null)
}

fn arr(v: Vec<Value>) -> Value {
    Value::Array(v)
}

/// An array sorted by encoding, so that snapshots of equal states are equal
/// bytes regardless of hash-map order.
fn sorted(mut v: Vec<Value>) -> Value {
    v.sort_by_cached_key(encode);
    Value::Array(v)
}

fn get_arr(v: &Value) -> Option<&[Value]> {
    v.as_array()
}

fn at(v: &Value, i: usize) -> Option<&Value> {
    v.at(i)
}

fn fx<const N: usize>(v: &Value) -> Option<[u8; N]> {
    v.as_bytes()?.try_into().ok()
}

fn ux(v: &Value) -> Option<u64> {
    v.as_uint()
}

fn ox<T>(v: &Value, f: impl FnOnce(&Value) -> Option<T>) -> Option<Option<T>> {
    if v.is_null() {
        Some(None)
    } else {
        f(v).map(Some)
    }
}

fn usize_of(v: &Value) -> Option<usize> {
    usize::try_from(v.as_uint()?).ok()
}

/// Audit kinds are `&'static str` in the domain; unknown kinds from a newer
/// snapshot map to a generic marker.
fn audit_kind(s: &str) -> &'static str {
    const KINDS: &[&str] = &[
        "auth.device.fail",
        "auth.device.ok",
        "auth.emergency_kit.fail",
        "auth.emergency_kit.ok",
        "auth.identity.fail",
        "auth.identity.ok",
        "session.logout",
        "chain.append",
        "envelope.update",
        "rekey",
        "pairing.create",
        "quota.exceeded",
        "restore.reconciled",
    ];
    KINDS
        .iter()
        .find(|k| **k == s)
        .copied()
        .unwrap_or("unknown")
}

fn head_value((n, hash): &(u64, Hash)) -> Value {
    arr(vec![u(*n), b(hash)])
}

fn head_from(v: &Value, version: u64) -> Option<(u64, Hash)> {
    len(v, version, 2)?;
    Some((ux(at(v, 0)?)?, fx(at(v, 1)?)?))
}

/// `[since, [[device, chain head, [[vault, head], ...]], ...], backup time]`.
fn restoring_value(r: &Restoring) -> Value {
    let claim = |(device, c): (&Id, &Claim)| {
        let vaults = c.vaults.iter();
        arr(vec![
            b(device),
            head_value(&c.chain),
            arr(vaults
                .map(|(id, h)| arr(vec![b(id), head_value(h)]))
                .collect()),
        ])
    };
    arr(vec![
        u(r.since),
        arr(r.claims.iter().map(claim).collect()),
        opt(r.backup_at, u),
    ])
}

fn restoring_from(v: &Value, version: u64) -> Option<Restoring> {
    len(v, version, 3)?;
    let mut claims = BTreeMap::new();
    for c in get_arr(at(v, 1)?)? {
        len(c, version, 3)?;
        let mut vaults = BTreeMap::new();
        for e in get_arr(at(c, 2)?)? {
            len(e, version, 2)?;
            vaults.insert(fx(at(e, 0)?)?, head_from(at(e, 1)?, version)?);
        }
        let chain = head_from(at(c, 1)?, version)?;
        claims.insert(fx(at(c, 0)?)?, Claim { chain, vaults });
    }
    Some(Restoring {
        since: ux(at(v, 0)?)?,
        backup_at: ox(at(v, 2)?, ux)?,
        claims,
        told: false,
    })
}

impl Domain {
    /// Encodes the durable state.
    pub fn to_snapshot(&self) -> Vec<u8> {
        let accounts = self
            .accounts
            .values()
            .map(|a| {
                arr(vec![
                    b(&a.id),
                    arr(a.chain.iter().map(|e| e.signed.clone()).collect()),
                    a.pw_env.clone(),
                    a.key_env.clone(),
                    opt(a.recovery_env.clone(), |v| v),
                    opt(a.k_auth_verifier, |v| b(&v)),
                    opt(a.recovery_verifier, |v| b(&v)),
                    arr(a
                        .devices
                        .iter()
                        .map(|(id, d)| {
                            arr(vec![
                                b(id),
                                Value::text(&d.name),
                                Value::text(&d.platform),
                                Value::Bool(d.active),
                                opt(d.last_seen, u),
                            ])
                        })
                        .collect()),
                    u(a.epoch),
                    Value::Bool(a.rotation_open),
                    sorted(
                        a.grants
                            .iter()
                            .map(|(id, (n, v))| arr(vec![b(id), u(*n), v.clone()]))
                            .collect(),
                    ),
                    opt(a.last_rekey, |v| b(&v)),
                    arr(a.vaults.iter().map(|v| b(v)).collect()),
                    u(a.quota_limit),
                    opt(a.restoring.as_ref(), restoring_value),
                ])
            })
            .collect();
        let vaults = self
            .vaults
            .iter()
            .map(|(id, v)| {
                arr(vec![
                    b(id),
                    b(&v.account),
                    Value::text(&v.kind),
                    arr(v
                        .commits
                        .iter()
                        .map(|c| {
                            arr(vec![
                                u(c.counter),
                                b(&c.hash),
                                c.signed.clone(),
                                u(c.size as u64),
                                arr(c
                                    .ops
                                    .iter()
                                    .map(|(i, r, hh)| arr(vec![b(i), u(*r), b(hh)]))
                                    .collect()),
                                arr(c.purged.iter().map(|p| b(p)).collect()),
                                u(c.epoch),
                                u(c.accepted),
                            ])
                        })
                        .collect()),
                    u(v.base),
                    arr(v
                        .state
                        .iter()
                        .map(|(i, (r, hh))| arr(vec![b(i), u(*r), b(hh)]))
                        .collect()),
                    sorted(
                        v.records
                            .iter()
                            .map(|(hh, (val, n))| {
                                arr(vec![
                                    b(hh),
                                    val.clone(),
                                    u(*n as u64),
                                    opt(v.superseded.get(hh).copied(), u),
                                ])
                            })
                            .collect(),
                    ),
                    sorted(
                        v.by_revision
                            .iter()
                            .map(|((i, r), hh)| arr(vec![b(i), u(*r), b(hh)]))
                            .collect(),
                    ),
                    opt(v.create_hash, |x| b(&x)),
                ])
            })
            .collect();
        let invites = self
            .invites
            .iter()
            .map(|(t, i)| {
                arr(vec![
                    b(t),
                    opt(i.expires, u),
                    opt(i.consumed, |(hh, a)| arr(vec![b(&hh), b(&a)])),
                    opt(i.note.clone(), |n| Value::text(&n)),
                ])
            })
            .collect();
        let sessions = self
            .sessions
            .iter()
            .map(|(hh, s)| arr(vec![b(hh), b(&s.account), b(&s.device), u(s.expires)]))
            .collect();
        let audit = self
            .audit
            .iter()
            .flat_map(|(acc, evs)| {
                evs.iter().map(move |e| {
                    arr(vec![
                        b(acc),
                        u(e.id),
                        opt(e.device, |d| b(&d)),
                        Value::text(e.kind),
                        opt(e.source.clone(), |s| Value::text(&s)),
                        u(e.time),
                    ])
                })
            })
            .collect();
        let pairings = self
            .pairings
            .iter()
            .map(|(id, p)| {
                arr(vec![
                    b(id),
                    b(&p.account),
                    b(&p.creator),
                    u(p.expires),
                    opt(p.hello.clone(), |v| v),
                    opt(p.confirm.clone(), |v| v),
                    opt(p.handover.clone(), |v| v),
                ])
            })
            .collect();
        // Enroll tokens are kept as `H(token)` only, like sessions: a
        // recovery login stays usable across a restart (S-03).
        let enrolls = self
            .enrolls
            .iter()
            .filter(|(_, e)| !e.kept)
            .map(|(hh, e)| arr(vec![b(hh), b(&e.account), u(e.expires)]))
            .collect();
        encode(&arr(vec![
            u(SNAPSHOT_VERSION),
            b(&self.pepper),
            sorted(accounts),
            sorted(vaults),
            sorted(invites),
            sorted(sessions),
            sorted(audit),
            u(self.audit_seq),
            sorted(pairings),
            sorted(enrolls),
        ]))
    }

    /// `true` if the current state survives a snapshot round trip
    /// unchanged (self-check for tests of passreachd).
    pub fn snapshot_round_trips(&self) -> bool {
        let snap = self.to_snapshot();
        let mut d = Domain::new(self.settings.clone(), self.rng.clone());
        d.load_snapshot(&snap).is_some() && d.to_snapshot() == snap
    }

    /// Restores a snapshot into a fresh domain with `settings`/`rng` taken
    /// from `self` (the configured, empty domain). `None` if the snapshot is
    /// malformed.
    pub fn load_snapshot(&mut self, bytes: &[u8]) -> Option<()> {
        let root = decode(bytes).ok()?;
        let version = ux(at(&root, 0)?)?;
        if !(1..=SNAPSHOT_VERSION).contains(&version) {
            return None;
        }
        len(&root, version, 10)?;
        // Version 1 has no times: its retention starts with the conversion.
        let now = crate::util::unix_now();
        let mut d = Domain::new(self.settings.clone(), Rng::from_seed(&[]));
        d.rng = self.rng.clone();
        d.verifier = self.verifier.clone();
        d.blob_store = self.blob_store.clone();
        d.pepper = fx(at(&root, 1)?)?;
        for a in get_arr(at(&root, 2)?)? {
            len(a, version, 15)?;
            let id: Id = fx(at(a, 0)?)?;
            let chain = get_arr(at(a, 1)?)?
                .iter()
                .map(|s| Entry::parse(s).ok())
                .collect::<Option<Vec<_>>>()?;
            let mut devices = Vec::new();
            for dv in get_arr(at(a, 7)?)? {
                len(dv, version, 5)?;
                let did: Id = fx(at(dv, 0)?)?;
                d.device_index.insert(did, id);
                devices.push((
                    did,
                    Device {
                        name: at(dv, 1)?.as_text()?.to_owned(),
                        platform: at(dv, 2)?.as_text()?.to_owned(),
                        active: matches!(at(dv, 3)?, Value::Bool(true)),
                        last_seen: ox(at(dv, 4)?, ux)?,
                    },
                ));
            }
            let mut grants = HashMap::new();
            for g in get_arr(at(a, 10)?)? {
                len(g, version, 3)?;
                grants.insert(fx(at(g, 0)?)?, (ux(at(g, 1)?)?, at(g, 2)?.clone()));
            }
            let account = Account {
                id,
                chain,
                pw_env: at(a, 2)?.clone(),
                key_env: at(a, 3)?.clone(),
                recovery_env: ox(at(a, 4)?, |v| Some(v.clone()))?,
                k_auth_verifier: ox(at(a, 5)?, fx)?,
                recovery_verifier: ox(at(a, 6)?, fx)?,
                devices,
                epoch: ux(at(a, 8)?)?,
                rotation_open: matches!(at(a, 9)?, Value::Bool(true)),
                grants,
                last_rekey: ox(at(a, 11)?, |v| {
                    if version == 1 {
                        v.as_bytes().map(crate::util::h)
                    } else {
                        fx(v)
                    }
                })?,
                vaults: get_arr(at(a, 12)?)?
                    .iter()
                    .map(fx)
                    .collect::<Option<Vec<_>>>()?,
                quota_limit: ux(at(a, 13)?)?,
                pairing_creates: HashMap::new(),
                restoring: match at(a, 14) {
                    // `len` has refused this for version 2.
                    None => None,
                    Some(r) => ox(r, |r| restoring_from(r, version))?,
                },
            };
            d.accounts.insert(id, account);
        }
        for v in get_arr(at(&root, 3)?)? {
            len(v, version, 9)?;
            let id: Id = fx(at(v, 0)?)?;
            let mut commits = Vec::new();
            for c in get_arr(at(v, 3)?)? {
                len(c, version, 8)?;
                let ops = get_arr(at(c, 4)?)?
                    .iter()
                    .map(|o| Some((fx(at(o, 0)?)?, ux(at(o, 1)?)?, fx(at(o, 2)?)?)))
                    .collect::<Option<Vec<_>>>()?;
                commits.push(StoredCommit {
                    counter: ux(at(c, 0)?)?,
                    hash: fx(at(c, 1)?)?,
                    signed: at(c, 2)?.clone(),
                    size: usize_of(at(c, 3)?)?,
                    ops,
                    purged: get_arr(at(c, 5)?)?
                        .iter()
                        .map(fx)
                        .collect::<Option<Vec<_>>>()?,
                    epoch: ux(at(c, 6)?)?,
                    accepted: if version == 1 { now } else { ux(at(c, 7)?)? },
                });
            }
            let mut state = BTreeMap::new();
            for s in get_arr(at(v, 5)?)? {
                state.insert(fx::<16>(at(s, 0)?)?, (ux(at(s, 1)?)?, fx(at(s, 2)?)?));
            }
            let mut records = HashMap::new();
            let mut superseded = HashMap::new();
            let current: std::collections::HashSet<Hash> =
                state.values().map(|(_, hh)| *hh).collect();
            for r in get_arr(at(v, 6)?)? {
                len(r, version, 4)?;
                let hash = fx::<32>(at(r, 0)?)?;
                records.insert(hash, (at(r, 1)?.clone(), usize_of(at(r, 2)?)?));
                let since = if version == 1 {
                    None
                } else {
                    ox(at(r, 3)?, ux)?
                };
                // Exactly the records that are not current have a time.
                let since = (!current.contains(&hash)).then(|| since.unwrap_or(now));
                if let Some(t) = since {
                    superseded.insert(hash, t);
                }
            }
            let mut by_revision = HashMap::new();
            for r in get_arr(at(v, 7)?)? {
                by_revision.insert((fx::<16>(at(r, 0)?)?, ux(at(r, 1)?)?), fx::<32>(at(r, 2)?)?);
            }
            d.vaults.insert(
                id,
                Vault {
                    account: fx(at(v, 1)?)?,
                    kind: at(v, 2)?.as_text()?.to_owned(),
                    commits,
                    base: ux(at(v, 4)?)?,
                    state,
                    records,
                    by_revision,
                    superseded,
                    create_hash: ox(at(v, 8)?, fx::<32>)?,
                },
            );
        }
        for i in get_arr(at(&root, 4)?)? {
            len(i, version, 4)?;
            let consumed = ox(at(i, 2)?, |c| {
                Some((fx::<32>(at(c, 0)?)?, fx::<16>(at(c, 1)?)?))
            })?;
            let key: [u8; 32] = fx(at(i, 0)?)?;
            d.invites.insert(
                if version == 1 {
                    crate::util::h(&key)
                } else {
                    key
                },
                Invite {
                    expires: ox(at(i, 1)?, ux)?,
                    consumed,
                    // Element 3 arrived with the admin note; older
                    // snapshots have three elements.
                    note: match at(i, 3) {
                        None => None,
                        Some(n) => ox(n, |t| t.as_text().map(str::to_owned))?,
                    },
                },
            );
        }
        for s in get_arr(at(&root, 5)?)? {
            len(s, version, 4)?;
            let key: Hash = fx(at(s, 0)?)?;
            d.sessions.insert(
                key,
                Session {
                    account: fx(at(s, 1)?)?,
                    device: fx(at(s, 2)?)?,
                    expires: ux(at(s, 3)?)?,
                },
            );
        }
        for e in get_arr(at(&root, 6)?)? {
            len(e, version, 6)?;
            let acc: Id = fx(at(e, 0)?)?;
            d.audit.entry(acc).or_default().push(AuditEvent {
                id: ux(at(e, 1)?)?,
                device: ox(at(e, 2)?, fx)?,
                kind: audit_kind(at(e, 3)?.as_text()?),
                source: ox(at(e, 4)?, |v| v.as_text().map(str::to_owned))?,
                time: ux(at(e, 5)?)?,
            });
        }
        for evs in d.audit.values_mut() {
            evs.sort_by_key(|e| e.id);
        }
        d.audit_seq = ux(at(&root, 7)?)?;
        // Element 8 (pairing mailboxes) is missing in older snapshots.
        if let Some(ps) = at(&root, 8) {
            for p in get_arr(ps)? {
                len(p, version, 7)?;
                let keep = |v: &Value| Some(v.clone());
                d.pairings.insert(
                    fx(at(p, 0)?)?,
                    Pairing {
                        account: fx(at(p, 1)?)?,
                        creator: fx(at(p, 2)?)?,
                        expires: ux(at(p, 3)?)?,
                        hello: ox(at(p, 4)?, keep)?,
                        confirm: ox(at(p, 5)?, keep)?,
                        handover: ox(at(p, 6)?, keep)?,
                    },
                );
            }
        }
        // Element 9 (enroll tokens, as hashes) is missing in older snapshots.
        if let Some(es) = at(&root, 9) {
            for e in get_arr(es)? {
                len(e, version, 3)?;
                d.enrolls.insert(
                    fx(at(e, 0)?)?,
                    Enroll {
                        account: fx(at(e, 1)?)?,
                        expires: ux(at(e, 2)?)?,
                        kept: false,
                    },
                );
            }
        }
        *self = d;
        Some(())
    }

    /// Goes back to the stored `snapshot` after a change that could not be
    /// stored; keeps what a snapshot never holds (login challenges, uploads
    /// in progress, pairing counters). `None`: malformed, nothing changed.
    pub fn roll_back(&mut self, snapshot: &[u8]) -> Option<()> {
        let mut d = self.clone();
        d.load_snapshot(snapshot)?;
        d.challenges = std::mem::take(&mut self.challenges);
        d.identity_challenges = std::mem::take(&mut self.identity_challenges);
        d.blobs = std::mem::take(&mut self.blobs);
        for (id, a) in &mut d.accounts {
            if let Some(old) = self.accounts.get_mut(id) {
                a.pairing_creates = std::mem::take(&mut old.pairing_creates);
            }
        }
        *self = d;
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::Settings;

    fn domain() -> Domain {
        let settings = Settings {
            limits: crate::domain::Limits::default(),
            quota_bytes: 1 << 20,
            pairing_per_hour: 10,
        };
        Domain::new(settings, Rng::from_seed(b"persist-test"))
    }

    /// An open pairing mailbox survives a restart (F-pairing), and a
    /// snapshot without element 8 (older layout) still loads.
    #[test]
    fn pairing_mailbox_survives_a_snapshot() {
        let mut d = domain();
        d.pairings.insert(
            [7; 16],
            Pairing {
                account: [1; 16],
                creator: [2; 16],
                expires: 600,
                hello: Some(Value::bytes(b"hello")),
                confirm: None,
                handover: Some(Value::Uint(3)),
            },
        );
        let snap = d.to_snapshot();
        let mut back = domain();
        assert!(back.load_snapshot(&snap).is_some());
        let p = back.pairings.get(&[7; 16]).expect("mailbox kept");
        assert_eq!(p.creator, [2; 16]);
        assert_eq!(p.expires, 600);
        assert!(p.confirm.is_none());
        assert_eq!(p.hello, Some(Value::bytes(b"hello")));
        assert!(d.snapshot_round_trips());

        let root = decode(&snap).expect("snapshot decodes");
        let mut old = root.as_array().expect("array").to_vec();
        old.truncate(8);
        old[0] = Value::Uint(1);
        let mut legacy = domain();
        assert!(legacy.load_snapshot(&encode(&Value::Array(old))).is_some());
        assert!(legacy.pairings.is_empty());
    }

    /// An enroll token (stored as its hash) survives a snapshot, so a
    /// recovery login in progress survives a server restart; a snapshot
    /// without element 9 still loads.
    #[test]
    fn enroll_token_hash_survives_a_snapshot() {
        let mut d = domain();
        d.enrolls.insert(
            [9; 32],
            Enroll {
                account: [1; 16],
                expires: 900,
                kept: false,
            },
        );
        // One for a kept chain does not: the chain is gone then.
        d.enrolls.insert(
            [8; 32],
            Enroll {
                account: [1; 16],
                expires: 900,
                kept: true,
            },
        );
        let snap = d.to_snapshot();
        let mut back = domain();
        assert!(back.load_snapshot(&snap).is_some());
        assert_eq!(back.enrolls.len(), 1);
        let e = back.enrolls.get(&[9; 32]).expect("enroll kept");
        assert_eq!(e.account, [1; 16]);
        assert_eq!(e.expires, 900);
        assert!(d.snapshot_round_trips());

        let root = decode(&snap).expect("snapshot decodes");
        let mut old = root.as_array().expect("array").to_vec();
        old.truncate(9);
        old[0] = Value::Uint(1);
        let mut legacy = domain();
        assert!(legacy.load_snapshot(&encode(&Value::Array(old))).is_some());
        assert!(legacy.enrolls.is_empty());
    }

    /// The restore phase and what devices have stated survive a restart; a
    /// snapshot of version 1 has none.
    #[test]
    fn the_restore_phase_survives_a_snapshot() {
        let mut d = domain();
        let account = Account {
            id: [1; 16],
            chain: Vec::new(),
            pw_env: Value::Null,
            key_env: Value::Null,
            recovery_env: None,
            k_auth_verifier: None,
            recovery_verifier: None,
            devices: Vec::new(),
            epoch: 0,
            rotation_open: false,
            grants: HashMap::new(),
            last_rekey: None,
            vaults: Vec::new(),
            quota_limit: 1,
            pairing_creates: HashMap::new(),
            restoring: Some(Restoring {
                since: 7,
                backup_at: Some(5),
                told: false,
                claims: BTreeMap::from([(
                    [2; 16],
                    Claim {
                        chain: (3, [4; 32]),
                        vaults: BTreeMap::from([([5; 16], (6, [8; 32]))]),
                    },
                )]),
            }),
        };
        d.accounts.insert([1; 16], account);
        let snap = d.to_snapshot();
        let mut back = domain();
        back.load_snapshot(&snap).unwrap();
        let (old, new) = (&d.accounts[&[1; 16]], &back.accounts[&[1; 16]]);
        assert_eq!(old.restoring, new.restoring);
        assert!(d.snapshot_round_trips());

        let fresh = loaded(&restored(&snap, 9, Some(8)).unwrap()).unwrap();
        assert!(fresh.sessions.is_empty() && fresh.enrolls.is_empty());
        let phase = fresh.accounts[&[1; 16]].restoring.clone().unwrap();
        assert_eq!((phase.since, phase.backup_at), (9, Some(8)));
        let again = begin_restoring_in(&snap, 9).unwrap();
        back.load_snapshot(&again).unwrap();
        let r = back.accounts[&[1; 16]].restoring.clone().unwrap();
        assert_eq!((r.since, r.claims.len()), (9, 0));

        let mut root = decode(&snap).unwrap();
        if let Value::Array(v) = &mut root {
            v[0] = Value::Uint(1);
            if let Value::Array(accounts) = &mut v[2]
                && let Value::Array(a) = &mut accounts[0]
            {
                a.truncate(14);
            }
        }
        back.load_snapshot(&encode(&root)).unwrap();
        assert!(back.accounts[&[1; 16]].restoring.is_none());
    }

    /// Only what this version wrote is read: another version, or an element
    /// too many or too few anywhere at the top, is refused, not dropped.
    #[test]
    fn unknown_versions_and_lengths_are_refused() {
        let root = decode(&domain().to_snapshot()).unwrap();
        let root = root.as_array().unwrap().to_vec();
        let load = |v: Vec<Value>| domain().load_snapshot(&encode(&Value::Array(v)));
        assert!(load(root.clone()).is_some());
        for version in [0, SNAPSHOT_VERSION + 1] {
            let mut v = root.clone();
            v[0] = Value::Uint(version);
            assert!(load(v).is_none(), "{version}");
        }
        assert!(load([&root[..], &[Value::Uint(1)]].concat()).is_none());
        assert!(load(root[..root.len() - 1].to_vec()).is_none());
    }

    /// An invitation of version 1 is found by its token after the
    /// conversion, and the token is gone.
    #[test]
    fn a_version_1_invitation_is_converted_to_its_hash() {
        let token = [0x5a; 32];
        let mut root = decode(&domain().to_snapshot()).unwrap();
        if let Value::Array(v) = &mut root {
            v[0] = Value::Uint(1);
            v[4] = Value::Array(vec![Value::Array(vec![
                Value::bytes(&token),
                Value::Null,
                Value::Null,
                Value::Null,
            ])]);
        }
        let new = convert_snapshot(&encode(&root)).unwrap();
        assert!(!new.windows(32).any(|w| w == token));
        let mut d = domain();
        d.load_snapshot(&new).unwrap();
        assert!(d.invites.contains_key(&crate::util::h(&token)));
        assert_eq!(d.invite_infos()[0].id, crate::domain::invite_id(&token));
        assert_eq!(convert_snapshot(&new).unwrap(), new);
    }

    /// Going back keeps what no snapshot holds.
    #[test]
    fn a_roll_back_restores_the_state_and_keeps_open_logins() {
        let mut d = domain();
        d.add_invite(Some([1; 32]), None);
        let stored = d.to_snapshot();
        d.add_invite(Some([2; 32]), None);
        d.challenges.insert(
            [4; 32],
            crate::domain::Challenge {
                subject: [2; 16],
                expires: 100,
            },
        );
        assert!(d.roll_back(b"nonsense").is_none());
        assert_eq!(d.invites.len(), 2);
        d.roll_back(&stored).unwrap();
        assert_eq!(d.to_snapshot(), stored);
        assert_eq!(d.challenges.len(), 1);
    }
}
