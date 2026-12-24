// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The authorisation oracle: who may do what is worked out here from the
//! state *before* a request, not taken from the server's answer.
//!
//! - A token endpoint answers with success only to a token that is stored,
//!   unexpired and, for a session, of an active device; an enroll token gets
//!   nowhere but `POST /v1/account/chain`, there only with a
//!   `device_add_recovery` entry, and once.
//! - A success never names a vault, blob or mailbox of another account, and
//!   its answer holds no id only another account knows.
//! - A request, successful or not, changes nothing of an account that is not
//!   the caller's.
//! - In the restore phase no chain entry gets through except by a restore
//!   upload; how it ends, commits and pairings are left to the contract tests.
//! - A verifier is replaced through `PUT /v1/account/verifiers` only by one
//!   that names the stored envelope (SCR-23).
//! - Sessions and enroll tokens appear only with a login, for the account
//!   that logged in and with a credential the state before confirms.

use std::cell::OnceCell;
use std::collections::{BTreeMap, BTreeSet};

use pr_mock_server::cbor::{Value, decode, encode};
use pr_mock_server::parse::Entry;
use pr_mock_server::routes::Endpoint;
use pr_mock_server::util::{h, hmac_sha512, unb64url, unhex};

use crate::{Req, Session};

/// The tables of a state snapshot, by their place in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Table {
    /// Accounts, by id.
    Accounts = 2,
    /// Vaults, by id.
    Vaults = 3,
    /// Invitations, by token hash.
    Invites = 4,
    /// Sessions, by token hash.
    Sessions = 5,
    /// Audit events, by account and number.
    Audit = 6,
    /// Pairing mailboxes, by id.
    Pairings = 8,
    /// Enroll tokens, by token hash.
    Enrolls = 9,
}

const TABLES: [Table; 7] = [
    Table::Accounts,
    Table::Vaults,
    Table::Invites,
    Table::Sessions,
    Table::Audit,
    Table::Pairings,
    Table::Enrolls,
];

fn bytes(v: &Value, i: usize) -> &[u8] {
    v.at(i).and_then(Value::as_bytes).unwrap()
}

impl Table {
    fn key(self, e: &Value) -> Vec<u8> {
        match self {
            Table::Audit => [bytes(e, 0), &encode(e.at(1).unwrap())].concat(),
            _ => bytes(e, 0).to_vec(),
        }
    }

    /// The account an entry belongs to; invitations belong to none.
    fn owner(self, e: &Value) -> Option<&[u8]> {
        match self {
            Table::Invites => None,
            Table::Accounts | Table::Audit => Some(bytes(e, 0)),
            _ => Some(bytes(e, 1)),
        }
    }

    /// Whether the entry's time is up, so that the server may drop it.
    fn expired(self, e: &Value, now: u64) -> bool {
        let at = match self {
            Table::Sessions | Table::Pairings => 3,
            Table::Enrolls => 2,
            _ => return false,
        };
        e.at(at).and_then(Value::as_uint).unwrap() <= now
    }
}

/// Who a token stands for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Principal {
    /// The account.
    pub account: Vec<u8>,
    /// The device of a session; an enroll token has none.
    pub device: Option<Vec<u8>>,
}

/// One state of the server.
pub struct State {
    /// The snapshot.
    pub bytes: Vec<u8>,
    root: Value,
    now: u64,
    /// Which accounts hold which 16-byte ids.
    ids: OnceCell<BTreeMap<Vec<u8>, BTreeSet<Vec<u8>>>>,
}

/// Collects the 16-byte strings of a tree.
pub fn collect(v: &Value, out: &mut Vec<Vec<u8>>) {
    match v {
        Value::Bytes(b) if b.len() == 16 => out.push(b.clone()),
        Value::Array(a) => a.iter().for_each(|v| collect(v, out)),
        Value::Map(m) => m.iter().for_each(|(k, v)| {
            collect(k, out);
            collect(v, out);
        }),
        Value::Embedded { inner, .. } => collect(inner, out),
        _ => {}
    }
}

impl State {
    /// Reads a snapshot the server wrote at the time `now`.
    #[must_use]
    pub fn read(bytes: Vec<u8>, now: u64) -> Self {
        let root = decode(&bytes).unwrap();
        Self {
            bytes,
            root,
            now,
            ids: OnceCell::new(),
        }
    }

    /// The entries of a table.
    #[must_use]
    pub fn table(&self, t: Table) -> &[Value] {
        self.root.at(t as usize).unwrap().as_array().unwrap()
    }

    fn find(&self, t: Table, key: &[u8]) -> Option<&Value> {
        self.table(t).iter().find(|e| bytes(e, 0) == key)
    }

    /// The owner of a vault or mailbox.
    fn owner(&self, t: Table, key: &[u8]) -> Option<&[u8]> {
        self.find(t, key).and_then(|e| t.owner(e))
    }

    /// The accounts in which `device` is active.
    fn accounts_of(&self, device: &[u8]) -> Vec<Vec<u8>> {
        let active = |d: &Value| bytes(d, 0) == device && d.at(3) == Some(&Value::Bool(true));
        self.table(Table::Accounts)
            .iter()
            .filter(|a| a.at(7).unwrap().as_array().unwrap().iter().any(active))
            .map(|a| bytes(a, 0).to_vec())
            .collect()
    }

    /// Who `token` stands for, if it is good for anything.
    #[must_use]
    pub fn principal(&self, token: &[u8]) -> Option<Principal> {
        let key = h(token);
        if let Some(s) = self.find(Table::Sessions, &key) {
            let (account, device) = (bytes(s, 1).to_vec(), bytes(s, 2).to_vec());
            let good =
                s.at(3)?.as_uint()? >= self.now && self.accounts_of(&device).contains(&account);
            return good.then_some(Principal {
                account,
                device: Some(device),
            });
        }
        let e = self.find(Table::Enrolls, &key)?;
        (e.at(2)?.as_uint()? >= self.now).then(|| Principal {
            account: bytes(e, 1).to_vec(),
            device: None,
        })
    }

    /// The account a token names, also if it is expired or revoked.
    fn named(&self, token: &[u8]) -> Option<Vec<u8>> {
        let key = h(token);
        [Table::Sessions, Table::Enrolls]
            .iter()
            .find_map(|t| self.owner(*t, &key))
            .map(<[u8]>::to_vec)
    }

    /// Whether only accounts other than `account` hold `id`.
    fn foreign(&self, account: &[u8], id: &[u8]) -> bool {
        let ids = self.ids.get_or_init(|| {
            let mut ids: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
            for t in [Table::Accounts, Table::Vaults, Table::Pairings] {
                for e in self.table(t) {
                    let mut found = Vec::new();
                    collect(e, &mut found);
                    for id in found {
                        ids.entry(id)
                            .or_default()
                            .insert(t.owner(e).unwrap().to_vec());
                    }
                }
            }
            ids
        });
        ids.get(id).is_some_and(|who| !who.contains(account))
    }
}

/// An account without the "last seen" times of its devices, which every
/// authenticated request moves.
fn durable(e: &Value) -> Value {
    let mut e = e.clone();
    if let Value::Array(a) = &mut e
        && let Some(Value::Array(devices)) = a.get_mut(7)
    {
        for d in devices {
            if let Value::Array(d) = d {
                d[4] = Value::Null;
            }
        }
    }
    e
}

/// One changed entry of a state.
struct Change<'a> {
    table: Table,
    key: Vec<u8>,
    before: Option<&'a Value>,
    after: Option<&'a Value>,
}

impl Change<'_> {
    /// Whether it is an account or a vault, and more than "last seen".
    fn is_durable(&self) -> bool {
        match self.table {
            Table::Vaults => true,
            Table::Accounts => self.before.map(durable) != self.after.map(durable),
            _ => false,
        }
    }
}

fn changes<'a>(before: &'a State, after: &'a State) -> Vec<Change<'a>> {
    let mut out = Vec::new();
    if before.bytes == after.bytes {
        return out;
    }
    for table in TABLES {
        let (old, new) = (before.table(table), after.table(table));
        if old == new {
            continue;
        }
        let mut both: BTreeMap<Vec<u8>, (Option<&Value>, Option<&Value>)> = BTreeMap::new();
        for e in old {
            both.entry(table.key(e)).or_default().0 = Some(e);
        }
        for e in new {
            both.entry(table.key(e)).or_default().1 = Some(e);
        }
        out.extend(
            both.into_iter()
                .filter(|(_, (a, b))| a != b)
                .map(|(key, (before, after))| Change {
                    table,
                    key,
                    before,
                    after,
                }),
        );
    }
    out
}

/// Whether two states hold the same accounts and vaults.
#[must_use]
pub fn unchanged(before: &State, after: &State) -> bool {
    !changes(before, after).iter().any(Change::is_durable)
}

/// The token of an `Authorization` value.
fn token_of(r: &Req) -> Option<Vec<u8>> {
    unb64url(r.auth.as_deref()?.strip_prefix("PassReach ")?)
}

/// A field of a request or an answer.
fn field(v: Option<&Value>, k: u64) -> Option<&[u8]> {
    v?.get(k)?.as_bytes()
}

/// The entry of `POST /v1/account/chain` or the first of a restore.
fn chain_entry(e: &Endpoint, body: Option<&Value>) -> Option<Entry> {
    let v = body?.get(1)?;
    let v = if e.pattern == "/v1/account/restore" {
        v.at(0)?
    } else {
        v
    };
    Entry::parse(v).ok()
}

/// What a request did: the answer and the states around it.
pub struct Outcome<'a> {
    /// The endpoint, if the request names one.
    pub endpoint: Option<&'static Endpoint>,
    /// The status.
    pub status: u16,
    /// The body of the answer, if it is CBOR.
    pub answer: Option<&'a Value>,
    /// The state before.
    pub before: &'a State,
    /// The state after.
    pub after: &'a State,
}

impl Outcome<'_> {
    fn success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    fn is(&self, method: &str, pattern: &str) -> bool {
        self.endpoint
            .is_some_and(|e| (e.method, e.pattern) == (method, pattern))
    }

    /// Checks one request.
    pub fn check(&self, s: &mut Session, r: &Req) {
        let name = format!("{} {} -> {}", r.method, r.target, self.status);
        let sent = decode(&r.body).ok();
        let sent = sent.as_ref();
        let asked = self.asked(s, sent);
        if self.success() {
            let e = self.endpoint.expect("success only on an endpoint");
            if e.auth.is_token() {
                let p = token_of(r).and_then(|t| self.before.principal(&t));
                let p = p.unwrap_or_else(|| panic!("{name} without a valid token"));
                self.check_caller(s, r, e, sent, &p, &name);
            } else {
                self.check_login(s, sent, &name);
            }
        }
        self.check_changes(r, sent, asked, &name);
    }

    /// The account whose identity challenge a device login answers: the way in
    /// for a device the restored server does not know (ADR 0798).
    fn asked(&self, s: &Session, sent: Option<&Value>) -> Option<Vec<u8>> {
        if !self.is("POST", "/v1/auth/device") {
            return None;
        }
        let (identity, account) = s.challenges.get(field(sent, 2)?)?;
        identity.then(|| account.clone())
    }

    /// A success of `p` on a token endpoint.
    fn check_caller(
        &self,
        s: &mut Session,
        r: &Req,
        e: &Endpoint,
        sent: Option<&Value>,
        p: &Principal,
        name: &str,
    ) {
        let chain = self.is("POST", "/v1/account/chain");
        // With an enrolment token a commit is only kept (503); a success says
        // that the vault has it already, and nothing changes (ADR 0797).
        let known = p.device.is_none() && self.is("POST", "/v1/vaults/*/commits");
        assert!(
            p.device.is_some() || chain || known && self.before.bytes == self.after.bytes,
            "{name}: an enroll token used as a session"
        );
        if chain {
            let entry = chain_entry(e, sent).unwrap();
            assert_eq!(entry.account[..], p.account, "{name}: a foreign chain");
            assert_eq!(
                entry.typ == "device_add_recovery",
                p.device.is_none(),
                "{name}: {} with the wrong kind of token",
                entry.typ
            );
        }
        let token = token_of(r).unwrap();
        if (p.device.is_none() && !known) || self.is("POST", "/v1/auth/logout") {
            assert_eq!(self.after.named(&token), None, "{name}: token not spent");
        }
        let account = self.before.find(Table::Accounts, &p.account).unwrap();
        let writes = [
            ("POST", "/v1/account/chain"),
            ("PUT", "/v1/account/envelope"),
            ("PUT", "/v1/account/rekey"),
            ("PUT", "/v1/account/recovery"),
        ];
        assert!(
            account.at(14).unwrap().is_null()
                || !writes.iter().any(|(m, p)| self.is(m, p))
                || unchanged(self.before, self.after),
            "{name} in the restore phase"
        );
        if self.is("PUT", "/v1/account/verifiers") {
            // Verifier, hash of its envelope; the envelope in the state.
            for (verifier, named, envelope) in [(1, 3, 2), (2, 4, 4)] {
                if field(sent, verifier).is_some() {
                    let stored = h(&encode(account.at(envelope).unwrap()));
                    assert_eq!(field(sent, named), Some(&stored[..]), "{name}: a late device");
                }
            }
        }
        // What the request names belongs to the caller.
        let path = r.target.split('?').next().unwrap();
        let id = path.split('/').nth(3).and_then(unhex);
        let mine = |owner: Option<&[u8]>| {
            assert_eq!(owner, Some(&p.account[..]), "{name}: not the caller's");
        };
        if e.pattern.starts_with("/v1/vaults/*") {
            mine(self.before.owner(Table::Vaults, &id.unwrap()));
        } else if e.pattern == "/v1/pairing/*/payload" {
            let mailbox = self.before.find(Table::Pairings, &id.unwrap()).unwrap();
            mine(Table::Pairings.owner(mailbox));
            assert_eq!(Some(bytes(mailbox, 2)), p.device.as_deref(), "{name}");
        } else if e.pattern.starts_with("/v1/blobs/*") {
            mine(s.blobs.get(&id.unwrap()).map(Vec::as_slice));
        } else if e.pattern == "/v1/blobs" {
            mine(self.before.owner(Table::Vaults, field(sent, 2).unwrap()));
            let blob = field(sent, 1).unwrap().to_vec();
            let owner = s.blobs.entry(blob).or_insert_with(|| p.account.clone());
            mine(Some(owner));
        }
        if let Some(v) = self.answer {
            let mut ids = Vec::new();
            collect(v, &mut ids);
            for id in ids {
                assert!(
                    !self.before.foreign(&p.account, &id),
                    "{name}: the answer holds an id of another account"
                );
            }
        }
    }

    /// A success on an endpoint without a token.
    fn check_login(&self, s: &mut Session, sent: Option<&Value>, name: &str) {
        let subject = field(sent, 1);
        let nonce = field(sent, 2);
        if self.is("POST", "/v1/auth/challenge") || self.is("POST", "/v1/auth/identity-challenge") {
            let nonce = field(self.answer, 1).unwrap().to_vec();
            let identity = self.is("POST", "/v1/auth/identity-challenge");
            s.nonce = Some(nonce.clone());
            s.challenges
                .insert(nonce, (identity, subject.unwrap().to_vec()));
            return;
        }
        let device = self.is("POST", "/v1/auth/device");
        let identity = self.is("POST", "/v1/auth/identity");
        let mut kept = false;
        if device || identity {
            // The nonce is one this server gave to this subject, unused. A
            // device may also answer the identity challenge of an account: it
            // gets an enrolment token of that account, never a session.
            let challenge = s.challenges.remove(nonce.unwrap());
            if let (true, Some((true, account))) = (device, &challenge) {
                let p = self.after.principal(field(self.answer, 1).unwrap());
                let p = p.unwrap();
                assert_eq!((&p.account, &p.device), (account, &None), "{name}");
                kept = true;
            } else {
                assert_eq!(
                    challenge,
                    Some((identity, subject.unwrap().to_vec())),
                    "{name}: a login over a wrong nonce"
                );
            }
            // Nobody here can sign: the harness has no device or identity
            // key, and the recorded signatures are over other nonces.
            assert!(!s.verify, "{name}: a login with a forged signature");
            let sig = field(sent, 3).unwrap();
            assert!(sig.iter().any(|b| *b != 0), "{name}: an empty signature");
        } else if !self.is("POST", "/v1/auth/emergency-kit") {
            return;
        }
        if kept {
            return;
        }
        let token = field(self.answer, 1).unwrap();
        let p = self.after.principal(token).unwrap();
        if device {
            assert_eq!(p.device.as_deref(), subject, "{name}: another device");
            assert!(
                self.before
                    .accounts_of(subject.unwrap())
                    .contains(&p.account),
                "{name}: not an active device"
            );
            return;
        }
        assert_eq!(
            (Some(&p.account[..]), &p.device),
            (subject, &None),
            "{name}"
        );
        // The secret is the one the server keeps a verifier of: field 2 of
        // the kit login (verifier 5), field 4 of the identity login (6).
        let (secret, at) = if identity { (4, 6) } else { (2, 5) };
        let account = self.before.find(Table::Accounts, &p.account).unwrap();
        let pepper = self.before.root.at(1).and_then(Value::as_bytes).unwrap();
        assert_eq!(
            account.at(at).unwrap().as_bytes(),
            Some(&hmac_sha512(pepper, field(sent, secret).unwrap())[..]),
            "{name}: a login with a wrong secret"
        );
        if identity {
            assert!(!account.at(4).unwrap().is_null(), "{name}: no recovery");
        }
        s.valid_login = true;
    }

    /// The accounts the request may change something of.
    fn actors(&self, r: &Req, sent: Option<&Value>) -> Vec<Vec<u8>> {
        let Some(e) = self.endpoint else {
            return Vec::new();
        };
        let one = |a: Option<&[u8]>| a.map(<[u8]>::to_vec).into_iter().collect();
        match e.pattern {
            _ if e.auth.is_token() => token_of(r)
                .and_then(|t| self.before.named(&t))
                .into_iter()
                .collect(),
            "/v1/accounts" if self.success() => one(field(self.answer, 1)),
            // Failed logins are in the account's audit log. A device that
            // is no longer active still names its account there.
            "/v1/auth/device" => {
                let device = field(sent, 1).unwrap_or_default();
                self.before
                    .table(Table::Accounts)
                    .iter()
                    .filter(|a| {
                        let devices = a.at(7).unwrap().as_array().unwrap();
                        devices.iter().any(|d| bytes(d, 0) == device)
                    })
                    .map(|a| bytes(a, 0).to_vec())
                    .collect()
            }
            "/v1/auth/emergency-kit" | "/v1/auth/identity" => one(field(sent, 1)),
            "/v1/account/restore" => chain_entry(e, sent)
                .map(|e| e.account.to_vec())
                .into_iter()
                .collect(),
            _ => Vec::new(),
        }
    }

    fn check_changes(&self, r: &Req, sent: Option<&Value>, asked: Option<Vec<u8>>, name: &str) {
        let changes = changes(self.before, self.after);
        if changes.is_empty() {
            return;
        }
        let mut actors = self.actors(r, sent);
        // Its attempts are in that account's audit log, its token too.
        let by_kept_chain = asked.is_some();
        actors.extend(asked);
        let path = r.target.split('?').next().unwrap();
        for c in changes {
            let t = c.table;
            assert!(
                !c.is_durable() || (self.success() && r.method != "GET"),
                "{name} changed an account or a vault"
            );
            if c.after.is_none() && c.before.is_some_and(|e| t.expired(e, self.before.now)) {
                continue;
            }
            if t == Table::Invites {
                assert!(
                    self.is("POST", "/v1/accounts")
                        && self.success()
                        && field(sent, 1).is_some_and(|x| h(x)[..] == c.key[..]),
                    "{name} changed an invitation"
                );
                continue;
            }
            if c.before.is_none() {
                let granted = match t {
                    Table::Accounts => self.is("POST", "/v1/accounts"),
                    Table::Vaults => {
                        self.is("POST", "/v1/accounts") || self.is("POST", "/v1/vaults")
                    }
                    Table::Sessions => {
                        self.is("POST", "/v1/auth/device")
                            && field(self.answer, 1).is_some_and(|x| h(x)[..] == c.key[..])
                    }
                    Table::Enrolls => {
                        (self.is("POST", "/v1/auth/emergency-kit")
                            || self.is("POST", "/v1/auth/identity")
                            || by_kept_chain)
                            && field(self.answer, 1).is_some_and(|x| h(x)[..] == c.key[..])
                    }
                    Table::Pairings => self.is("POST", "/v1/pairing"),
                    Table::Audit | Table::Invites => true,
                };
                assert!(granted, "{name} created an entry of {t:?}");
            }
            // A mailbox is open to whoever knows its id.
            let mailbox = t == Table::Pairings
                && self
                    .endpoint
                    .is_some_and(|e| !e.auth.is_token() && e.pattern.starts_with("/v1/pairing/*"))
                && path.split('/').nth(3).and_then(unhex) == Some(c.key.clone())
                && c.after
                    .is_none_or(|a| c.before.is_some_and(|b| (0..4).all(|i| a.at(i) == b.at(i))));
            for e in [c.before, c.after].into_iter().flatten() {
                let owner = t.owner(e).unwrap();
                assert!(
                    mailbox || actors.iter().any(|a| a == owner),
                    "{name} changed an entry of {t:?} of another account"
                );
            }
        }
    }
}
