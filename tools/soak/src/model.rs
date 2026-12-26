// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What the test knows about the vault: every change a client announced
//! and whether it acknowledged it as saved. Three rules (docs/05 §2.5):
//!
//! 1. No value is lost. A value may leave the item only by a change whose
//!    author saw it, or with the item when it is deleted for good. A value
//!    that lost against a change made at the same time elsewhere must still
//!    be on every device: in the item, its password history or its conflict
//!    entries. Old revisions do not count: a device gets only the newest
//!    one of each page, and keeps 10. A replaced password may leave the
//!    history once 20 entries that are not older push it out.
//! 2. A change without an acknowledgement (its process was killed) excuses
//!    nothing unless there is a trace of it: then its new value counts like
//!    an acknowledged one, else the old value must still be there.
//! 3. An item only one device changed since the last checkpoint is exactly
//!    what these changes make of it, worked out here and not taken from the
//!    client; a deletion holds unless another device wrote the item since.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::audit::{Audit, AuditItem, Rev};

/// Entries a password history holds (`spec/protocol.md` §7.1).
const HISTORY: usize = 20;

type Fields = BTreeSet<(String, String)>;

#[derive(Clone, Debug)]
struct Known {
    client: String,
    field: String,
    item: Option<String>,
    acknowledged: bool,
}

/// An item as a user sees it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Shown {
    fields: Fields,
    trashed: bool,
    archived: bool,
    favorite: bool,
}

impl Shown {
    fn of_line(v: &Value) -> Option<Self> {
        v.is_object().then(|| Self {
            fields: pairs(&v["tokens"]).collect(),
            trashed: v["trashed"] == true,
            archived: v["archived"] == true,
            favorite: v["favorite"] == true,
        })
    }

    /// `None` for an item deleted for good.
    fn of_audit(i: &AuditItem) -> Option<Self> {
        (!i.deleted).then(|| Self {
            fields: i.fields.clone(),
            trashed: i.trashed,
            archived: i.archived,
            favorite: i.favorite,
        })
    }
}

/// One announced change.
#[derive(Clone, Debug)]
struct Op {
    id: u64,
    client: String,
    kind: String,
    item: Option<String>,
    /// The committed revision the device had (0: not committed yet).
    base: u64,
    /// The item as the device showed it before the change.
    before: Option<Shown>,
    sets: Vec<(String, String)>,
    /// The new state of a flag (archive, favourite).
    to: bool,
    /// The revision that is brought back.
    restores: u64,
    /// After a kill during the return to an old revision: the item as the
    /// device showed it when it was open again, if that was not sent yet.
    unsent: Option<Shown>,
    acknowledged: bool,
}

/// Something that must not happen.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    /// The kind (stable, for known-bug lists).
    pub kind: &'static str,
    /// Details.
    pub detail: String,
}

impl Finding {
    /// A finding.
    pub fn new(kind: &'static str, detail: impl Into<String>) -> Self {
        Self {
            kind,
            detail: detail.into(),
        }
    }
}

/// The result of a check.
#[derive(Debug, Default)]
pub struct Checked {
    /// What must not happen.
    pub findings: Vec<Finding>,
    /// Items whose exact state could be checked (rule 3).
    pub exact: u64,
}

/// The model of one account.
#[derive(Debug, Default)]
pub struct Model {
    values: BTreeMap<String, Known>,
    ops: BTreeMap<u64, Op>,
    /// The changes whose author saw a value and replaced or deleted it. The
    /// lines of the devices arrive device by device, so a value may be
    /// replaced here before it is known.
    replaced_by: BTreeMap<String, Vec<u64>>,
    /// The acknowledged changes that brought an old revision back.
    restores: BTreeSet<u64>,
    /// Values overwritten by an edit that began at an older revision.
    clobbered: BTreeSet<String>,
    /// Values a device showed at some time: they were saved.
    shown: BTreeSet<String>,
    /// The changes since the last check, in the order of each device.
    recent: Vec<u64>,
    /// The items at the last check.
    pub items: BTreeMap<String, AuditItem>,
    /// Pushes under way or just answered, by client, and whether they were
    /// answered.
    pushes: BTreeMap<String, bool>,
    /// Pushes whose answer was lost.
    pub lost_pushes: u64,
    /// Acknowledged changes by kind.
    pub acknowledged: BTreeMap<String, u64>,
}

fn pairs(v: &Value) -> impl Iterator<Item = (String, String)> + '_ {
    v.as_array()
        .into_iter()
        .flatten()
        .filter_map(|p| Some((p[0].as_str()?.to_owned(), p[1].as_str()?.to_owned())))
}

/// The devices' stores, prepared for the questions of [`Model::check`].
struct Stores<'a> {
    /// The current items (the same on all devices, see `soak::compare`).
    items: &'a BTreeMap<String, AuditItem>,
    /// Every revision any device holds.
    revs: BTreeMap<&'a str, BTreeMap<u64, &'a Rev>>,
    /// Where a value was ever committed: item and first revision.
    committed: BTreeMap<&'a str, (&'a str, u64)>,
    /// Values that exist today, or went with their deleted item.
    found: BTreeSet<&'a str>,
}

impl<'a> Stores<'a> {
    fn new(devices: &[&'a Audit]) -> Option<Self> {
        let items = &devices.first()?.items;
        let mut s = Self {
            items,
            revs: BTreeMap::new(),
            committed: BTreeMap::new(),
            found: items
                .values()
                .flat_map(|i| &i.body)
                .map(String::as_str)
                .collect(),
        };
        for (id, past) in devices.iter().flat_map(|a| &a.past) {
            // Whoever deletes an item for good deletes its conflict entries
            // and history too. If a change made elsewhere brings the item
            // back, it comes as that device had it. The fields do not count
            // here: a deletion must not win against a value its author
            // never saw.
            s.found.extend(past.deleted.iter().map(String::as_str));
            let revs = s.revs.entry(id).or_default();
            for (n, rev) in &past.revs {
                // A page names every commit but holds only the newest
                // record of an item; another device may have the others.
                if rev.item.is_some() || !revs.contains_key(n) {
                    revs.insert(*n, rev);
                }
            }
        }
        for (id, revs) in &s.revs {
            for (n, rev) in revs {
                for t in rev.item.iter().flat_map(|i| &i.body) {
                    s.committed.entry(t).or_insert((id, *n));
                }
            }
        }
        Some(s)
    }

    /// The revisions of the item of `op` after the one its device had.
    fn since(&self, op: &Op) -> impl Iterator<Item = &'a Rev> {
        let item = op.item.as_deref().and_then(|i| self.revs.get(i));
        let after = op.base + 1;
        item.into_iter()
            .flat_map(move |r| r.range(after..).map(|(_, r)| *r))
    }

    /// Whether the password history of `item` is full.
    fn full(&self, item: &str) -> bool {
        let home = self.items.get(item);
        home.is_some_and(|i| i.history.len() >= HISTORY)
    }

    /// When the password `t` of `item` was last replaced, as the history of
    /// a revision says; `None` if it is not known to have got there.
    fn replaced_at(&self, item: &str, t: &str) -> Option<u64> {
        let revs = self.revs.get(item)?;
        let items = || {
            revs.iter()
                .filter_map(|(n, r)| Some((*n, r.item.as_ref()?)))
        };
        let current = |i: &AuditItem| i.fields.iter().any(|(f, x)| f == "password" && x == t);
        // An entry the password already had when it was the current one says
        // nothing about its last replacement.
        let last = items().rfind(|(_, i)| current(i));
        let before = last.map_or(&[][..], |(_, i)| &i.history);
        let after = last.map_or(0, |(n, _)| n + 1);
        items()
            .filter(|(n, _)| *n >= after)
            .flat_map(|(_, i)| &i.history)
            .filter(|h| h.0 == t && !before.contains(h))
            .map(|h| h.1)
            .max()
    }

    /// Whether the limit of the password history accounts for the absence of
    /// the password `t`: it was there, and 20 entries are not older.
    fn pushed_out(&self, item: &str, t: &str) -> bool {
        let history = self.items.get(item).map_or(&[][..], |i| &i.history);
        let at = self.replaced_at(item, t);
        self.full(item) && at.is_some_and(|at| history.iter().all(|h| h.1 >= at))
    }

    fn tombstone_since(&self, op: &Op, by: Option<&str>) -> bool {
        self.since(op).any(|r| {
            r.item.as_ref().is_some_and(|i| i.deleted) && by.is_none_or(|by| r.author == by)
        })
    }

    /// Whether the revision the device of `op` had holds the value `t`.
    fn in_base(&self, op: &Op, t: &str) -> bool {
        let revs = op.item.as_deref().and_then(|i| self.revs.get(i));
        let base = revs.and_then(|r| r.get(&op.base)?.item.as_ref());
        base.is_some_and(|i| i.body.contains(t))
    }

    fn other_since(&self, op: &Op) -> bool {
        self.since(op).any(|r| r.author != op.client)
    }

    /// The content of the revision `op` brought back.
    fn restored(&self, op: &Op) -> Option<&'a AuditItem> {
        let revs = self.revs.get(op.item.as_deref()?)?;
        revs.get(&op.restores)?.item.as_ref().filter(|i| !i.deleted)
    }
}

impl Model {
    /// Takes in one line of client `client`.
    pub fn event(&mut self, client: &str, line: &Value) {
        if line["intent"].is_object() {
            self.intent(client, &line["intent"]);
        } else if line["done"]["id"].is_u64() {
            self.done(&line["done"]);
        } else if line["reopened"]["unsent"] == true {
            let id = line["reopened"]["id"].as_u64().unwrap_or_default();
            if let Some(op) = self.ops.get_mut(&id) {
                op.unsent = Shown::of_line(&line["reopened"]["item"]);
            }
        } else if line["push"].is_array() {
            // The next push: the client took in the last answer.
            self.settle(client);
            self.pushes.insert(client.to_owned(), false);
        } else if line["push_answered"] == true {
            if let Some(answered) = self.pushes.get_mut(client) {
                *answered = true;
            }
        } else if line["push_refused"] == true {
            self.pushes.remove(client);
        } else if line["push_lost"] == true || line["killed"] == true {
            // Killed: an answer may have come, but not reached the disk.
            self.lost_pushes += u64::from(self.pushes.remove(client).is_some());
        } else if line["done"]["pushed"].is_u64() {
            self.settle(client);
        }
    }

    /// The client went on after its last push.
    fn settle(&mut self, client: &str) {
        self.lost_pushes += u64::from(self.pushes.remove(client) == Some(false));
    }

    fn intent(&mut self, client: &str, i: &Value) {
        let op = Op {
            id: i["id"].as_u64().unwrap_or_default(),
            client: client.to_owned(),
            kind: i["kind"].as_str().unwrap_or_default().to_owned(),
            item: i["item"].as_str().map(str::to_owned),
            base: i["before"]["revision"].as_u64().unwrap_or_default(),
            before: Shown::of_line(&i["before"]),
            sets: pairs(&i["sets"]).collect(),
            to: i["to"] == true,
            restores: i["restores"].as_u64().unwrap_or_default(),
            unsent: None,
            acknowledged: false,
        };
        for (field, t) in &op.sets {
            self.values.insert(
                t.clone(),
                Known {
                    client: client.to_owned(),
                    field: field.clone(),
                    item: op.item.clone(),
                    acknowledged: false,
                },
            );
        }
        let mut replaced: BTreeSet<String> = pairs(&i["seen"]).map(|(_, t)| t).collect();
        if op.kind == "delete" {
            // The deleting device gives up all it wrote to the item, also
            // values that only its own unsent merge still held.
            let mine = |k: &Known| k.item == op.item && k.client == client;
            let given_up = self.values.iter().filter(|(_, k)| mine(k));
            replaced.extend(given_up.map(|(t, _)| t.clone()));
        }
        for t in replaced {
            self.replaced_by.entry(t).or_default().push(op.id);
        }
        self.clobbered.extend(pairs(&i["clobbers"]).map(|(_, t)| t));
        self.shows(&op.before);
        self.recent.push(op.id);
        self.ops.insert(op.id, op);
    }

    fn shows(&mut self, item: &Option<Shown>) {
        let fields = item.iter().flat_map(|s| &s.fields);
        self.shown.extend(fields.map(|(_, t)| t.clone()));
    }

    fn done(&mut self, d: &Value) {
        let id = d["id"].as_u64().unwrap_or_default();
        let Some(op) = self.ops.get_mut(&id).filter(|op| !op.acknowledged) else {
            return;
        };
        op.acknowledged = true;
        op.item = d["item"].as_str().map(str::to_owned);
        for (_, t) in &op.sets {
            if let Some(k) = self.values.get_mut(t) {
                k.acknowledged = true;
                k.item.clone_from(&op.item);
            }
        }
        if op.kind == "revision" {
            self.restores.insert(id);
        }
        *self.acknowledged.entry(op.kind.clone()).or_default() += 1;
        self.shows(&Shown::of_line(&d["now"]));
    }

    /// Whether `op` accounts for the disappearance of the value `t`, which
    /// its author saw and gave up.
    fn accounts_for(&self, op: &Op, t: &str, k: &Known, s: &Stores<'_>) -> bool {
        let trace =
            |t: &str| s.committed.contains_key(t) || s.found.contains(t) || self.shown.contains(t);
        // Values only the deleting device had: never sent, or brought back
        // from an old revision and not sent since.
        let unsent = || {
            let shown = op.before.iter().flat_map(|b| &b.fields);
            let back = shown.into_iter().any(|(_, x)| x == t) && !s.in_base(op, t);
            back || (k.client == op.client && !s.committed.contains_key(t))
        };
        match op.kind.as_str() {
            // An item that was never committed leaves no tombstone. A
            // deletion that met a change made elsewhere is dropped, and with
            // it what only the deleting device had.
            "delete" if op.base == 0 => true,
            "delete" if op.acknowledged => unsent() || s.tombstone_since(op, None),
            "delete" => s.tombstone_since(op, Some(&op.client)) || (unsent() && s.other_since(op)),
            _ if op.acknowledged => true,
            "revision" => {
                let Some(old) = s.restored(op) else {
                    return false;
                };
                // The device has the old content as an unsent change. If it
                // had lost its unsent changes, it would show the committed
                // content, which can be the same, but as sent.
                if op.unsent.as_ref().is_some_and(|i| i.fields == old.fields) {
                    return true;
                }
                let later = |o: &&Op| o.id > op.id && o.client == op.client && o.item == op.item;
                let traced = |pair: &(String, String)| {
                    let shows = |o: &Op| o.before.as_ref().is_some_and(|b| b.fields.contains(pair));
                    let has = |r: &Rev| r.item.as_ref().is_some_and(|i| i.body.contains(&pair.1));
                    self.ops.values().filter(later).any(shows)
                        || s.since(op).any(|r| r.author == op.client && has(r))
                };
                let mut new = old.fields.iter().filter(|(f, _)| *f == k.field);
                // The content comes back in one write: a trace of another
                // field will do, if only this change can have left it. A
                // field that is again as in the base leaves none when it is
                // merged with a change made elsewhere.
                let known = |pair: &(String, String)| {
                    let shown = op.before.as_ref().is_some_and(|b| b.fields.contains(pair));
                    shown || s.in_base(op, &pair.1)
                };
                new.all(traced) || old.fields.iter().any(|p| !known(p) && traced(p))
            }
            _ => op.sets.iter().any(|(_, new)| trace(new)),
        }
    }

    /// Whether the device that brought the value `t` back with `restore`
    /// deleted the item for good afterwards. As with what it wrote itself,
    /// `t` may by then have been in a conflict entry of its own unsent merge,
    /// which neither the device's lines nor a revision show.
    fn deleted_after(&self, restore: &Op, t: &str, s: &Stores<'_>) -> bool {
        let sent = s.since(restore).any(|r| {
            let there = r.item.as_ref().is_some_and(|i| i.body.contains(t));
            r.author == restore.client && there
        });
        let same = |o: &&Op| o.client == restore.client && o.item == restore.item;
        self.ops
            .values()
            .filter(|o| o.kind == "delete" && o.id > restore.id)
            .filter(same)
            .any(|o| {
                let by = (!o.acknowledged).then_some(o.client.as_str());
                s.tombstone_since(o, by) || (!sent && (o.acknowledged || s.other_since(o)))
            })
    }

    /// Whether `op` came before `restore` (or is it) for the device that
    /// brought the old revision back, and so says nothing about the value
    /// after it.
    fn is_before(&self, op: &Op, restore: &Op, s: &Stores<'_>) -> bool {
        if op.client == restore.client {
            return op.id <= restore.id;
        }
        op.sets.iter().any(|(_, t)| {
            let at = s.committed.get(t.as_str());
            at.is_some_and(|(_, rev)| *rev <= restore.base)
        })
    }

    /// Checks the devices' audits once all are in step (the current items
    /// are then the same on all, see `soak::compare`), and starts the next
    /// span between two checks.
    pub fn check(&mut self, devices: &[&Audit]) -> Checked {
        let mut out = Checked::default();
        let Some(s) = Stores::new(devices) else {
            return out;
        };
        for client in self.pushes.keys().cloned().collect::<Vec<_>>() {
            self.settle(&client);
        }
        self.values(&s, &mut out);
        self.exact(&s, &mut out);
        self.recent.clear();
        self.items.clone_from(s.items);
        out
    }

    /// Rules 1 and 2.
    fn values(&self, s: &Stores<'_>, out: &mut Checked) {
        // Values an old revision brought back count as set again.
        let mut again: BTreeMap<&str, Vec<&Op>> = BTreeMap::new();
        for op in self.restores.iter().filter_map(|id| self.ops.get(id)) {
            for (_, t) in s.restored(op).iter().flat_map(|i| &i.fields) {
                again.entry(t).or_default().push(op);
            }
        }
        for (t, k) in &self.values {
            // Without an acknowledgement a value counts too once it was sent
            // or a device showed it after its restart.
            let saved =
                k.acknowledged || s.committed.contains_key(t.as_str()) || self.shown.contains(t);
            if !saved || s.found.contains(t.as_str()) {
                continue;
            }
            let ids = self.replaced_by.get(t).into_iter().flatten();
            let by: Vec<&Op> = ids
                .filter_map(|id| self.ops.get(id))
                .filter(|op| self.accounts_for(op, t, k, s))
                .collect();
            // The changes that brought the value back and that nothing after
            // them accounts for.
            let again = again.get(t.as_str()).into_iter().flatten();
            let open: Vec<&&Op> = again
                .filter(|r| by.iter().all(|op| self.is_before(op, r, s)))
                .filter(|r| !self.deleted_after(r, t, s))
                .collect();
            let accounted = !by.is_empty() && open.is_empty();
            let what = format!(
                "{} {t} by {} (item {})",
                k.field,
                k.client,
                k.item.as_deref().unwrap_or("?")
            );
            let id = k.item.as_deref().unwrap_or_default();
            if k.field == "password" && s.pushed_out(id, t) {
                continue;
            }
            let kind = if accounted {
                // Seen and replaced: may be gone, but a replaced password
                // stays in the password history until the limit accounts for
                // its absence. With a full history and no trace of it there
                // the test cannot tell.
                let home = s.items.get(id);
                // So does one that the return to an old revision replaced.
                let edited = by
                    .iter()
                    .any(|op| matches!(op.kind.as_str(), "edit" | "stale" | "revision"));
                let deleted = by.iter().any(|op| op.kind == "delete");
                let kept = home.is_some_and(|i| !i.deleted)
                    && (!s.full(id) || s.replaced_at(id, t).is_some());
                if k.field != "password" || !edited || deleted || !kept {
                    continue;
                }
                "password-history"
            } else if self.clobbered.contains(t) {
                "stale-edit"
            } else if s.committed.contains_key(t.as_str()) {
                "lost-value"
            } else {
                "lost-write"
            };
            out.findings.push(Finding::new(kind, what));
        }
    }

    /// Rule 3.
    fn exact(&self, s: &Stores<'_>, out: &mut Checked) {
        let mut by_item: BTreeMap<&str, Vec<&Op>> = BTreeMap::new();
        for op in self.recent.iter().filter_map(|id| self.ops.get(id)) {
            // A killed client did not name the item it created.
            let created = || {
                op.sets
                    .iter()
                    .find_map(|(_, t)| s.committed.get(t.as_str()))
            };
            let item = op.item.as_deref().or_else(|| created().map(|(id, _)| *id));
            if let Some(item) = item {
                by_item.entry(item).or_default().push(op);
            }
        }
        for (id, ops) in by_item {
            let writers: BTreeSet<&str> = ops.iter().map(|op| op.client.as_str()).collect();
            let finding = if writers.len() == 1 {
                match self.follow(id, &ops, s) {
                    Ok(checked) => {
                        out.exact += u64::from(checked);
                        None
                    }
                    Err(f) => Some(f),
                }
            } else {
                // The item is back although no other device wrote it.
                let back = s.items.get(id).is_some_and(|i| !i.deleted);
                let undone = |op: &&&Op| {
                    op.kind == "delete" && op.acknowledged && back && !s.other_since(op)
                };
                ops.iter().find(undone).map(|op| {
                    let text = format!("item {id}, deleted by {}", op.client);
                    Finding::new("deletion-undone", text)
                })
            };
            out.findings.extend(finding);
        }
    }

    /// Works out what the changes `ops` of one device make of an item and
    /// compares it with what the device showed and with the stores; `false`
    /// if the test does not know enough.
    fn follow(&self, id: &str, ops: &[&Op], s: &Stores<'_>) -> Result<bool, Finding> {
        let known = self.items.get(id);
        let first = ops.first().filter(|op| op.kind != "create");
        // More than one state is possible after a kill.
        let mut states = vec![match known {
            Some(i) => Shown::of_audit(i),
            None => first.and_then(|op| op.before.clone()),
        }];
        let wrong = |states: &[Option<Shown>], got: &Option<Shown>, who: &str| {
            let undone = states.iter().all(Option::is_none) && got.is_some();
            let kind = match got {
                _ if undone => "deletion-undone",
                None => "item-lost",
                Some(_) => "own-edit-reverted",
            };
            Finding::new(kind, format!("item {id}: saved {states:?}, {who} {got:?}"))
        };
        for op in ops {
            if op.before.is_some() {
                if !states.contains(&op.before) {
                    return Err(wrong(&states, &op.before, "then the device showed"));
                }
                states.retain(|s| *s == op.before);
            }
            let mut next = Vec::new();
            for state in &states {
                match apply(op, state, s) {
                    Some(n) => next.push(n),
                    None => return Ok(false),
                }
            }
            if !op.acknowledged {
                next.append(&mut states);
            }
            next.dedup();
            states = next;
        }
        let now = s.items.get(id);
        let got = now.and_then(Shown::of_audit);
        if !states.contains(&got) {
            return Err(wrong(&states, &got, "now"));
        }
        // Nothing to merge: no new conflict entry.
        let conflicts = |i: Option<&AuditItem>| i.map_or(0, |i| i.conflicts);
        let new_item = known.is_none() && first.is_some();
        if got.is_some() && !new_item && conflicts(now) != conflicts(known) {
            let text = format!(
                "item {id}: {} conflict entries, {} before, but only one device changed it",
                conflicts(now),
                conflicts(known)
            );
            return Err(Finding::new("own-edit-reverted", text));
        }
        Ok(true)
    }
}

/// What `op` makes of an item; `None` if the test cannot tell.
fn apply(op: &Op, state: &Option<Shown>, s: &Stores<'_>) -> Option<Option<Shown>> {
    let mut n = state.clone().unwrap_or_default();
    match op.kind.as_str() {
        "delete" => return Some(None),
        "create" | "edit" | "stale" => {
            n.fields
                .retain(|(f, _)| !op.sets.iter().any(|(g, _)| g == f));
            n.fields.extend(op.sets.iter().cloned());
        }
        "trash" => n.trashed = true,
        "restore" => n.trashed = false,
        "archive" => n.archived = op.to,
        "favorite" => n.favorite = op.to,
        "revision" => {
            // The content and the favourite mark come back, the place stays.
            let old = s.restored(op)?;
            n.fields.clone_from(&old.fields);
            n.favorite = old.favorite;
        }
        _ => return None,
    }
    Some(Some(n))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Past;
    use crate::token::token;
    use serde_json::json;

    const FLAGS: [&str; 3] = ["trashed", "archived", "favorite"];

    /// An item whose field `field` holds the values `now`.
    fn item(field: &str, now: &[u64]) -> AuditItem {
        AuditItem {
            fields: now.iter().map(|n| (field.to_owned(), token(*n))).collect(),
            body: now.iter().map(|n| token(*n)).collect(),
            ..AuditItem::default()
        }
    }

    fn gone() -> AuditItem {
        AuditItem {
            deleted: true,
            ..AuditItem::default()
        }
    }

    /// The item as a device shows it at revision `rev`.
    fn before(rev: u64, i: &AuditItem) -> Value {
        json!({"revision": rev, "tokens": i.fields, "trashed": i.trashed,
               "archived": i.archived, "favorite": i.favorite})
    }

    /// Announces a change of item i1.
    fn intent(m: &mut Model, client: &str, id: u64, kind: &str, more: Value) {
        let mut i = json!({"id": id, "kind": kind, "item": "i1", "sets": [], "seen": []});
        for (k, v) in more.as_object().into_iter().flatten() {
            i[k] = v.clone();
        }
        m.event(client, &json!({"intent": i}));
    }

    fn ack(m: &mut Model, client: &str, id: u64) {
        let done = json!({"id": id, "item": "i1", "now": null});
        m.event(client, &json!({"done": done}));
    }

    fn create(m: &mut Model, client: &str, id: u64, field: &str, value: u64) {
        let sets = json!([[field, token(value)]]);
        intent(m, client, id, "create", json!({"item": null, "sets": sets}));
    }

    /// Announces the edit `old` -> `new` made at revision `rev`.
    fn edit(m: &mut Model, client: &str, id: u64, rev: u64, field: &str, old: u64, new: u64) {
        let more = json!({"before": before(rev, &item(field, &[old])),
                          "seen": [[field, token(old)]], "sets": [[field, token(new)]]});
        intent(m, client, id, "edit", more);
    }

    fn delete(m: &mut Model, client: &str, id: u64, rev: u64, shown: &AuditItem) {
        let more = json!({"before": before(rev, shown), "seen": shown.fields});
        intent(m, client, id, "delete", more);
    }

    /// A store with item i1 as `now` and its revisions 1, 2, ...
    fn audit(now: AuditItem, revs: &[(&str, AuditItem)]) -> Audit {
        let rev = |(n, (author, item)): (usize, &(&str, AuditItem))| {
            let author = (*author).to_owned();
            let item = Some(item.clone());
            (n as u64 + 1, Rev { author, item })
        };
        let past = Past {
            revs: revs.iter().enumerate().map(rev).collect(),
            deleted: BTreeSet::new(),
        };
        Audit {
            items: BTreeMap::from([("i1".to_owned(), now)]),
            past: BTreeMap::from([("i1".to_owned(), past)]),
            ..Audit::default()
        }
    }

    fn kinds(m: &mut Model, a: &Audit) -> Vec<&'static str> {
        m.check(&[a]).findings.iter().map(|f| f.kind).collect()
    }

    fn notes(now: &[u64]) -> AuditItem {
        item("notes", now)
    }

    /// Device a saved value 1, and all devices have it.
    fn saved(field: &str) -> Model {
        let mut m = Model::default();
        create(&mut m, "a", 1, field, 1);
        ack(&mut m, "a", 1);
        let one = item(field, &[1]);
        assert!(kinds(&mut m, &audit(one.clone(), &[("a", one)])).is_empty());
        m
    }

    /// Two devices replace value 1 at the same time.
    fn concurrent() -> Model {
        let mut m = saved("notes");
        edit(&mut m, "a", 2, 1, "notes", 1, 2);
        ack(&mut m, "a", 2);
        edit(&mut m, "b", 3, 1, "notes", 1, 3);
        ack(&mut m, "b", 3);
        m
    }

    #[test]
    fn a_concurrent_value_must_survive_somewhere() {
        // Value 1 was replaced knowingly; 2 and 3 must both be there.
        let revs = [("a", notes(&[1])), ("a", notes(&[2])), ("b", notes(&[3]))];
        let both = audit(notes(&[2, 3]), &revs);
        assert!(kinds(&mut concurrent(), &both).is_empty());
        let one = audit(notes(&[3]), &revs);
        assert_eq!(kinds(&mut concurrent(), &one), ["lost-value"]);
        let never = audit(notes(&[3]), &[("a", notes(&[1])), ("b", notes(&[3]))]);
        assert_eq!(kinds(&mut concurrent(), &never), ["lost-write"]);
    }

    #[test]
    fn the_order_in_which_devices_report_does_not_matter() {
        let mut m = Model::default();
        edit(&mut m, "b", 2, 1, "notes", 1, 2);
        ack(&mut m, "b", 2);
        create(&mut m, "a", 1, "notes", 1);
        ack(&mut m, "a", 1);
        let revs = [("a", notes(&[1])), ("b", notes(&[2]))];
        assert!(kinds(&mut m, &audit(notes(&[2]), &revs)).is_empty());
    }

    #[test]
    fn a_deletion_takes_the_values_of_the_item_along() {
        let revs = [
            ("a", notes(&[1])),
            ("a", notes(&[2])),
            ("b", notes(&[2, 3])),
            ("a", gone()),
        ];
        let all_gone = audit(gone(), &revs);
        assert_eq!(
            kinds(&mut concurrent(), &all_gone),
            ["lost-value", "lost-value"]
        );
        // One of the devices saw the deletion of the item with both values.
        let mut deleter = all_gone.clone();
        for p in deleter.past.values_mut() {
            p.deleted = BTreeSet::from([token(2), token(3)]);
        }
        let checked = concurrent().check(&[&all_gone, &deleter]);
        assert!(checked.findings.is_empty(), "{checked:?}");
    }

    #[test]
    fn a_kill_during_an_edit_leaves_the_old_or_the_new_value() {
        let one = ("a", notes(&[1]));
        let killed = || {
            let mut m = saved("notes");
            edit(&mut m, "a", 2, 1, "notes", 1, 2);
            m.event("a", &json!({"killed": true}));
            m
        };
        let old = audit(notes(&[1]), std::slice::from_ref(&one));
        assert!(kinds(&mut killed(), &old).is_empty());
        let new = audit(notes(&[2]), &[one.clone(), ("a", notes(&[2]))]);
        assert!(kinds(&mut killed(), &new).is_empty());
        // Neither: on no device, or with an empty field.
        assert_eq!(
            kinds(&mut killed(), &Audit::default()),
            ["lost-write", "item-lost"]
        );
        let empty = audit(notes(&[]), std::slice::from_ref(&one));
        assert!(kinds(&mut killed(), &empty).contains(&"lost-value"));
        // The new value was sent, so it counts from then on.
        let both_gone = audit(notes(&[]), &[one.clone(), ("a", notes(&[2]))]);
        assert!(kinds(&mut killed(), &both_gone).contains(&"lost-value"));
        // The same if the device showed it after its restart.
        let mut m = killed();
        let more = json!({"before": before(1, &notes(&[2])), "to": true});
        intent(&mut m, "a", 3, "favorite", more);
        let unsent = audit(notes(&[]), &[one]);
        assert!(kinds(&mut m, &unsent).contains(&"lost-write"));
    }

    #[test]
    fn a_kill_during_a_deletion_leaves_the_item_or_a_tombstone() {
        let one = ("a", notes(&[1]));
        let killed = || {
            let mut m = saved("notes");
            delete(&mut m, "a", 2, 1, &notes(&[1]));
            m
        };
        let there = audit(notes(&[1]), std::slice::from_ref(&one));
        assert!(kinds(&mut killed(), &there).is_empty());
        let deleted = audit(gone(), &[one.clone(), ("a", gone())]);
        assert!(kinds(&mut killed(), &deleted).is_empty());
        // Gone without a tombstone of that device.
        assert_eq!(kinds(&mut killed(), &Audit::default()), ["lost-write"]);
        let other = audit(gone(), &[one, ("b", gone())]);
        assert_eq!(kinds(&mut killed(), &other), ["lost-value"]);
    }

    #[test]
    fn a_value_brought_back_from_an_old_revision_counts_again() {
        let mut m = saved("notes");
        edit(&mut m, "a", 2, 1, "notes", 1, 2);
        ack(&mut m, "a", 2);
        let mut revs = vec![("a", notes(&[1])), ("a", notes(&[2]))];
        assert!(kinds(&mut m, &audit(notes(&[2]), &revs)).is_empty());
        let more = json!({"before": before(2, &notes(&[2])), "seen": notes(&[2]).fields,
                          "restores": 1});
        intent(&mut m, "a", 3, "revision", more);
        ack(&mut m, "a", 3);
        // A second device writes at the same time: value 1 may not go,
        // although it was replaced once.
        edit(&mut m, "b", 4, 2, "notes", 2, 4);
        ack(&mut m, "b", 4);
        revs.push(("b", notes(&[4])));
        assert_eq!(kinds(&mut m, &audit(notes(&[4]), &revs)), ["lost-value"]);
        assert!(kinds(&mut m, &audit(notes(&[4, 1]), &revs)).is_empty());
    }

    /// An item with the password `now`; its history has `old` (value and
    /// time).
    fn password(now: u64, old: &[(u64, u64)]) -> AuditItem {
        AuditItem {
            body: old.iter().map(|h| h.0).chain([now]).map(token).collect(),
            history: old.iter().map(|(n, time)| (token(*n), *time)).collect(),
            ..item("password", &[now])
        }
    }

    /// 20 entries with the values and times `from`, `from` + 1, ...
    fn twenty(from: u64) -> Vec<(u64, u64)> {
        (from..from + 20).map(|n| (n, n)).collect()
    }

    #[test]
    fn a_kill_during_a_restore_of_the_base_shows_after_the_restart() {
        // Value 2 replaced 1, unsent; the return to revision 1, the base,
        // is killed. Another device writes 3.
        let run = |shown: u64, unsent: bool| {
            let mut m = saved("notes");
            edit(&mut m, "a", 2, 1, "notes", 1, 2);
            ack(&mut m, "a", 2);
            let two = notes(&[2]);
            let more = json!({"before": before(1, &two), "seen": two.fields, "restores": 1});
            intent(&mut m, "a", 3, "revision", more);
            m.event("a", &json!({"killed": true}));
            let item = before(1, &notes(&[shown]));
            let line = json!({"id": 3, "item": item, "unsent": unsent});
            m.event("a", &json!({"reopened": line}));
            edit(&mut m, "b", 4, 1, "notes", 1, 3);
            ack(&mut m, "b", 4);
            let revs = [("a", notes(&[1])), ("b", notes(&[3]))];
            kinds(&mut m, &audit(notes(&[3]), &revs))
        };
        assert!(run(1, true).is_empty());
        // The device lost its unsent changes, or the restore was not saved
        // and the merge lost value 2.
        assert_eq!(run(1, false), ["lost-write"]);
        assert_eq!(run(2, true), ["lost-write"]);
    }

    #[test]
    fn a_value_brought_back_goes_with_the_item_its_device_deletes() {
        // Device b replaced 1 by 2. Device a brings 1 back, unsent, while b
        // writes 3: in the merge of a, value 1 is a conflict entry.
        let run = |deleter: Option<&str>, sent: bool| {
            let mut m = saved("notes");
            edit(&mut m, "b", 2, 1, "notes", 1, 2);
            ack(&mut m, "b", 2);
            let two = notes(&[2]);
            let more = json!({"before": before(2, &two), "seen": two.fields, "restores": 1});
            intent(&mut m, "a", 3, "revision", more);
            ack(&mut m, "a", 3);
            edit(&mut m, "b", 4, 2, "notes", 2, 3);
            ack(&mut m, "b", 4);
            let mut revs = vec![("a", notes(&[1])), ("b", two), ("b", notes(&[3]))];
            if sent {
                revs.push(("a", notes(&[1, 3])));
            }
            let Some(d) = deleter else {
                return kinds(&mut m, &audit(notes(&[3]), &revs));
            };
            delete(&mut m, d, 5, revs.len() as u64, &notes(&[3]));
            ack(&mut m, d, 5);
            revs.push((d, gone()));
            kinds(&mut m, &audit(gone(), &revs))
        };
        assert!(run(Some("a"), false).is_empty());
        // Nobody deleted it, or a device that never had value 1.
        assert_eq!(run(None, false), ["lost-value"]);
        assert_eq!(run(None, true), ["lost-value"]);
        assert_eq!(run(Some("b"), false), ["lost-value"]);
    }

    #[test]
    fn a_kill_during_a_restore_leaves_a_trace_in_any_field() {
        // Value 2 replaced 1, unsent; then revision 1 is brought back, killed.
        // Another device replaced 1 as well: the merge takes its value.
        let two = |name: u64, notes: u64| {
            let fields = [("name", name), ("notes", notes)];
            let fields: Fields = fields
                .iter()
                .map(|(f, n)| ((*f).to_owned(), token(*n)))
                .collect();
            AuditItem {
                body: fields.iter().map(|(_, t)| t.clone()).collect(),
                fields,
                ..AuditItem::default()
            }
        };
        let run = |conflict: Option<u64>| {
            let mut m = saved("notes");
            edit(&mut m, "a", 2, 2, "notes", 1, 2);
            ack(&mut m, "a", 2);
            let shown = two(12, 2);
            let more = json!({"before": before(2, &shown), "seen": shown.fields, "restores": 1});
            intent(&mut m, "a", 3, "revision", more);
            m.event("a", &json!({"killed": true}));
            edit(&mut m, "b", 4, 2, "notes", 1, 4);
            ack(&mut m, "b", 4);
            let mut now = two(12, 4);
            now.body.extend(conflict.map(token));
            let revs = [
                ("a", two(11, 1)),
                ("b", two(12, 1)),
                ("b", two(12, 4)),
                ("a", now.clone()),
            ];
            kinds(&mut m, &audit(now, &revs))
        };
        assert!(run(Some(11)).is_empty());
        assert_eq!(run(None), ["lost-write"]);
    }

    #[test]
    fn a_replaced_password_stays_in_the_password_history() {
        let changed = || {
            let mut m = saved("password");
            edit(&mut m, "a", 2, 1, "password", 1, 2);
            ack(&mut m, "a", 2);
            m
        };
        let there = password(2, &[(1, 50)]);
        let revs = [("a", password(1, &[])), ("a", there.clone())];
        assert!(kinds(&mut changed(), &audit(there, &revs)).is_empty());
        let run = |old: &[(u64, u64)]| kinds(&mut changed(), &audit(password(2, old), &revs));
        assert_eq!(run(&[]), ["password-history"]);
        // 19 entries leave room for it, 20 newer ones do not.
        assert_eq!(run(&twenty(100)[1..]), ["password-history"]);
        assert!(run(&twenty(100)).is_empty());
        // An older one is still there.
        assert_eq!(run(&twenty(40)), ["password-history"]);
    }

    #[test]
    fn a_password_replaced_by_an_old_revision_stays_in_the_password_history() {
        let run = |old: &[(u64, u64)]| {
            let mut m = saved("password");
            edit(&mut m, "a", 2, 1, "password", 1, 2);
            ack(&mut m, "a", 2);
            let two = password(2, &[(1, 50)]);
            let more = json!({"before": before(2, &two), "seen": two.fields, "restores": 1});
            intent(&mut m, "a", 3, "revision", more);
            ack(&mut m, "a", 3);
            let now = password(1, old);
            let revs = [("a", password(1, &[])), ("a", two), ("a", now.clone())];
            kinds(&mut m, &audit(now, &revs))
        };
        assert!(run(&[(2, 60), (1, 50)]).is_empty());
        assert_eq!(run(&[(1, 50)]), ["password-history"]);
    }

    #[test]
    fn a_password_brought_back_and_dropped_may_be_pushed_out() {
        // Value 1 was replaced; device a brings it back and deletes the item,
        // which yields to a change made elsewhere. Later 20 newer ones follow.
        let run = |old: &[(u64, u64)], back_sent: bool| {
            let mut m = saved("password");
            edit(&mut m, "a", 2, 1, "password", 1, 2);
            ack(&mut m, "a", 2);
            let two = password(2, &[(1, 50)]);
            let more = json!({"before": before(2, &two), "restores": 1});
            intent(&mut m, "a", 3, "revision", more);
            ack(&mut m, "a", 3);
            delete(&mut m, "a", 4, 2, &password(1, &[(1, 50)]));
            ack(&mut m, "a", 4);
            let more = json!({"before": before(2, &two), "to": true});
            intent(&mut m, "b", 5, "favorite", more);
            ack(&mut m, "b", 5);
            let mut revs = vec![("a", password(1, &[])), ("a", two)];
            if back_sent {
                // The entry from before says nothing about this one.
                revs.push(("a", password(1, &[(1, 50)])));
            }
            let now = password(2, old);
            revs.push(("b", now.clone()));
            kinds(&mut m, &audit(now, &revs))
        };
        assert!(run(&[(1, 50)], false).is_empty());
        assert!(run(&twenty(100), false).is_empty());
        assert_eq!(run(&twenty(40), false), ["password-history"]);
        assert_eq!(run(&twenty(100), true), ["lost-value"]);
    }

    #[test]
    fn an_edit_from_an_old_revision_is_named() {
        let mut m = saved("notes");
        let more = json!({"before": before(1, &notes(&[1])), "sets": [["name", token(2)]],
                          "clobbers": [["notes", token(1)]]});
        intent(&mut m, "b", 2, "stale", more);
        ack(&mut m, "b", 2);
        let now = item("name", &[2]);
        let revs = [("a", notes(&[1])), ("b", now.clone())];
        assert!(kinds(&mut m, &audit(now, &revs)).contains(&"stale-edit"));
    }

    #[test]
    fn a_change_of_one_device_that_has_no_effect_is_found() {
        let one = notes(&[1]);
        let still = audit(one.clone(), &[("a", one.clone())]);
        // The expected state is not what the device says afterwards.
        for (kind, flag) in [("trash", 0), ("archive", 1), ("favorite", 2)] {
            let mut m = saved("notes");
            intent(
                &mut m,
                "b",
                2,
                kind,
                json!({"before": before(1, &one), "to": true}),
            );
            ack(&mut m, "b", 2);
            assert_eq!(kinds(&mut m, &still), ["own-edit-reverted"], "{kind}");
            // The next check starts from what is there.
            assert!(kinds(&mut m, &still).is_empty());

            let mut m = saved("notes");
            let more = json!({"before": before(1, &one), "to": true});
            intent(&mut m, "b", 2, kind, more);
            ack(&mut m, "b", 2);
            let mut now = one.clone();
            *[&mut now.trashed, &mut now.archived, &mut now.favorite][flag] = true;
            let revs = [("a", one.clone()), ("b", now.clone())];
            assert!(
                kinds(&mut m, &audit(now, &revs)).is_empty(),
                "{}",
                FLAGS[flag]
            );
        }
        let mut m = saved("notes");
        delete(&mut m, "b", 2, 1, &one);
        ack(&mut m, "b", 2);
        assert_eq!(kinds(&mut m, &still), ["deletion-undone"]);
    }

    #[test]
    fn a_deletion_yields_only_to_a_change_of_another_device() {
        let one = notes(&[1]);
        let both = || {
            let mut m = saved("notes");
            delete(&mut m, "a", 2, 1, &one);
            ack(&mut m, "a", 2);
            edit(&mut m, "b", 3, 1, "notes", 1, 3);
            m
        };
        let still = audit(one.clone(), &[("a", one.clone())]);
        assert_eq!(kinds(&mut both(), &still), ["deletion-undone"]);
        let three = notes(&[3]);
        let revs = [("a", one.clone()), ("a", gone()), ("b", three.clone())];
        assert!(kinds(&mut both(), &audit(three, &revs)).is_empty());
    }

    #[test]
    fn a_dropped_deletion_takes_only_unsent_values_along() {
        // Value 1 was replaced and sent, then brought back but not sent, and
        // the item deleted: with a change made elsewhere, 1 may go. Value 2,
        // which the other device had too, may not.
        let run = |now: &[u64]| {
            let mut m = saved("notes");
            edit(&mut m, "a", 2, 1, "notes", 1, 2);
            ack(&mut m, "a", 2);
            let more = json!({"before": before(2, &notes(&[2])), "restores": 1});
            intent(&mut m, "a", 3, "revision", more);
            ack(&mut m, "a", 3);
            delete(&mut m, "a", 4, 2, &notes(&[1]));
            ack(&mut m, "a", 4);
            let more = json!({"before": before(2, &notes(&[2])), "to": true});
            intent(&mut m, "b", 5, "favorite", more);
            ack(&mut m, "b", 5);
            let revs = [("a", notes(&[1])), ("a", notes(&[2])), ("b", notes(now))];
            kinds(&mut m, &audit(notes(now), &revs))
        };
        assert!(run(&[2]).is_empty());
        assert_eq!(run(&[]), ["lost-value"]);
    }

    #[test]
    fn a_lost_answer_excuses_no_reverted_value() {
        // Edit 1 -> 2, sent; back to 1; then value 2 is there again.
        for answer in ["push_lost", "push_answered"] {
            let mut m = saved("notes");
            edit(&mut m, "a", 2, 1, "notes", 1, 2);
            ack(&mut m, "a", 2);
            m.event("a", &json!({"push": ["i1"]}));
            m.event("a", &json!({answer: true}));
            let more = json!({"before": before(1, &notes(&[2])), "seen": notes(&[2]).fields,
                              "restores": 1});
            intent(&mut m, "a", 3, "revision", more);
            ack(&mut m, "a", 3);
            // Another device, so that the exact state is not checked.
            let more = json!({"before": before(2, &notes(&[2])), "to": true});
            intent(&mut m, "b", 4, "favorite", more);
            let now = audit(notes(&[2]), &[("a", notes(&[1])), ("a", notes(&[2]))]);
            assert_eq!(m.check(&[&now]).findings.len(), 1, "{answer}");
        }
    }

    #[test]
    fn a_lost_answer_excuses_no_undone_deletion() {
        let one = notes(&[1]);
        let still = audit(one.clone(), &[("a", one.clone())]);
        let run = |lines: &[Value]| {
            let mut m = saved("notes");
            for l in lines {
                m.event("a", l);
            }
            delete(&mut m, "a", 2, 1, &one);
            ack(&mut m, "a", 2);
            (kinds(&mut m, &still), m.lost_pushes)
        };
        let undone = || vec!["deletion-undone"];
        let push = json!({"push": ["i1"]});
        let (answered, killed) = (json!({"push_answered": true}), json!({"killed": true}));
        let synced = json!({"done": {"pulled": 0, "pushed": 1}});
        assert_eq!(run(&[]), (undone(), 0));
        let lost = json!({"push_lost": true});
        assert_eq!(run(&[push.clone(), lost]), (undone(), 1));
        assert_eq!(run(&[push.clone(), killed.clone()]), (undone(), 1));
        // Killed right after the answer: it may not have reached the disk.
        let lines = [push.clone(), answered.clone(), killed.clone()];
        assert_eq!(run(&lines), (undone(), 1));
        let lines = [push.clone(), answered, synced, killed.clone()];
        assert_eq!(run(&lines), (undone(), 0));
        let refused = json!({"push_refused": true});
        assert_eq!(run(&[push, refused, killed]), (undone(), 0));
    }
}
