// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! One soak round: a new account on a new `passreachd`, several devices
//! that change the same few items at random, go offline, lose answers and
//! are killed, a server that is killed and restarted, and regular
//! checkpoints at which all devices must agree and no value may be lost.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

use crate::audit::{Audit, Auditor};
use crate::model::{Finding, Model};
use crate::proc::{ClientProc, Reply, Server};
use crate::rng::Rng;

/// The settings of a run.
#[derive(Clone, Debug)]
pub struct Config {
    /// Where `passreachd` and `passreach` are.
    pub bin_dir: PathBuf,
    /// Tells builds of the programs apart: a run must not mix them.
    pub programs: String,
    /// Number of devices (at least 2).
    pub clients: u64,
    /// Length of the random part of a round.
    pub round_secs: u64,
    /// Time between two checkpoints.
    pub checkpoint_secs: u64,
    /// No new items beyond this number.
    pub max_items: u64,
    /// Also edits from an editor that was open during a sync.
    pub stale: bool,
    /// Pauses in the store, as IndexedDB has them.
    pub pauses: bool,
    /// Known bugs fail the run too.
    pub strict: bool,
    /// Test of the test: pretend that a value was acknowledged that no
    /// client ever wrote; the round must fail.
    pub plant_loss: bool,
    /// Test of the test: pretend that a deletion and a move to the trash
    /// were acknowledged that never happened; the round must fail.
    pub plant_undone: bool,
}

/// Counters of a round.
pub type Stats = BTreeMap<&'static str, u64>;

/// The result of a round.
#[derive(Debug)]
pub struct Outcome {
    /// Counters.
    pub stats: Stats,
    /// Everything that must not happen.
    pub findings: Vec<Finding>,
    /// Findings that a known bug explains (see [`KNOWN`]).
    pub known: Vec<Finding>,
    /// Seconds the random part ran; less than planned after a finding.
    pub seconds: u64,
}

/// Errors a client may report because the network or the server is away.
/// Anything else is a finding.
pub fn is_connection_error(kind: &str, detail: &str) -> bool {
    matches!(kind, "Offline" | "Connection" | "SessionExpired")
        || (kind == "Internal" && detail.contains("transport: "))
}

/// Kinds of findings that the known bug T02-6 causes, with its scenarios:
/// an answer lost after a push. The model lists a finding as known only if
/// that happened to a push with this item; it is then counted and reported
/// by name, but does not fail a run. The same finding without a lost answer
/// fails it, and `--strict` makes all of them fail.
pub const KNOWN: &[(&str, &str)] = &[
    ("own-edit-reverted", "lost-answer"),
    ("deletion-undone", "lost-answer-delete"),
];

/// The kinds of changes, with the counter of the acknowledged ones.
const CHANGES: [(&str, &str); 8] = [
    ("create", "acked_create"),
    ("edit", "acked_edit"),
    ("trash", "acked_trash"),
    ("restore", "acked_restore"),
    ("delete", "acked_delete"),
    ("revision", "acked_revision"),
    ("archive", "acked_archive"),
    ("favorite", "acked_favorite"),
];

/// What a round of `secs` seconds must have done at least; a round in which
/// too little happened proves nothing. The floors are far below what a
/// loaded machine reaches (about 3 changes per second), and a short round
/// need not meet every situation.
fn idle(stats: &Stats, secs: u64) -> Vec<Finding> {
    let mut floors = vec![("changes", 1.max(secs / 60 * 15)), ("checkpoints", 1)];
    if secs >= 180 {
        floors.extend(CHANGES.map(|(_, counter)| (counter, 1)));
        floors.extend(
            [
                "client_kills",
                "killed_while_working",
                "server_kills",
                "offline_errors",
                "syncs",
                "lost_pushes",
                "max_conflict_entries",
                "exact_items",
            ]
            .map(|counter| (counter, 1)),
        );
    }
    let missing = |(name, floor): &(&str, u64)| {
        let n = stats.get(name).copied().unwrap_or_default();
        (n < *floor).then(|| Finding::new("idle", format!("{name}: {n}, at least {floor}")))
    };
    floors.iter().filter_map(missing).collect()
}

/// A client started without network never learns the server's key and
/// refuses every answer until it is restarted (scenario `offline-start`).
fn is_offline_start(detail: &str) -> bool {
    detail.contains("server key not yet verified")
}

struct Device {
    name: String,
    dir: PathBuf,
    proc: ClientProc,
    live: bool,
    net: &'static str,
    rng: Rng,
    alive: bool,
    /// Started without network: restarted before a checkpoint because of
    /// the bug `offline-start`.
    offline_start: bool,
}

/// One planned command of a device.
enum Step {
    Call(Value),
    /// Send, then SIGKILL after the delay, or without one as soon as the
    /// change is reported as saved.
    Kill(Value, Option<Duration>),
}

struct Round<'a> {
    cfg: &'a Config,
    server: Server,
    auditor: Auditor,
    kit: String,
    devices: Vec<Device>,
    model: Model,
    journal: std::fs::File,
    stats: Stats,
    findings: Vec<Finding>,
    known: Vec<Finding>,
    next: u64,
    seconds: u64,
}

fn count(stats: &mut Stats, key: &'static str, n: u64) {
    *stats.entry(key).or_default() += n;
}

/// Runs one round with `seed` in the new directory `dir`.
pub fn round(cfg: &Config, seed: u64, dir: &Path) -> Outcome {
    let mut out = Outcome {
        stats: Stats::new(),
        findings: Vec::new(),
        known: Vec::new(),
        seconds: 0,
    };
    let mut r = match Round::set_up(cfg, seed, dir) {
        Ok(r) => r,
        Err(e) => {
            out.findings.push(Finding::new("setup", e));
            return out;
        }
    };
    if let Err(e) = r.run(seed) {
        r.findings.push(Finding::new("crash", e));
    }
    out.seconds = r.seconds;
    for (kind, counter) in CHANGES {
        let n = r.model.acknowledged.get(kind).copied().unwrap_or_default();
        count(&mut r.stats, counter, n);
    }
    let changes = r.model.acknowledged.values().sum();
    count(&mut r.stats, "changes", changes);
    count(&mut r.stats, "lost_pushes", r.model.lost_pushes);
    if r.findings.is_empty() {
        r.findings = idle(&r.stats, r.seconds);
    }
    out.findings = std::mem::take(&mut r.findings);
    out.known = std::mem::take(&mut r.known);
    out.stats = std::mem::take(&mut r.stats);
    out
}

impl<'a> Round<'a> {
    fn set_up(cfg: &'a Config, seed: u64, dir: &Path) -> Result<Self, String> {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        let (server, invite) =
            Server::create(&cfg.bin_dir, &dir.join("server"), &dir.join("server.log"))?;
        let mut devices = Vec::new();
        let mut kit = String::new();
        for n in 0..cfg.clients.max(2) {
            let name = format!("d{n}");
            let home = dir.join(&name);
            let mut rng = Rng::fork(seed, n + 1);
            let mut proc = ClientProc::spawn(&name, &home, pauses(cfg, &mut rng), "on")?;
            if n == 0 {
                let r = proc.ok(&json!({"op": "init", "invite": invite, "name": name}))?;
                kit = r["kit"].as_str().unwrap_or_default().to_owned();
            } else {
                proc.ok(&json!({"op": "join", "kit": kit, "name": name}))?;
            }
            devices.push(Device {
                name,
                dir: home,
                proc,
                live: false,
                net: "on",
                rng,
                alive: true,
                offline_start: false,
            });
        }
        let journal = std::fs::File::create(dir.join("journal.jsonl"))
            .map_err(|e| format!("journal: {e}"))?;
        let mut r = Self {
            cfg,
            auditor: Auditor::new(&server.url(), &kit)?,
            server,
            kit,
            devices,
            model: Model::default(),
            journal,
            stats: Stats::new(),
            findings: Vec::new(),
            known: Vec::new(),
            next: 1,
            seconds: 0,
        };
        // Everyone syncs and unlocks once more, so that each device can be
        // started offline from here on (the scenarios `offline-after-join`
        // and `offline-unlock` show what happens otherwise).
        for d in &mut r.devices {
            d.proc.ok(&json!({"op": "sync"}))?;
            d.proc.kill()?;
            d.alive = false;
        }
        r.revive()?;
        Ok(r)
    }

    fn run(&mut self, seed: u64) -> Result<(), String> {
        let mut plan = Rng::fork(seed, 0);
        let start = Instant::now();
        let end = Duration::from_secs(self.cfg.round_secs);
        let mut checked = Instant::now();
        while start.elapsed() < end && self.findings.is_empty() {
            // Every round has at least one outage of the server.
            let due = start.elapsed() > end / 2 && !self.stats.contains_key("server_kills");
            let stepped = self.step(&mut plan, due);
            self.seconds = start.elapsed().as_secs().min(self.cfg.round_secs);
            stepped?;
            if checked.elapsed() >= Duration::from_secs(self.cfg.checkpoint_secs) {
                self.checkpoint()?;
                checked = Instant::now();
            }
        }
        // With the checkpoints: a complete round counts in full.
        self.seconds = start.elapsed().as_secs().min(self.cfg.round_secs);
        if self.cfg.plant_loss {
            let t = crate::token::token(9_999_999_999);
            self.model.event(
                "nobody",
                &json!({"intent": {"id": 0, "kind": "edit", "item": "planted",
                    "sets": [["notes", t]], "seen": [], "clobbers": []}}),
            );
            let done = json!({"done": {"id": 0, "item": "planted", "now": null}});
            self.model.event("nobody", &done);
        }
        if self.cfg.plant_undone && self.findings.is_empty() {
            self.checkpoint()?;
            self.plant_undone();
        }
        if self.findings.is_empty() {
            self.checkpoint()?;
        }
        if self.findings.is_empty() {
            self.finish()?;
        }
        Ok(())
    }

    /// Tells the model of a deletion and a move to the trash no device made.
    fn plant_undone(&mut self) {
        let there = |i: &&crate::audit::AuditItem| !i.deleted && !i.trashed;
        let items = self.model.items.iter().filter(|(_, i)| there(i));
        let items: Vec<String> = items.map(|(id, _)| id.clone()).collect();
        for (item, kind) in items.iter().zip(["delete", "trash"]) {
            let (id, none) = (self.next, json!([]));
            self.next += 1;
            let intent = json!({"id": id, "kind": kind, "item": item,
                                "sets": none, "seen": none, "clobbers": none});
            self.model.event("nobody", &json!({"intent": intent}));
            let done = json!({"id": id, "item": item, "now": null});
            self.model.event("nobody", &json!({"done": done}));
        }
    }

    /// The next change of a device, as a command.
    fn change(&mut self, device: usize) -> Value {
        let rng = &mut self.devices[device].rng;
        let kind = match rng.below(100) {
            0..=14 => "create",
            15..=59 => "edit",
            60..=67 if self.cfg.stale => "stale",
            60..=67 => "edit",
            68..=76 => "trash",
            77..=82 => "restore",
            83..=89 => "delete",
            90..=93 => "revision",
            94..=96 => "archive",
            _ => "favorite",
        };
        let id = self.next;
        self.next += 1;
        json!({"op": "act", "id": id, "kind": kind, "pick": rng.next() >> 1,
               "field": rng.below(42), "token": id * 10, "max_items": self.cfg.max_items})
    }

    fn plan(&mut self, device: usize) -> Vec<Step> {
        let mut steps = Vec::new();
        for _ in 0..=self.devices[device].rng.below(4) {
            let d = &mut self.devices[device];
            match d.rng.below(100) {
                0..=17 => steps.push(Step::Call(json!({"op": "sync"}))),
                18..=27 => {
                    d.net = ["on", "off", "flaky", "on"][d.rng.below(4) as usize];
                    steps.push(Step::Call(json!({"op": "net", "mode": d.net})));
                }
                28..=30 => {
                    d.live = !d.live;
                    steps.push(Step::Call(json!({"op": "live", "on": d.live})));
                }
                n => {
                    let mut c = self.change(device);
                    if n > 80 {
                        let ms = self.devices[device].rng.below(12);
                        c["racing_sync_ms"] = json!(ms);
                    }
                    steps.push(Step::Call(c));
                }
            }
        }
        let rng = &mut self.devices[device].rng;
        if rng.chance(12) {
            let delay = Duration::from_micros(rng.below(25_000));
            let delay = rng.chance(60).then_some(delay);
            let what = rng.below(10);
            let cmd = if what < 2 {
                json!({"op": "sync"})
            } else {
                let mut c = self.change(device);
                if what > 6 {
                    c["racing_sync_ms"] = json!(self.devices[device].rng.below(12));
                }
                c
            };
            steps.push(Step::Kill(cmd, delay));
        }
        steps
    }

    /// All devices work at the same time; sometimes, or if an outage is
    /// `due`, the server is killed meanwhile.
    fn step(&mut self, plan: &mut Rng, due: bool) -> Result<(), String> {
        let plans: Vec<Vec<Step>> = (0..self.devices.len()).map(|n| self.plan(n)).collect();
        let outage = (plan.chance(8) || due).then(|| {
            let wait = |r: &mut Rng, ms| Duration::from_millis(r.below(ms));
            (wait(plan, 200), wait(plan, 600))
        });
        let server = &mut self.server;
        let devices = &mut self.devices;
        let results: Vec<Result<(Stats, Vec<Finding>), String>> = std::thread::scope(|s| {
            let mut threads: Vec<_> = devices
                .iter_mut()
                .zip(plans)
                .map(|(d, steps)| s.spawn(move || work(d, steps)))
                .collect();
            threads.push(s.spawn(move || {
                let mut stats = Stats::new();
                if let Some((before, down)) = outage {
                    std::thread::sleep(before);
                    server.kill()?;
                    std::thread::sleep(down);
                    server.start()?;
                    count(&mut stats, "server_kills", 1);
                }
                server.check_alive()?;
                Ok((stats, Vec::new()))
            }));
            threads
                .into_iter()
                .map(|t| {
                    t.join()
                        .unwrap_or_else(|_| Err("a test thread died".to_owned()))
                })
                .collect()
        });
        self.collect();
        count(&mut self.stats, "steps", 1);
        for r in results {
            let (stats, findings) = r?;
            for (k, n) in stats {
                count(&mut self.stats, k, n);
            }
            self.findings.extend(findings);
        }
        self.revive()
    }

    /// Hands the lines of the devices to the model and the journal.
    fn collect(&mut self) {
        for d in &mut self.devices {
            for e in d.proc.events.drain(..) {
                self.model.event(&d.name, &e);
                if let Some(kind) = e["live_err"]["kind"].as_str() {
                    let detail = e["live_err"]["detail"].as_str().unwrap_or_default();
                    if is_offline_start(detail) {
                        count(&mut self.stats, "known_offline_start", 1);
                    } else if !is_connection_error(kind, detail) {
                        let text = format!("{} live sync: {detail}", d.name);
                        self.findings.push(Finding::new("client-error", text));
                    }
                }
                let _ = writeln!(self.journal, "{}", json!({"device": d.name, "line": e}));
            }
        }
    }

    /// Starts killed devices again; they keep their network state.
    fn revive(&mut self) -> Result<(), String> {
        for d in self.devices.iter_mut().filter(|d| !d.alive) {
            let seed = pauses(self.cfg, &mut d.rng);
            d.proc = ClientProc::spawn(&d.name, &d.dir, seed, d.net)?;
            let mut tries = 0;
            loop {
                match d.proc.call(&json!({"op": "open"}))? {
                    Reply::Done(v) => {
                        d.offline_start = v["offline"] == true;
                        break;
                    }
                    Reply::Error(kind, detail)
                        if is_connection_error(&kind, &detail) && tries < 50 =>
                    {
                        tries += 1;
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    Reply::Error(_, detail) if is_offline_start(&detail) && tries < 50 => {
                        tries += 1;
                        count(&mut self.stats, "known_offline_start", 1);
                    }
                    Reply::Error(_, detail) => {
                        return Err(format!("{} does not open after a kill: {detail}", d.name));
                    }
                    Reply::Killed => return Err("unexpected".to_owned()),
                }
            }
            if d.live {
                d.proc.ok(&json!({"op": "live", "on": true}))?;
            }
            d.alive = true;
        }
        Ok(())
    }

    fn checkpoint(&mut self) -> Result<(), String> {
        for d in &mut self.devices {
            d.net = "on";
            d.proc.ok(&json!({"op": "net", "mode": "on"}))?;
        }
        for d in self.devices.iter_mut().filter(|d| d.offline_start) {
            d.proc.kill()?;
            d.alive = false;
        }
        self.collect();
        self.revive()?;
        let mut procs: Vec<&mut ClientProc> =
            self.devices.iter_mut().map(|d| &mut d.proc).collect();
        let converged = converge(&mut procs);
        self.collect();
        if let Err(f) = converged {
            self.findings.push(f);
            return Ok(());
        }
        let mut views = Vec::new();
        for d in &mut self.devices {
            let audit = self.auditor.device(&d.dir)?;
            views.push((d.name.clone(), audit, d.proc.ok(&json!({"op": "dump"}))?));
        }
        self.collect();
        self.findings.extend(compare(&views));
        let audits: Vec<&Audit> = views.iter().map(|(_, a, _)| a).collect();
        if let Some(audit) = audits.first() {
            let checked = self.model.check(&audits);
            self.findings.extend(checked.findings);
            if self.cfg.strict {
                self.findings.extend(checked.lost_answer);
            } else {
                self.known.extend(checked.lost_answer);
            }
            count(&mut self.stats, "exact_items", checked.exact);
            let conflicts: usize = audit.items.values().map(|i| i.conflicts).sum();
            self.stats.insert("commits", audit.personal.0);
            self.stats.insert("items", audit.items.len() as u64);
            self.stats.insert("conflict_entries", conflicts as u64);
            let most = self.stats.entry("max_conflict_entries").or_default();
            *most = (*most).max(conflicts as u64);
            let line = json!({"checkpoint": {"commits": audit.personal.0,
                              "state_root": audit.personal.1}});
            let _ = writeln!(self.journal, "{line}");
        }
        count(&mut self.stats, "checkpoints", 1);
        Ok(())
    }

    /// The end of a round: kill all, unlock without a server, and let a
    /// new device read everything from the server.
    fn finish(&mut self) -> Result<(), String> {
        let mut before = Vec::new();
        for d in &mut self.devices {
            before.push(d.proc.ok(&json!({"op": "dump"}))?);
            d.proc.kill()?;
            d.alive = false;
            d.live = false;
        }
        self.collect();
        self.server.kill()?;
        self.revive()?;
        for (d, old) in self.devices.iter_mut().zip(&before) {
            let now = d.proc.ok(&json!({"op": "dump"}))?;
            if now != *old {
                let text = format!("{} shows other items after a restart offline", d.name);
                self.findings.push(Finding::new("restart-differs", text));
            }
        }
        self.server.start()?;
        let reference = self.auditor.device(&self.devices[0].dir)?;
        let dir = self.devices[0].dir.with_file_name("new-device");
        let mut fresh = ClientProc::spawn("new-device", &dir, 0, "on")?;
        fresh.ok(&json!({"op": "join", "kit": self.kit, "name": "new-device"}))?;
        fresh.ok(&json!({"op": "sync"}))?;
        let got = self.auditor.device(&dir)?;
        if got.personal != reference.personal || got.items != reference.items {
            let text = format!(
                "a new device gets {:?} from the server, the others have {:?}",
                got.personal, reference.personal
            );
            self.findings.push(Finding::new("state-differs", text));
        }
        self.collect();
        Ok(())
    }
}

/// The seed of a client's artificial pauses; 0 switches them off.
fn pauses(cfg: &Config, rng: &mut Rng) -> u64 {
    let n = rng.next();
    if cfg.pauses { n | 1 } else { 0 }
}

fn work(d: &mut Device, steps: Vec<Step>) -> Result<(Stats, Vec<Finding>), String> {
    let mut stats = Stats::new();
    let mut findings = Vec::new();
    for step in steps {
        let (cmd, reply) = match step {
            Step::Call(cmd) => {
                let r = d.proc.call(&cmd)?;
                (cmd, r)
            }
            Step::Kill(cmd, delay) => {
                let r = d.proc.call_and_kill(&cmd, delay)?;
                d.alive = false;
                count(&mut stats, "client_kills", 1);
                (cmd, r)
            }
        };
        match reply {
            Reply::Error(kind, detail) => {
                // A change is local: it never needs the network, unless a
                // sync ran next to it.
                let local = cmd["op"] == "act" && cmd["racing_sync_ms"].is_null();
                if !local && is_offline_start(&detail) {
                    count(&mut stats, "known_offline_start", 1);
                } else if local || !is_connection_error(&kind, &detail) {
                    let text = format!("{}: {cmd}: {detail}", d.name);
                    findings.push(Finding::new("client-error", text));
                } else {
                    count(&mut stats, "offline_errors", 1);
                }
            }
            Reply::Done(_) if cmd["op"] == "sync" => count(&mut stats, "syncs", 1),
            Reply::Killed => count(&mut stats, "killed_while_working", 1),
            Reply::Done(_) => {}
        }
    }
    Ok((stats, findings))
}

/// Lets all clients sync until none has anything to send or fetch.
pub fn converge(clients: &mut [&mut ClientProc]) -> Result<(), Finding> {
    let mut last = String::new();
    // Two quiet rounds: a client may push something and report `pushed: 0`,
    // and the devices asked before it only see that in the next round.
    let mut quiet_before = false;
    for _ in 0..40 {
        let mut quiet = true;
        for c in clients.iter_mut() {
            match c.call(&json!({"op": "sync"})) {
                Ok(Reply::Done(v)) => {
                    quiet &= v["pulled"] == 0 && v["pushed"] == 0 && v["pending"] == 0;
                    last = format!("{}: {v}", c.name);
                }
                Ok(Reply::Error(kind, detail)) if is_connection_error(&kind, &detail) => {
                    quiet = false;
                    last = format!("{}: {detail}", c.name);
                    std::thread::sleep(Duration::from_millis(100));
                }
                Ok(Reply::Error(_, detail)) => {
                    let text = format!("{}: sync: {detail}", c.name);
                    return Err(Finding::new("sync-error", text));
                }
                Ok(Reply::Killed) => {}
                Err(e) => return Err(Finding::new("crash", e)),
            }
        }
        if quiet && quiet_before {
            return Ok(());
        }
        quiet_before = quiet;
    }
    Err(Finding::new("no-convergence", format!("last: {last}")))
}

/// All devices must hold and show the same.
pub fn compare(views: &[(String, Audit, Value)]) -> Vec<Finding> {
    let mut out = Vec::new();
    let Some((first, audit, shown)) = views.first() else {
        return out;
    };
    for (name, a, s) in views {
        if a.personal != audit.personal || a.account != audit.account {
            let detail = format!(
                "{first}: {:?} {:?}, {name}: {:?} {:?}",
                audit.personal, audit.account, a.personal, a.account
            );
            out.push(Finding::new("state-differs", detail));
        } else if a.items != audit.items {
            out.push(Finding::new("items-differ", format!("{first} and {name}")));
        }
        if s != shown {
            out.push(Finding::new("shown-differs", format!("{first} and {name}")));
        }
        if a.outbox != 0 {
            let detail = format!("{name}: {} commits left in the outbox", a.outbox);
            out.push(Finding::new("outbox-left", detail));
        }
        // What the running client shows is what is on its disk.
        let on_disk: Vec<_> = a
            .items
            .iter()
            .filter(|(_, i)| !i.deleted)
            .map(|(id, i)| (id.as_str(), i.fields.clone()))
            .collect();
        let mut in_app: Vec<_> = s["items"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|i| {
                let seen = i["seen"].as_array().into_iter().flatten();
                let text = |v: &Value| v.as_str().unwrap_or_default().to_owned();
                (
                    i["id"].as_str().unwrap_or_default(),
                    seen.map(|p| (text(&p[0]), text(&p[1]))).collect(),
                )
            })
            .collect();
        in_app.sort_by(|a, b| a.0.cmp(b.0));
        if on_disk != in_app {
            out.push(Finding::new("disk-differs", name.clone()));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn view(name: &str, root: &str) -> (String, Audit, Value) {
        let audit = Audit {
            personal: (3, root.to_owned()),
            account: (0, "x".to_owned()),
            ..Audit::default()
        };
        (name.to_owned(), audit, json!({"items": []}))
    }

    #[test]
    fn devices_with_another_state_root_are_reported() {
        assert!(compare(&[view("a", "r"), view("b", "r")]).is_empty());
        let f = compare(&[view("a", "r"), view("b", "s")]);
        assert_eq!(f[0].kind, "state-differs");
        let mut left = view("b", "r");
        left.1.outbox = 1;
        left.2 = json!({"items": [{"id": "i", "seen": []}]});
        let kinds: Vec<_> = compare(&[view("a", "r"), left])
            .iter()
            .map(|f| f.kind)
            .collect();
        assert_eq!(kinds, ["shown-differs", "outbox-left", "disk-differs"]);
    }

    #[test]
    fn a_round_in_which_nothing_happens_fails() {
        let mut stats = Stats::from([("checkpoints", 1)]);
        assert_eq!(idle(&stats, 5)[0].detail, "changes: 0, at least 1");
        stats.insert("changes", 40);
        assert!(idle(&stats, 80).is_empty());
        // A long round has met every situation.
        let missing = idle(&stats, 200);
        assert!(missing.iter().any(|f| f.detail.starts_with("acked_delete")));
        assert!(missing.iter().any(|f| f.detail.starts_with("server_kills")));
    }

    #[test]
    fn only_network_trouble_is_expected() {
        assert!(is_connection_error("Offline", "Offline"));
        assert!(is_connection_error(
            "Internal",
            "Internal { detail: \"transport: x\" }"
        ));
        assert!(!is_connection_error(
            "Internal",
            "Internal { detail: \"Stale\" }"
        ));
        assert!(!is_connection_error("ServerUntrusted", "ServerUntrusted"));
    }
}
