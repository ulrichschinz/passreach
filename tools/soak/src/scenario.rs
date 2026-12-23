// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Fixed end-to-end scenarios: checkpoint G1 with the real CLI, the
//! restore of card A-02, and one scenario for each situation the soak
//! found or leaves out.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::ChildStdout;

use serde_json::{Value, json};

use crate::audit::Auditor;
use crate::model::Model;
use crate::proc::{Cli, ClientProc, Reply, Server};
use crate::soak::{compare, converge, is_connection_error};
use crate::token::{token, tokens_in};
use crate::worker::PASSWORD;

type R = Result<(), String>;

/// A scenario: name, what it shows, how to run it.
pub struct Scenario {
    /// Name on the command line.
    pub name: &'static str,
    /// What must hold.
    pub about: &'static str,
    /// Runs it in a new directory.
    pub run: fn(&Path, &Path) -> R,
    /// A known product bug that makes it fail: its number and a part of
    /// the failure text. Any other failure still counts.
    pub known: Option<(&'static str, &'static str)>,
}

/// All scenarios.
pub const ALL: &[Scenario] = &[
    Scenario {
        name: "g1",
        about: "two CLI devices: account, pairing, offline conflict, same state",
        run: g1,
        known: None,
    },
    Scenario {
        name: "kill-after-saved",
        about: "every kind of change is there after SIGKILL the moment it is saved",
        run: kill_after_saved,
        known: None,
    },
    Scenario {
        name: "restore",
        about: "A-02: backup, more changes, restore into an empty server, all converge",
        run: restore,
        known: Some(("T02-1", "sync: ServerUntrusted { reason: CommitSignature }")),
    },
    Scenario {
        name: "restore-chain",
        about: "as restore, with a device added after the backup",
        run: restore_chain,
        known: Some(("T02-1", "sync: ServerUntrusted { reason: CommitSignature }")),
    },
    Scenario {
        name: "stale-edit",
        about: "an edit started before a sync does not overwrite what the sync brought",
        run: stale_edit,
        known: Some(("T02-2", "is lost")),
    },
    Scenario {
        name: "offline-unlock",
        about: "a device unlocks offline after another device joined",
        run: offline_unlock,
        known: Some(("T02-3", "Rollback")),
    },
    Scenario {
        name: "offline-after-join",
        about: "a new device that has never synced unlocks offline",
        run: offline_after_join,
        known: Some(("T02-4", "no vault-keys item")),
    },
    Scenario {
        name: "offline-start",
        about: "an app started without network syncs once the network is back",
        run: offline_start,
        known: Some(("T02-5", "server key not yet verified")),
    },
    Scenario {
        name: "lost-answer",
        about: "an edit after a push whose answer was lost stays the current value",
        run: lost_answer,
        known: Some(("T02-6", "no longer the current one")),
    },
    Scenario {
        name: "lost-answer-delete",
        about: "an item deleted after a push whose answer was lost stays deleted",
        run: lost_answer_delete,
        known: Some(("T02-6", "came back")),
    },
];

fn ensure(ok: bool, what: impl FnOnce() -> String) -> R {
    if ok { Ok(()) } else { Err(what()) }
}

// ------------------------------------------------------------- G1 (CLI) --

/// Reads lines until one starts with `prefix`; returns the rest of it.
fn line_after(out: &mut BufReader<ChildStdout>, prefix: &str) -> Result<String, String> {
    let mut seen = String::new();
    loop {
        let mut line = String::new();
        let n = out.read_line(&mut line).map_err(|e| e.to_string())?;
        if n == 0 {
            return Err(format!("no line with {prefix:?} in: {seen}"));
        }
        // Prompts end without a line break: look inside the line too.
        if let Some(at) = line.find(prefix) {
            return Ok(line[at + prefix.len()..].trim().to_owned());
        }
        seen.push_str(&line);
    }
}

fn pair(a: &Cli, b: &Cli, dir: &Path) -> R {
    let io = |e: std::io::Error| format!("pairing: {e}");
    let start = |cli: &Cli, args: &[&str]| -> Result<_, String> {
        let mut c = cli.command(args).spawn().map_err(io)?;
        let out = BufReader::new(c.stdout.take().ok_or("no stdout")?);
        let stdin = c.stdin.take().ok_or("no stdin")?;
        Ok((c, stdin, out))
    };
    let (mut pa, mut in_a, mut out_a) = start(a, &["pair", "start"])?;
    writeln!(in_a, "{PASSWORD}").map_err(io)?;
    let link = line_after(&mut out_a, "passreach:pair?")?;
    let file = dir.join("pairing-link");
    std::fs::write(&file, format!("passreach:pair?{link}")).map_err(io)?;
    let file = file.to_string_lossy().into_owned();
    let join = [
        "pair",
        "join",
        "--link-file",
        &file,
        "--device-name",
        "phone",
    ];
    let (mut pb, mut in_b, mut out_b) = start(b, &join)?;
    let number_b = line_after(&mut out_b, "Safety number:")?;
    writeln!(in_b, "y").map_err(io)?;
    let number_a = line_after(&mut out_a, "Safety number:")?;
    let same = number_a == number_b && !number_a.is_empty();
    if same {
        writeln!(in_a, "y\n{PASSWORD}").map_err(io)?;
    }
    // Closed input: a prompt nobody answers ends instead of waiting.
    drop((in_a, in_b));
    if !same {
        let _ = (pa.kill(), pb.kill());
    }
    let drain = |out: BufReader<ChildStdout>| out.lines().map_while(Result::ok).count();
    let _ = (drain(out_a), drain(out_b));
    let (ra, rb) = (pa.wait().map_err(io)?, pb.wait().map_err(io)?);
    ensure(same, || {
        format!("safety numbers differ: {number_a} / {number_b}")
    })?;
    ensure(ra.success() && rb.success(), || {
        format!("pairing failed: {ra}, {rb}")
    })
}

fn g1(bin: &Path, dir: &Path) -> R {
    let (mut server, invite) = Server::create(bin, &dir.join("server"), &dir.join("server.log"))?;
    let (a, b) = (Cli::new(bin, &dir.join("a")), Cli::new(bin, &dir.join("b")));
    let pw = format!("{PASSWORD}\n");
    a.run(&["init", &invite, "--yes"], &format!("{pw}saved\n"))?;
    let (v0, v1, v2) = (token(1), token(2), token(3));
    a.run(
        &["add", "Mail", "--username", "alice"],
        &format!("{pw}{v0}\n"),
    )?;
    a.run(
        &["add", "Bank", "--username", "alice"],
        &format!("{pw}secret\n"),
    )?;
    pair(&a, &b, dir)?;
    for cli in [&a, &b] {
        let list = cli.run(&["ls"], &pw)?;
        ensure(list.contains("Mail") && list.contains("Bank"), || {
            format!("items missing after pairing: {list}")
        })?;
    }

    // Without this sync B cannot unlock offline (`offline-after-join`).
    b.run(&["sync"], &pw)?;

    // Both devices change the same password and different other fields
    // while the server is away.
    server.kill()?;
    a.run(&["edit", "Mail", "--password"], &format!("{pw}{v1}\n"))?;
    a.run(&["edit", "Mail", "--username", "alice.new"], &pw)?;
    b.run(&["edit", "Mail", "--password"], &format!("{pw}{v2}\n"))?;
    b.run(&["edit", "Mail", "--notes", "from-b"], &pw)?;
    b.run(
        &["add", "Offline", "--username", "bob"],
        &format!("{pw}secret\n"),
    )?;
    server.start()?;
    for cli in [&a, &b, &a, &b] {
        cli.run(&["sync"], &pw)?;
    }
    let get = ["get", "Mail", "--show"];
    let (on_a, on_b) = (a.run(&get, &pw)?, b.run(&get, &pw)?);
    ensure(on_a == on_b, || {
        format!("devices show different items: {on_a} / {on_b}")
    })?;
    ensure(
        on_a.contains("alice.new") && on_a.contains("from-b"),
        || format!("a change without conflict is missing: {on_a}"),
    )?;
    let kit = a.run(&["kit"], &format!("{pw}{pw}"))?;
    let kit = kit
        .split_whitespace()
        .find(|w| w.starts_with("passreach:kit?"))
        .ok_or("no kit link in the output of `passreach kit`")?;
    let mut auditor = Auditor::new(&server.url(), kit)?;
    let (da, db) = (auditor.device(&a.dir)?, auditor.device(&b.dir)?);
    ensure(
        da.personal == db.personal && da.items == db.items && da.outbox == 0,
        || format!("devices differ: {:?} / {:?}", da.personal, db.personal),
    )?;
    let mail = da
        .items
        .values()
        .find(|i| i.body.contains(&v0))
        .ok_or("the replaced password is not in the password history")?;
    ensure(mail.body.contains(&v1) && mail.body.contains(&v2), || {
        format!("a password of the conflict is lost: {mail:?}")
    })?;
    ensure(mail.conflicts == 1, || {
        format!("{} conflict entries", mail.conflicts)
    })
}

// ------------------------------------------------- scenarios with workers --

/// Two workers on one account, unlocked, with one item each.
struct Pair {
    server: Server,
    kit: String,
    a: ClientProc,
    b: ClientProc,
    next: u64,
}

impl Pair {
    fn new(bin: &Path, dir: &Path) -> Result<Self, String> {
        let (server, invite) = Server::create(bin, &dir.join("server"), &dir.join("server.log"))?;
        let mut a = ClientProc::spawn("a", &dir.join("a"), 0, "on")?;
        let r = a.ok(&json!({"op": "init", "invite": invite, "name": "a"}))?;
        let kit = r["kit"].as_str().unwrap_or_default().to_owned();
        let mut b = ClientProc::spawn("b", &dir.join("b"), 0, "on")?;
        b.ok(&json!({"op": "join", "kit": kit, "name": "b"}))?;
        let mut p = Self {
            server,
            kit,
            a,
            b,
            next: 1,
        };
        for _ in 0..4 {
            p.change('a', "create", 0)?;
        }
        p.sync()?;
        Ok(p)
    }

    /// A change on device `on`; returns the number of its first token.
    /// `field` as in the worker: 0 name, 1 user name, 2 password, 3 notes.
    fn change(&mut self, on: char, kind: &str, field: u64) -> Result<u64, String> {
        let cmd = self.command(kind, field);
        let first = cmd["token"].as_u64().unwrap_or_default();
        let r = self.device(on).ok(&cmd)?;
        ensure(r["noop"].is_null(), || format!("{kind} did nothing"))?;
        Ok(first)
    }

    fn command(&mut self, kind: &str, field: u64) -> Value {
        let id = self.next;
        self.next += 1;
        json!({"op": "act", "id": id, "kind": kind, "pick": 0,
               "field": field, "token": id * 10, "max_items": 100})
    }

    fn device(&mut self, name: char) -> &mut ClientProc {
        if name == 'a' {
            &mut self.a
        } else {
            &mut self.b
        }
    }

    fn sync(&mut self) -> R {
        converge(&mut [&mut self.a, &mut self.b]).map_err(|f| format!("{}: {}", f.kind, f.detail))
    }

    /// Both devices hold the same and every token in `values`.
    fn check(&mut self, values: &[u64]) -> R {
        let tokens: Vec<String> = values.iter().map(|n| token(*n)).collect();
        self.check_tokens(tokens.iter())
    }

    fn check_tokens<'a>(&mut self, tokens: impl Iterator<Item = &'a String>) -> R {
        let mut auditor = Auditor::new(&self.server.url(), &self.kit)?;
        let mut views = Vec::new();
        for c in [&mut self.a, &mut self.b] {
            let shown = c.ok(&json!({"op": "dump"}))?;
            views.push((c.name.clone(), auditor.device(&c.dir)?, shown));
        }
        if let Some(f) = compare(&views).first() {
            return Err(format!("{}: {}", f.kind, f.detail));
        }
        for t in tokens {
            let found = views[0].1.items.values().any(|i| i.body.contains(t));
            ensure(found, || format!("value {t} is lost"))?;
        }
        Ok(())
    }
}

/// The random run seldom kills a client right after one of the rarer
/// changes, and any later change or sync would hide that it was not saved.
fn kill_after_saved(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    let mut auditor = Auditor::new(&p.server.url(), &p.kit)?;
    let mut model = Model::default();
    p.a.events.clear();
    model.check(&[&auditor.device(&p.a.dir)?, &auditor.device(&p.b.dir)?]);
    let kinds = [
        "create", "edit", "favorite", "archive", "revision", "trash", "restore", "trash", "delete",
    ];
    for kind in kinds {
        let mut cmd = p.command(kind, 2);
        // The first item, and for `revision` its first of four.
        cmd["pick"] = json!(2 << 8);
        let reply = p.a.call_and_kill(&cmd, None)?;
        let saved = matches!(&reply, Reply::Done(v) if v["id"].is_u64());
        ensure(saved, || format!("{kind}: {reply:?}"))?;
        for e in p.a.events.drain(..) {
            model.event("a", &e);
        }
        p.a = ClientProc::spawn("a", &dir.join("a"), 0, "on")?;
        p.a.ok(&json!({"op": "open"}))?;
        p.sync()?;
        let checked = model.check(&[&auditor.device(&p.a.dir)?, &auditor.device(&p.b.dir)?]);
        if let Some(f) = checked.findings.iter().chain(&checked.lost_answer).next() {
            return Err(format!("{kind}: {}: {}", f.kind, f.detail));
        }
        ensure(checked.exact == 1, || format!("{kind}: nothing checked"))?;
    }
    Ok(())
}

struct Backup {
    bin: PathBuf,
    key: String,
    file: String,
}

fn back_up(bin: &Path, dir: &Path, p: &Pair) -> Result<Backup, String> {
    let path = |n: &str| dir.join(n).to_string_lossy().into_owned();
    let (key, file) = (path("backup.key"), path("backup.bin"));
    Server::tool(bin, &["backup-key", "--out", &key])?;
    let data = p.server.data.to_string_lossy().into_owned();
    let args = ["backup", "--data", &data, "--key", &key, "--out", &file];
    Server::tool(bin, &args)?;
    Ok(Backup {
        bin: bin.to_path_buf(),
        key,
        file,
    })
}

/// Loses the server with its data and restores the backup into an empty
/// directory; the address stays the same.
fn lose_and_restore(p: &mut Pair, b: &Backup) -> R {
    p.server.kill()?;
    p.server.data = p.server.data.with_file_name("server-restored");
    let data = p.server.data.to_string_lossy().into_owned();
    let args = [
        "restore", "--from", &b.file, "--key", &b.key, "--data", &data,
    ];
    Server::tool(&b.bin, &args)?;
    p.server.start()
}

/// What a device shows, without the revision numbers: the tokens of every
/// item with their field, and its flags.
fn shown(c: &mut ClientProc) -> Result<BTreeMap<String, Value>, String> {
    let mut dump = c.ok(&json!({"op": "dump"}))?;
    let items = dump["items"].as_array_mut().ok_or("no items")?;
    Ok(items
        .iter_mut()
        .map(|i| {
            i["revision"] = Value::Null;
            (i["id"].as_str().unwrap_or_default().to_owned(), i.take())
        })
        .collect())
}

/// `device` syncs with the server that lost its last changes, but cannot
/// send it anything. It must notice (`spec/protocol.md` §6.9), and nothing
/// may change on it.
fn notices(device: &mut ClientProc) -> R {
    let before = shown(device)?;
    device.ok(&json!({"op": "trust"}))?;
    device.ok(&json!({"op": "net", "mode": "no-push"}))?;
    let synced = device.call(&json!({"op": "sync"}))?;
    let after = shown(device)?;
    device.ok(&json!({"op": "net", "mode": "on"}))?;
    let name = device.name.clone();
    ensure(before == after, || {
        format!("{name} shows other items after the restore: {before:?}, now {after:?}")
    })?;
    if let Reply::Error(kind, detail) = &synced
        && !is_connection_error(kind, detail)
        && !detail.contains("Restoring")
    {
        return Err(format!("{name}: sync: {detail}"));
    }
    let trust = device.ok(&json!({"op": "trust"}))?;
    let noticed = |s: &Value| s == "ServerBehind" || s == "Restoring";
    let seen = trust["seen"].as_array();
    ensure(seen.is_some_and(|s| s.iter().any(noticed)), || {
        format!("{name} did not notice that the server is behind: {trust}, {synced:?}")
    })
}

/// After the restore: every device notices it and keeps what it has, then
/// all converge with everything any of them had, a new device included.
/// `agreed` is what both showed before their last, unsent changes.
fn recover(
    p: &mut Pair,
    dir: &Path,
    agreed: &BTreeMap<String, Value>,
    more: &mut [&mut ClientProc],
) -> R {
    let (a, b) = (shown(&mut p.a)?, shown(&mut p.b)?);
    notices(&mut p.a)?;
    notices(&mut p.b)?;
    for c in more.iter_mut() {
        notices(c)?;
    }
    p.sync()?;
    let tokens = |v: &BTreeMap<String, Value>| tokens_in(json!(v).to_string().as_bytes());
    let (ta, tb, old) = (tokens(&a), tokens(&b), tokens(agreed));
    // Without what one of the two replaced itself since they agreed.
    let kept = |t: &&String| !old.contains(*t) || (ta.contains(*t) && tb.contains(*t));
    p.check_tokens(ta.union(&tb).filter(kept))?;
    let now = shown(&mut p.a)?;
    for (id, item) in a.iter().chain(&b) {
        // An item neither changed is exactly as before.
        let same =
            agreed.get(id) != Some(item) || (a.get(id) != b.get(id)) || now.get(id) == Some(item);
        ensure(now.contains_key(id) && same, || {
            format!("item {id} was {item}, now {:?}", now.get(id))
        })?;
    }
    let mut fresh = ClientProc::spawn("new-device", &dir.join("new-device"), 0, "on")?;
    fresh.ok(&json!({"op": "join", "kit": p.kit, "name": "new-device"}))?;
    let mut auditor = Auditor::new(&p.server.url(), &p.kit)?;
    let (x, y) = (auditor.device(&fresh.dir)?, auditor.device(&p.a.dir)?);
    ensure(x.personal == y.personal, || {
        format!(
            "a new device has {:?}, the others {:?}",
            x.personal, y.personal
        )
    })
}

fn restore(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    let backup = back_up(bin, dir, &p)?;
    p.change('a', "edit", 2)?;
    p.change('b', "create", 0)?;
    p.sync()?;
    let agreed = shown(&mut p.a)?;
    // Changes that never reached the old server, one per device.
    p.change('a', "edit", 3)?;
    p.change('b', "create", 0)?;
    lose_and_restore(&mut p, &backup)?;
    recover(&mut p, dir, &agreed, &mut [])
}

fn restore_chain(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    let backup = back_up(bin, dir, &p)?;
    let mut late = ClientProc::spawn("late", &dir.join("late"), 0, "on")?;
    late.ok(&json!({"op": "join", "kit": p.kit, "name": "late"}))?;
    let first = p.next * 10;
    p.next += 1;
    late.ok(
        &json!({"op": "act", "id": 9000, "kind": "create", "pick": 0, "field": 0,
                    "token": first, "max_items": 100}),
    )?;
    late.ok(&json!({"op": "sync"}))?;
    p.sync()?;
    let agreed = shown(&mut p.a)?;
    p.check(&[first])?;
    lose_and_restore(&mut p, &backup)?;
    recover(&mut p, dir, &agreed, &mut [&mut late])?;
    late.ok(&json!({"op": "sync"})).map(|_| ())
}

fn stale_edit(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    // B changes the notes and sends them; A has the editor open since
    // before and saves a new user name after its next sync.
    let notes = p.change('b', "edit", 3)?;
    p.device('b').ok(&json!({"op": "sync"}))?;
    let user = p.change('a', "stale", 1)?;
    p.sync()?;
    p.check(&[notes, user])
}

fn offline_unlock(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    p.sync()?;
    p.a.kill()?;
    p.a = ClientProc::spawn("a", &dir.join("a"), 0, "off")?;
    p.a.ok(&json!({"op": "open"})).map(|_| ())
}

fn offline_after_join(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    p.b = ClientProc::spawn("c", &dir.join("c"), 0, "on")?;
    p.b.ok(&json!({"op": "join", "kit": p.kit, "name": "c"}))?;
    p.b.kill()?;
    p.b = ClientProc::spawn("c", &dir.join("c"), 0, "off")?;
    p.b.ok(&json!({"op": "open"})).map(|_| ())
}

fn offline_start(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    // One more unlock online: see `offline_unlock`.
    for net in ["on", "off"] {
        p.a.kill()?;
        p.a = ClientProc::spawn("a", &dir.join("a"), 0, net)?;
        p.a.ok(&json!({"op": "open"}))?;
    }
    let value = p.change('a', "edit", 3)?;
    p.a.ok(&json!({"op": "net", "mode": "on"}))?;
    p.sync()?;
    p.check(&[value])
}

fn lost_answer(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    p.change('a', "edit", 2)?;
    // The server takes the commit; the client never hears of it.
    p.a.ok(&json!({"op": "net", "mode": "lose-push"}))?;
    let _ = p.a.call(&json!({"op": "sync"}))?;
    let newest = p.change('a', "edit", 2)?;
    p.a.ok(&json!({"op": "net", "mode": "on"}))?;
    p.sync()?;
    p.check(&[newest])?;
    let shown = p.a.ok(&json!({"op": "dump"}))?.to_string();
    let current = format!(r#"["password","{}"]"#, token(newest));
    ensure(shown.contains(&current), || {
        "the password saved last is no longer the current one".to_owned()
    })
}

fn lost_answer_delete(bin: &Path, dir: &Path) -> R {
    let mut p = Pair::new(bin, dir)?;
    p.change('a', "trash", 0)?;
    p.a.ok(&json!({"op": "net", "mode": "lose-push"}))?;
    let _ = p.a.call(&json!({"op": "sync"}))?;
    p.change('a', "delete", 0)?;
    p.a.ok(&json!({"op": "net", "mode": "on"}))?;
    p.sync()?;
    p.check(&[])?;
    let audit = Auditor::new(&p.server.url(), &p.kit)?.device(&p.b.dir)?;
    ensure(audit.items.values().any(|i| i.deleted), || {
        "the deleted item came back".to_owned()
    })
}
