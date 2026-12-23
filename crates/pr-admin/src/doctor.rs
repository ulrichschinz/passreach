// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! `passreach-admin doctor` (card A-03, `04` §4.5): checks a server's data
//! directory and surroundings. Every problem names its remedy. Read-only:
//! it opens the database read-only and changes nothing, so it may run
//! beside `passreachd`.

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant, SystemTime};

use pr_server::{backup, seedwrap, store};

/// How a check ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Level {
    /// Fine.
    Ok,
    /// Works, but should be fixed.
    Warn,
    /// Broken or unsafe.
    Fail,
    /// Could not be checked here.
    Skip,
}

/// One check.
#[derive(Debug)]
pub struct Check {
    /// Short name.
    pub name: &'static str,
    /// Outcome.
    pub level: Level,
    /// What was found.
    pub detail: String,
    /// What to do (for Warn and Fail).
    pub fix: Option<String>,
}

fn ok(name: &'static str, detail: impl Into<String>) -> Check {
    Check {
        name,
        level: Level::Ok,
        detail: detail.into(),
        fix: None,
    }
}

fn bad(
    name: &'static str,
    level: Level,
    detail: impl Into<String>,
    fix: impl Into<String>,
) -> Check {
    Check {
        name,
        level,
        detail: detail.into(),
        fix: Some(fix.into()),
    }
}

/// Options of a doctor run.
#[derive(Debug, Default)]
pub struct Options {
    /// The data directory.
    pub data: PathBuf,
    /// The seed wrap key, if given.
    pub seed_key: Option<PathBuf>,
    /// Where backups land (default `/var/backups/passreach` if present).
    pub backups: Option<PathBuf>,
    /// The upstream `passreachd` listens on (default `127.0.0.1:8787`).
    pub upstream: String,
    /// Run `tailscale` (off in tests).
    pub tailscale: bool,
}

/// Backups older than this warn, older than `BACKUP_FAIL` fail.
const BACKUP_WARN: u64 = 2 * 86_400;
const BACKUP_FAIL: u64 = 7 * 86_400;
/// Free space below this warns, below `DISK_FAIL` fails.
const DISK_WARN: u64 = 1024 * 1024 * 1024;
const DISK_FAIL: u64 = 100 * 1024 * 1024;

/// Runs all checks.
#[must_use]
pub fn run(o: &Options) -> Vec<Check> {
    let mut out = Vec::new();
    out.push(permissions(&o.data));
    let db = o.data.join(backup::DB_NAME);
    if !db.is_file() {
        out.push(bad(
            "database",
            Level::Fail,
            format!("{}: missing", db.display()),
            "is --data the directory passreachd uses (systemd: /var/lib/passreach/data)? \
             A new server creates it on first start",
        ));
    } else {
        out.extend(database(&db));
        out.push(seed(&db, o.seed_key.as_deref()));
    }
    out.extend(leftovers(&o.data));
    out.extend(backups(o.backups.as_deref()));
    out.push(disk(&o.data));
    out.push(listening(&o.upstream));
    if o.tailscale {
        out.push(tailscale(&o.upstream));
    }
    out
}

#[cfg(unix)]
fn mode(p: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p)
        .ok()
        .map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode(_: &Path) -> Option<u32> {
    None
}

fn permissions(data: &Path) -> Check {
    let name = "permissions";
    if !data.is_dir() {
        return bad(
            name,
            Level::Fail,
            format!("{}: not a directory", data.display()),
            "pass the data directory of passreachd with --data",
        );
    }
    let mut loose = Vec::new();
    for p in [data.to_path_buf(), data.join(backup::DB_NAME)] {
        if let Some(m) = mode(&p)
            && m & 0o077 != 0
        {
            loose.push(format!("{} is {m:04o}", p.display()));
        }
    }
    if loose.is_empty() {
        ok(
            name,
            "data directory and database closed to group and others",
        )
    } else {
        bad(
            name,
            Level::Fail,
            loose.join("; "),
            format!(
                "chmod 700 {d} && chmod 600 {d}/{db}*",
                d = data.display(),
                db = backup::DB_NAME
            ),
        )
    }
}

fn database(db: &Path) -> Vec<Check> {
    let restore = "stop passreachd and restore the newest backup: \
                   passreachd restore --from FILE --key KEYFILE --data NEWDIR --seed-key FILE";
    let conn = match rusqlite::Connection::open_with_flags(
        db,
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(c) => c,
        Err(e) => {
            return vec![bad(
                "database",
                Level::Fail,
                format!("does not open: {e}"),
                restore,
            )];
        }
    };
    let _ = conn.busy_timeout(Duration::from_secs(10));
    let mut out = Vec::new();
    let check: Result<Vec<String>, _> = conn
        .prepare("PRAGMA integrity_check")
        .and_then(|mut s| s.query_map([], |r| r.get::<_, String>(0))?.collect());
    out.push(match check {
        Ok(rows) if rows == ["ok"] => ok("database", "SQLite integrity check passed"),
        Ok(rows) => bad(
            "database",
            Level::Fail,
            format!("integrity check: {}", rows.join("; ")),
            restore,
        ),
        Err(e) => bad(
            "database",
            Level::Fail,
            format!("integrity check: {e}"),
            restore,
        ),
    });
    let schema: Result<i32, _> = conn.pragma_query_value(None, "user_version", |r| r.get(0));
    out.push(match schema {
        Ok(v) if v == store::SCHEMA_VERSION => ok("schema", format!("version {v}")),
        Ok(v) if v < store::SCHEMA_VERSION => bad(
            "schema",
            Level::Warn,
            format!("version {v}, this release uses {}", store::SCHEMA_VERSION),
            "restart passreachd of this release; it migrates the database on start",
        ),
        Ok(v) => bad(
            "schema",
            Level::Fail,
            format!(
                "version {v} is newer than this tool ({})",
                store::SCHEMA_VERSION
            ),
            "install passreach-admin of the same release as passreachd",
        ),
        Err(e) => bad("schema", Level::Fail, format!("{e}"), restore),
    });
    let snap: Result<Option<Vec<u8>>, _> =
        match conn.query_row("SELECT snapshot FROM state WHERE id = 1", [], |r| r.get(0)) {
            Ok(v) => Ok(Some(v)),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e),
        };
    out.push(match snap {
        Ok(None) => ok("state", "empty (no account yet)"),
        Ok(Some(s)) => match crate::domain(Some(&s)) {
            // The server stores its start state; the installer looks for
            // this text as well.
            Ok(d)
                if d.account_infos().is_empty()
                    && d.invite_infos()
                        .iter()
                        .all(|i| i.expires.is_some_and(|e| crate::unix_now() > e)) =>
            {
                ok("state", "empty (no account yet)")
            }
            Ok(d) => ok(
                "state",
                format!(
                    "{} account(s), {} invitation(s)",
                    d.account_infos().len(),
                    d.invite_infos().len()
                ),
            ),
            Err(e) => bad("state", Level::Fail, e, restore),
        },
        Err(e) => bad("state", Level::Fail, format!("{e}"), restore),
    });
    out
}

/// Not written to for an hour: a backup that is running right now is no
/// leftover.
fn abandoned(f: &std::fs::DirEntry) -> bool {
    f.metadata()
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.elapsed().ok())
        .is_some_and(|age| age > Duration::from_secs(3600))
}

/// Files with readable server data beside the database; nothing if there
/// are none.
fn leftovers(data: &Path) -> Vec<Check> {
    let mut out = Vec::new();
    let copies = store::copies(data);
    if !copies.is_empty() {
        let days = store::COPY_KEEP.as_secs() / 86_400;
        out.push(ok(
            "old copy",
            format!(
                "{} from before the last migration; passreachd deletes it after {days} days",
                copies
                    .iter()
                    .map(|(p, _)| p.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ));
    }
    let scratch: Vec<String> = std::fs::read_dir(data)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|f| {
            let name = f.file_name();
            let name = name.to_string_lossy();
            abandoned(f) && backup::SCRATCH.iter().any(|p| name.starts_with(p))
        })
        .map(|f| f.path().display().to_string())
        .collect();
    if !scratch.is_empty() {
        out.push(bad(
            "leftovers",
            Level::Warn,
            format!(
                "{}: from an interrupted backup or export",
                scratch.join(", ")
            ),
            "restart passreachd or make a backup; both delete them",
        ));
    }
    out
}

fn seed(db: &Path, key: Option<&Path>) -> Check {
    let name = "server key";
    // Only the lengths are read: the plaintext seed never leaves SQLite.
    let len = |k: &str| -> Result<Option<usize>, String> {
        let conn = rusqlite::Connection::open_with_flags(
            db,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| e.to_string())?;
        match conn.query_row("SELECT length(value) FROM meta WHERE key = ?1", [k], |r| {
            r.get::<_, i64>(0)
        }) {
            Ok(v) => Ok(Some(usize::try_from(v).unwrap_or(0))),
            Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
            Err(e) => Err(e.to_string()),
        }
    };
    let wrapped = match len("server_sig_seed_wrapped") {
        Ok(w) => w.is_some(),
        Err(e) => return bad(name, Level::Fail, e, "see the database check"),
    };
    let plain = len("server_sig_seed").ok().flatten();
    let key_path = seedwrap::key_path(key.map(Path::to_path_buf));
    if wrapped {
        let Some(kp) = key_path else {
            return bad(
                name,
                Level::Skip,
                "stored wrapped (ADR 0694); not opened without the key",
                "to check that the key opens it: --seed-key /etc/passreach/seed-key (as root)",
            );
        };
        let k = match seedwrap::read_key(&kp) {
            Ok(k) => k,
            Err(e) => {
                return bad(
                    name,
                    Level::Fail,
                    e,
                    "fix the key file (chmod 600, 32 bytes)",
                );
            }
        };
        return match backup::server_id_of(db, Some(&k)) {
            Ok(id) => ok(
                name,
                format!(
                    "stored wrapped; the key opens it (server id {})",
                    pr_mock_server::util::hex(&id[..8])
                ),
            ),
            Err(e) => bad(
                name,
                Level::Fail,
                format!("the key does not open it: {e}"),
                "use the seed key this server was set up with; without it the server identity is lost",
            ),
        };
    }
    match plain {
        Some(n) if n == pr_crypto::SIGNING_SEED_LEN => bad(
            name,
            Level::Warn,
            "stored unwrapped in the database",
            "create a key (head -c 32 /dev/urandom > /etc/passreach/seed-key; chmod 600) and \
             start passreachd with --seed-key (or LoadCredential=passreachd-seed-key); it \
             wraps the key on start (ADR 0694)",
        ),
        Some(_) => bad(
            name,
            Level::Fail,
            "malformed",
            "restore the newest backup (passreachd restore)",
        ),
        None => bad(
            name,
            Level::Fail,
            "missing",
            "start passreachd once; it creates the server identity",
        ),
    }
}

fn backups(dir: Option<&Path>) -> Vec<Check> {
    let name = "backups";
    let default = Path::new("/var/backups/passreach");
    let dir = match dir {
        Some(d) => d.to_path_buf(),
        None if default.is_dir() => default.to_path_buf(),
        None => {
            return vec![bad(
                name,
                Level::Warn,
                "no backup directory found",
                "pass --backups DIR, or install the daily backup timer (deploy/install.sh)",
            )];
        }
    };
    let Ok(entries) = std::fs::read_dir(&dir) else {
        return vec![bad(
            name,
            Level::Fail,
            format!("{}: not readable", dir.display()),
            "run doctor as a user that can read the backups (root or passreach)",
        )];
    };
    let mut newest: Option<(SystemTime, PathBuf)> = None;
    let mut partial = Vec::new();
    for e in entries.flatten() {
        let p = e.path();
        if !backup::is_backup(&p) {
            continue;
        }
        if backup::is_partial(&p) {
            if abandoned(&e) {
                partial.push(p.display().to_string());
            }
            continue;
        }
        if let Ok(t) = e.metadata().and_then(|m| m.modified())
            && newest.as_ref().is_none_or(|(n, _)| t > *n)
        {
            newest = Some((t, p));
        }
    }
    let mut out = vec![newest_backup(&dir, newest)];
    if !partial.is_empty() {
        out.push(bad(
            "leftovers",
            Level::Warn,
            format!("{}: from an interrupted backup", partial.join(", ")),
            "the next complete backup into this directory deletes them; if they come back: \
             journalctl -u passreachd-backup",
        ));
    }
    out
}

/// Whether the newest complete backup in `dir` is recent enough.
fn newest_backup(dir: &Path, newest: Option<(SystemTime, PathBuf)>) -> Check {
    let name = "backups";
    let Some((t, p)) = newest else {
        return bad(
            name,
            Level::Fail,
            format!("no backup in {}", dir.display()),
            "make one now: passreach-admin --data DIR backup --key KEYFILE --out FILE; \
             enable the timer: systemctl enable --now passreachd-backup.timer",
        );
    };
    let age = SystemTime::now()
        .duration_since(t)
        .map_or(0, |d| d.as_secs());
    let days = age / 86_400;
    let hours = age % 86_400 / 3600;
    let detail = format!("newest {} ({days} d {hours} h old)", p.display());
    let fix = "check the timer: systemctl status passreachd-backup.timer; \
               journalctl -u passreachd-backup";
    if age > BACKUP_FAIL {
        bad(name, Level::Fail, detail, fix)
    } else if age > BACKUP_WARN {
        bad(name, Level::Warn, detail, fix)
    } else {
        ok(name, format!("{detail}; copy it off this machine too"))
    }
}

/// Free bytes on the file system of `dir` (via POSIX `df -Pk`).
fn free_bytes(dir: &Path) -> Option<u64> {
    let out = Command::new("df")
        .arg("-Pk")
        .arg(dir)
        .stderr(Stdio::null())
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().nth(1)?;
    let kib: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    kib.checked_mul(1024)
}

fn disk(data: &Path) -> Check {
    let name = "disk space";
    let Some(free) = free_bytes(data) else {
        return bad(
            name,
            Level::Skip,
            "df did not answer",
            "check by hand: df -h DIR",
        );
    };
    let mib = free / (1024 * 1024);
    let detail = format!("{mib} MiB free");
    let fix = "free space on this file system; passreachd refuses writes when the disk is full";
    if free < DISK_FAIL {
        bad(name, Level::Fail, detail, fix)
    } else if free < DISK_WARN {
        bad(name, Level::Warn, detail, fix)
    } else {
        ok(name, detail)
    }
}

fn listening(upstream: &str) -> Check {
    let name = "passreachd";
    let addr = upstream
        .trim_start_matches("http://")
        .trim_end_matches('/')
        .to_owned();
    let Ok(sock) = addr.parse::<std::net::SocketAddr>() else {
        return bad(
            name,
            Level::Skip,
            format!("{upstream}: not an address"),
            "--upstream HOST:PORT",
        );
    };
    match std::net::TcpStream::connect_timeout(&sock, Duration::from_secs(2)) {
        Ok(_) => ok(name, format!("listening on {addr}")),
        Err(e) => bad(
            name,
            Level::Fail,
            format!("nothing listens on {addr}: {e}"),
            "systemctl status passreachd; journalctl -u passreachd",
        ),
    }
}

/// Runs a command with a time limit; its stdout, if it succeeded.
fn output_within(cmd: &mut Command, limit: Duration) -> Option<String> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .stdin(Stdio::null())
        .spawn()
        .ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => break,
            Ok(None) if start.elapsed() < limit => std::thread::sleep(Duration::from_millis(50)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
    let out = child.wait_with_output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Does a `tailscale serve status --json` answer forward to `upstream`?
#[must_use]
pub fn serve_forwards(status_json: &str, upstream: &str) -> bool {
    let port = upstream.rsplit(':').next().unwrap_or("8787");
    ["127.0.0.1", "localhost"].iter().any(|h| {
        status_json.contains(&format!("\"http://{h}:{port}\""))
            || status_json.contains(&format!("\"http://{h}:{port}/\""))
    })
}

fn tailscale(upstream: &str) -> Check {
    let name = "tailscale serve";
    let fix = format!(
        "tailscale serve --bg --https=443 http://{}",
        upstream.trim_start_matches("http://")
    );
    let Some(status) = output_within(
        Command::new("tailscale").args(["serve", "status", "--json"]),
        Duration::from_secs(5),
    ) else {
        return bad(
            name,
            Level::Warn,
            "tailscale did not answer (not installed, not running or not permitted)",
            format!("install and log in to Tailscale, then: {fix}"),
        );
    };
    if serve_forwards(&status, upstream) {
        ok(name, format!("forwards HTTPS to {upstream}"))
    } else {
        bad(
            name,
            Level::Fail,
            format!("no serve rule forwards to {upstream}; clients cannot reach the server"),
            fix,
        )
    }
}

/// The report as text; the number of failures.
#[must_use]
pub fn render(checks: &[Check]) -> (String, usize) {
    let mut s = String::new();
    let mut fails = 0;
    for c in checks {
        let tag = match c.level {
            Level::Ok => "ok  ",
            Level::Warn => "WARN",
            Level::Fail => {
                fails += 1;
                "FAIL"
            }
            Level::Skip => "-   ",
        };
        s.push_str(&format!("{tag}  {:<16} {}\n", c.name, c.detail));
        if let Some(f) = c.fix.as_ref().filter(|_| c.level != Level::Ok) {
            s.push_str(&format!("      {:<16} fix: {f}\n", ""));
        }
    }
    let warns = checks.iter().filter(|c| c.level == Level::Warn).count();
    s.push_str(&match (fails, warns) {
        (0, 0) => "No problems found.".to_owned(),
        (0, w) => format!("{w} warning(s), no failures."),
        (f, w) => format!("{f} failure(s), {w} warning(s)."),
    });
    (s, fails)
}
