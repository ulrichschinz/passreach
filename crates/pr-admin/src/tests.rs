// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

use super::*;

fn dir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pr-admin-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

/// A data directory as `passreachd` leaves it: database and server key.
fn server_dir(tag: &str) -> PathBuf {
    let d = dir(tag);
    let db = store::Store::open(&d).unwrap();
    let key = pr_crypto::SigningKey::generate().unwrap();
    db.set_server_seed(&key.to_seed_bytes()[..]).unwrap();
    d
}

/// [`server_dir`] with one account.
fn dir_with_account(tag: &str) -> PathBuf {
    let d = server_dir(tag);
    let kdf = pr_crypto::KdfParams::new(
        pr_crypto::KdfParams::MIN_M_KIB,
        pr_crypto::KdfParams::MIN_T,
        pr_crypto::KdfParams::P,
    );
    let time = 1_700_000_000;
    let a = pr_account::new_account(pr_account::NewAccountInput {
        device: pr_account::DeviceKeys::generate().unwrap(),
        device_name: "test".to_owned(),
        platform: "test".to_owned(),
        password: &pr_account::Password::new("correct horse battery staple"),
        kdf: kdf.unwrap(),
        time,
    })
    .unwrap();
    let genesis = |vault| {
        let author = pr_vault::Author {
            account_id: a.account_id,
            device_id: a.device.device_id,
            chain_seq: 0,
            key: &a.device.sig,
        };
        let changes = pr_vault::Changes {
            records: Vec::new(),
            purged: Vec::new(),
            epoch: 0,
            time,
            author: &author,
        };
        let c = pr_vault::build_commit(&pr_vault::VaultState::empty(vault), changes).unwrap();
        pr_format::VaultGenesis {
            commit: c.commit,
            records: c.records,
        }
    };
    let mut state = domain(None).unwrap();
    let token = state.add_invite(None, None);
    let (vault, personal) = (genesis(a.account_vault_id), genesis(a.personal_vault_id));
    let req = a.create_request(token, vault, personal).unwrap();
    let raw = pr_format::Wire::encode(&req).unwrap();
    let ctx = pr_mock_server::domain::Ctx {
        now: time,
        source: None,
    };
    let body = pr_mock_server::cbor::decode(&raw).unwrap();
    state.create_account(&body, &raw, &ctx).unwrap();
    let db = store::Store::open(&d).unwrap();
    db.save_snapshot(&state.to_snapshot()).unwrap();
    d
}

fn cmd(data: &Path, words: &[&str]) -> Result<String, String> {
    let mut v = vec!["--data".to_owned(), data.display().to_string()];
    v.extend(words.iter().map(|s| (*s).to_owned()));
    run(&parse(&v)?)
}

fn field<'a>(out: &'a str, name: &str) -> &'a str {
    out.lines()
        .find_map(|l| l.strip_prefix(name))
        .map(str::trim)
        .unwrap()
}

#[test]
fn banner_names_the_binary() {
    assert!(banner().starts_with("passreach-admin "));
}

#[test]
fn every_command_has_help() {
    for words in [
        "invite create",
        "invite list",
        "invite revoke",
        "accounts list",
        "accounts quota",
        "accounts delete",
        "accounts export",
        "accounts reopen",
        "server info",
        "backup",
        "doctor",
    ] {
        let mut v: Vec<String> = words.split(' ').map(str::to_owned).collect();
        v.push("--help".to_owned());
        let out = run(&parse(&v).unwrap()).unwrap();
        assert!(out.starts_with("usage: passreach-admin"), "{words}");
        assert!(out.contains(words), "{words}: {out}");
    }
    assert!(run(&parse(&[]).unwrap()).unwrap().contains("commands:"));
    assert!(parse(&["--bogus".to_owned()]).is_err());
}

#[test]
fn utc_dates() {
    assert_eq!(utc(0), "1970-01-01 00:00:00Z");
    assert_eq!(utc(951_782_400), "2000-02-29 00:00:00Z");
    assert_eq!(utc(1_797_253_199), "2026-12-14 12:59:59Z");
}

#[test]
fn invite_create_list_revoke() {
    let d = server_dir("invites");
    let out = cmd(&d, &["invite", "create", "--expires-days", "30"]).unwrap();
    let id = field(&out, "id").to_owned();
    let token = field(&out, "invite").to_owned();
    assert_eq!(token.len(), 64);
    assert!(field(&out, "link").starts_with("passreach:invite?u=http%3A%2F%2F127.0.0.1%3A8787&f="));
    let second = cmd(&d, &["invite", "create"]).unwrap();
    // Without --expires-days: a week, never for good.
    let now = unix_now();
    let week = utc(now + 7 * 86_400);
    assert_eq!(field(&second, "expires")[..10], week[..10]);

    let list = cmd(&d, &["invite", "list"]).unwrap();
    assert_eq!(list.lines().count(), 3);
    assert!(list.contains(&id));
    // The token never appears in a listing.
    assert!(!list.contains(&token));
    assert!(
        list.lines()
            .all(|l| !l.contains("used ") || l.starts_with("id"))
    );

    // The daemon would see both after a restart.
    let snap = store::Store::open(&d)
        .unwrap()
        .load_snapshot()
        .unwrap()
        .unwrap();
    assert_eq!(domain(Some(&snap)).unwrap().invite_infos().len(), 2);

    assert!(cmd(&d, &["invite", "revoke", "ab"]).is_err());
    assert!(cmd(&d, &["invite", "revoke", "zzzzzz"]).is_err());
    let out = cmd(&d, &["invite", "revoke", &id[..6]]).unwrap();
    assert_eq!(field(&out, "revoked"), id);
    let list = cmd(&d, &["invite", "list"]).unwrap();
    assert_eq!(list.lines().count(), 2);
    assert!(!list.contains(&id));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn invitations_per_person_and_account_commands() {
    let d = server_dir("perperson");
    let out = cmd(&d, &["invite", "create", "--for", "  Anna Example "]).unwrap();
    assert_eq!(field(&out, "for"), "Anna Example");
    let id = field(&out, "id").to_owned();
    let list = cmd(&d, &["invite", "list"]).unwrap();
    let row = list.lines().find(|l| l.starts_with(&id)).unwrap();
    assert!(row.contains("Anna Example"), "{row}");
    // The note survives the stored state.
    let snap = store::Store::open(&d)
        .unwrap()
        .load_snapshot()
        .unwrap()
        .unwrap();
    let infos = domain(Some(&snap)).unwrap().invite_infos();
    assert_eq!(infos[0].note.as_deref(), Some("Anna Example"));
    // Notes are bounded and free of control characters.
    let long = "x".repeat(65);
    assert!(cmd(&d, &["invite", "create", "--for", &long]).is_err());
    assert!(cmd(&d, &["invite", "create", "--for", "a\nb"]).is_err());
    assert!(cmd(&d, &["invite", "create", "--for", "  "]).is_err());

    // Account commands name unknown accounts and need a long enough prefix.
    assert!(cmd(&d, &["accounts", "delete", "ab", "--yes"]).is_err());
    assert!(cmd(&d, &["accounts", "delete", "abcd"]).is_err());
    assert!(cmd(&d, &["accounts", "quota", "abcd", "100"]).is_err());
    assert!(cmd(&d, &["accounts", "quota", "abcd", "0"]).is_err());
    let key = d.join("export.key");
    backup::keygen(&key).unwrap();
    let key_s = key.display().to_string();
    let out_s = d.join("x.export").display().to_string();
    assert!(
        cmd(
            &d,
            &[
                "accounts", "export", "abcd", "--key", &key_s, "--out", &out_s
            ]
        )
        .is_err()
    );
    assert!(!d.join("x.export").exists());
    // No scratch directory is left behind.
    assert!(std::fs::read_dir(&d).unwrap().all(|e| {
        !e.unwrap()
            .file_name()
            .to_string_lossy()
            .starts_with(".export")
    }));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn changes_refused_while_server_holds_the_lock() {
    let d = server_dir("locked");
    let held = lock::acquire(&d).unwrap();
    let err = cmd(&d, &["invite", "create"]).unwrap_err();
    assert!(err.contains("in use"), "{err}");
    // Reading still works beside the server.
    assert_eq!(cmd(&d, &["invite", "list"]).unwrap().lines().count(), 1);
    drop(held);
    assert!(cmd(&d, &["invite", "create"]).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn missing_database_fails_without_creating_one() {
    let d = dir("missing");
    assert!(cmd(&d, &["invite", "create"]).is_err());
    assert!(cmd(&d, &["accounts", "list"]).is_err());
    assert!(!d.join(backup::DB_NAME).exists());
}

#[test]
fn server_info_accounts_and_backup() {
    let d = server_dir("info");
    let info = cmd(&d, &["server", "info"]).unwrap();
    let id = field(&info, "server_id").to_owned();
    assert_eq!(id.len(), 64);
    assert!(field(&info, "schema").starts_with(&store::SCHEMA_VERSION.to_string()));
    assert_eq!(field(&info, "accounts"), "0");

    let accounts = cmd(&d, &["accounts", "list"]).unwrap();
    assert_eq!(accounts.lines().count(), 1);

    let key = d.join("backup.key");
    backup::keygen(&key).unwrap();
    let out_file = d.join("server.backup");
    let key_s = key.display().to_string();
    let out_s = out_file.display().to_string();
    let out = cmd(&d, &["backup", "--key", &key_s, "--out", &out_s]).unwrap();
    assert_eq!(field(&out, "server_id"), id);
    assert!(out_file.is_file());
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn wrapped_seed_needs_the_seed_key() {
    let d = dir("wrapped");
    let db = store::Store::open(&d).unwrap();
    let k = pr_crypto::SymmetricKey::generate().unwrap();
    let key = pr_crypto::SigningKey::generate().unwrap();
    db.set_server_seed_wrapped(&seedwrap::wrap(&k, &key.to_seed_bytes()[..]).unwrap())
        .unwrap();
    drop(db);
    // Fail closed: no invitation is stored without a link to pin.
    assert!(cmd(&d, &["invite", "create"]).is_err());
    assert_eq!(cmd(&d, &["invite", "list"]).unwrap().lines().count(), 1);
    let _ = std::fs::remove_dir_all(&d);
}

fn doctor_opts(data: &Path, backups: Option<PathBuf>) -> doctor::Options {
    doctor::Options {
        data: data.to_path_buf(),
        seed_key: None,
        backups,
        // A port nothing listens on: the check must fail, not hang.
        upstream: {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        },
        tailscale: false,
    }
}

fn level(checks: &[doctor::Check], name: &str) -> doctor::Level {
    checks.iter().find(|c| c.name == name).unwrap().level
}

#[test]
fn doctor_checks_a_server_directory() {
    use doctor::Level;
    let d = server_dir("doctor");
    let bak = dir("doctor-bak");
    std::fs::create_dir_all(&bak).unwrap();
    // Without a backup: failure with a fix.
    let checks = doctor::run(&doctor_opts(&d, Some(bak.clone())));
    assert_eq!(level(&checks, "permissions"), Level::Ok);
    assert_eq!(level(&checks, "database"), Level::Ok);
    assert_eq!(level(&checks, "schema"), Level::Ok);
    assert_eq!(level(&checks, "state"), Level::Ok);
    // The test server keeps its key unwrapped.
    assert_eq!(level(&checks, "server key"), Level::Warn);
    assert_eq!(level(&checks, "backups"), Level::Fail);
    assert_eq!(level(&checks, "passreachd"), Level::Fail);
    assert!(
        checks
            .iter()
            .all(|c| c.level == Level::Ok || c.fix.is_some())
    );
    let (text, fails) = doctor::render(&checks);
    assert_eq!(fails, 2, "{text}");
    assert!(text.contains("fix: "), "{text}");

    // A fresh backup is found by its magic; other files are ignored.
    let key = bak.join("backup.key");
    backup::keygen(&key).unwrap();
    std::fs::write(bak.join("notes.txt"), b"not a backup").unwrap();
    cmd(
        &d,
        &[
            "backup",
            "--key",
            &key.display().to_string(),
            "--out",
            &bak.join("passreachd-1.prbak").display().to_string(),
        ],
    )
    .unwrap();
    let checks = doctor::run(&doctor_opts(&d, Some(bak.clone())));
    assert_eq!(level(&checks, "backups"), Level::Ok);

    // Loose permissions fail.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o755)).unwrap();
        let checks = doctor::run(&doctor_opts(&d, Some(bak.clone())));
        assert_eq!(level(&checks, "permissions"), Level::Fail);
    }
    // The command fails while a check fails, and lists every check.
    let e = cmd(
        &d,
        &[
            "doctor",
            "--no-tailscale",
            "--backups",
            &bak.display().to_string(),
        ],
    )
    .unwrap_err();
    assert!(e.contains("permissions") && e.contains("disk space"), "{e}");

    // A missing database fails without panicking.
    let empty = dir("doctor-empty");
    std::fs::create_dir_all(&empty).unwrap();
    let checks = doctor::run(&doctor_opts(&empty, Some(bak.clone())));
    assert_eq!(level(&checks, "database"), Level::Fail);
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&bak);
    let _ = std::fs::remove_dir_all(&empty);
}

#[test]
fn doctor_reads_tailscale_serve_status() {
    let status =
        r#"{"Web":{"host.ts.net:443":{"Handlers":{"/":{"Proxy":"http://127.0.0.1:8787"}}}}}"#;
    assert!(doctor::serve_forwards(status, "127.0.0.1:8787"));
    assert!(!doctor::serve_forwards(status, "127.0.0.1:9999"));
    assert!(!doctor::serve_forwards("{}", "127.0.0.1:8787"));
}

#[cfg(unix)]
#[test]
fn doctor_opens_a_wrapped_seed_only_with_its_key() {
    use doctor::Level;
    use std::os::unix::fs::PermissionsExt;
    let d = dir("doctor-wrapped");
    let db = store::Store::open(&d).unwrap();
    let key_file = |name: &str| {
        let p = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        let mut raw = [0u8; 32];
        pr_crypto::random_bytes(&mut raw).unwrap();
        std::fs::write(&p, raw).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        p
    };
    let good = key_file("pr-admin-seed-good");
    let other = key_file("pr-admin-seed-other");
    let k = seedwrap::read_key(&good).unwrap();
    let sk = pr_crypto::SigningKey::generate().unwrap();
    db.set_server_seed_wrapped(&seedwrap::wrap(&k, &sk.to_seed_bytes()[..]).unwrap())
        .unwrap();
    drop(db);
    let mut o = doctor_opts(&d, None);
    assert_eq!(level(&doctor::run(&o), "server key"), Level::Skip);
    o.seed_key = Some(good.clone());
    assert_eq!(level(&doctor::run(&o), "server key"), Level::Ok);
    o.seed_key = Some(other.clone());
    assert_eq!(level(&doctor::run(&o), "server key"), Level::Fail);
    for p in [&good, &other] {
        let _ = std::fs::remove_file(p);
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// A killed backup leaves the start of one under a temporary name. It is no
/// backup, and once nobody writes it any more it is reported.
#[test]
fn doctor_does_not_take_an_unfinished_backup_for_one() {
    use doctor::Level;
    let d = server_dir("doctor-partial");
    let bak = dir("doctor-partial-bak");
    std::fs::create_dir_all(&bak).unwrap();
    let key = d.join("backup.key");
    backup::keygen(&key).unwrap();
    let done = bak.join("passreachd-1.prbak");
    let (key_s, done_s) = (key.display().to_string(), done.display().to_string());
    cmd(&d, &["backup", "--key", &key_s, "--out", &done_s]).unwrap();
    let start = std::fs::read(&done).unwrap()[..3000].to_vec();
    std::fs::remove_file(&done).unwrap();
    let partial = bak.join("passreachd-2.prbak.tmp-77");
    std::fs::write(&partial, start).unwrap();
    let checks = doctor::run(&doctor_opts(&d, Some(bak.clone())));
    assert_eq!(level(&checks, "backups"), Level::Fail);
    assert!(
        checks.iter().all(|c| c.name != "leftovers"),
        "it may be running"
    );
    std::fs::File::options()
        .write(true)
        .open(&partial)
        .unwrap()
        .set_modified(std::time::SystemTime::now() - std::time::Duration::from_secs(7200))
        .unwrap();
    let checks = doctor::run(&doctor_opts(&d, Some(bak.clone())));
    assert_eq!(level(&checks, "backups"), Level::Fail);
    assert_eq!(level(&checks, "leftovers"), Level::Warn);
    let _ = std::fs::remove_dir_all(&d);
    let _ = std::fs::remove_dir_all(&bak);
}

/// After `accounts delete` no file of the data directory names the account,
/// not even in pages that were freed before.
#[test]
fn a_deleted_account_is_nowhere_in_the_files() {
    let d = dir_with_account("delete");
    let snap = {
        let db = store::Store::open(&d).unwrap();
        db.load_snapshot().unwrap().unwrap()
    };
    let id = domain(Some(&snap)).unwrap().account_infos()[0].id;
    // Earlier copies of the state in free pages, as a server before
    // ADR 0737 left them.
    {
        let c = rusqlite::Connection::open(d.join(backup::DB_NAME)).unwrap();
        c.execute_batch("PRAGMA secure_delete = OFF; CREATE TABLE old (x BLOB);")
            .unwrap();
        for _ in 0..3 {
            c.execute("INSERT INTO old VALUES (?1)", [&snap]).unwrap();
        }
        c.execute_batch("DROP TABLE old;").unwrap();
    }
    let hits = || -> usize {
        std::fs::read_dir(&d)
            .unwrap()
            .map(|f| std::fs::read(f.unwrap().path()).unwrap())
            .map(|b| b.windows(id.len()).filter(|w| *w == id).count())
            .sum()
    };
    let live = snap.windows(id.len()).filter(|w| *w == id).count();
    assert!(hits() > live, "free pages hold it too");
    let out = cmd(&d, &["accounts", "delete", &hex(&id), "--yes"]).unwrap();
    assert!(!out.contains("warning"), "{out}");
    assert_eq!(hits(), 0);
    let _ = std::fs::remove_dir_all(&d);
}

/// An account of a restored server can be let go without its devices.
#[test]
fn a_restored_account_is_reopened() {
    let d = dir_with_account("reopen");
    store::mark_restored(&d.join(backup::DB_NAME)).unwrap();
    let state = |d: &Path| cmd(d, &["accounts", "list"]).unwrap();
    assert!(state(&d).contains("restoring 20"), "{}", state(&d));
    let shown = cmd(&d, &["accounts", "reopen", "all"]).unwrap();
    assert!(shown.contains("Nothing changed"), "{shown}");
    // What the person needs to decide.
    assert!(shown.contains("made at an unknown time"), "{shown}");
    assert!(shown.contains("STILL MISSING"), "{shown}");
    assert!(shown.contains("added\nafter the backup"), "{shown}");
    assert!(state(&d).contains("restoring 20"));
    let id = field(&shown, "restoring").to_owned();
    let done = cmd(&d, &["accounts", "reopen", &id, "--yes"]).unwrap();
    assert_eq!(field(&done, "reopened"), id);
    assert!(!state(&d).contains("restoring 20"), "{}", state(&d));
    let again = cmd(&d, &["accounts", "reopen", &id, "--yes"]).unwrap();
    assert!(again.contains("No such account"), "{again}");
    let _ = std::fs::remove_dir_all(&d);
}
