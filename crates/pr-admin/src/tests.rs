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
        "server info",
        "backup",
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
    let out = cmd(&d, &["invite", "create", "--expires-days", "7"]).unwrap();
    let id = field(&out, "id").to_owned();
    let token = field(&out, "invite").to_owned();
    assert_eq!(token.len(), 64);
    assert!(field(&out, "link").starts_with("passreach:invite?u=http%3A%2F%2F127.0.0.1%3A8787&f="));
    let second = cmd(&d, &["invite", "create"]).unwrap();
    assert_eq!(field(&second, "expires"), "never");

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
