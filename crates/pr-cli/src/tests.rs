// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Smoke tests against the fake backend (no prompts: the client is unlocked
//! beforehand, so no command reads stdin).

#![allow(clippy::unwrap_used, reason = "tests")]

use pr_client::fake::FakeClient;
use pr_client::{Client, ListFilter};

use super::{Args, Ctx, banner, dispatch};

fn run(client: &dyn Client, line: &str) -> Result<String, String> {
    let mut out = Vec::new();
    let args = Args::parse(crate::term::split_words(line)?)?;
    {
        let mut ctx = Ctx {
            client,
            shell: true,
            out: &mut out,
        };
        dispatch(&mut ctx, &args)?;
    }
    Ok(String::from_utf8(out).unwrap())
}

#[test]
fn banner_names_the_binary() {
    assert!(banner().starts_with("passreach "));
}

#[test]
fn ls_search_get_on_sample_vault() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let out = run(&fake, "ls").unwrap();
    assert!(out.contains("item(s)"), "{out}");
    let first = crate::exec::block_on(fake.vault().list(ListFilter::default())).unwrap();
    let name = first[0].name.clone();
    let out = run(&fake, &format!("get {}", first[0].id)).unwrap();
    assert!(out.contains(&name), "{out}");
    assert!(run(&fake, "search a").is_ok());
    let status = run(&fake, "status").unwrap();
    assert!(status.contains("unlocked"), "{status}");
}

#[test]
fn add_edit_get_rm_roundtrip() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let out = run(
        &fake,
        "add Sprint Test Login --url https://sprint.example --username alice --generate --length 24",
    )
    .unwrap();
    assert!(out.contains("Added \"Sprint Test Login\""), "{out}");
    let out = run(&fake, "get Sprint Test Login").unwrap();
    assert!(out.contains("alice") && out.contains("********"), "{out}");
    let shown = run(&fake, "get Sprint Test Login --show").unwrap();
    assert!(!shown.contains("********"), "{shown}");
    run(
        &fake,
        "edit Sprint Test Login --username bob --name 'Sprint Renamed'",
    )
    .unwrap();
    let out = run(&fake, "get Sprint Renamed").unwrap();
    assert!(
        out.contains("bob") && out.contains("https://sprint.example"),
        "{out}"
    );
    run(&fake, "rm Sprint Renamed").unwrap();
    assert!(run(&fake, "get Sprint Renamed").is_err());
    let trash = run(&fake, "ls --trash").unwrap();
    assert!(trash.contains("Sprint Renamed"), "{trash}");
}

#[test]
fn init_on_empty_fake() {
    // `--yes` skips the fingerprint question; the password and "saved" are
    // read from stdin, so only check that a locked-out path errors cleanly.
    let fake = FakeClient::new(FakeClient::DEFAULT_SEED);
    let err = run(&fake, "init https://vault.example").unwrap_err();
    assert!(err.contains("invitation"), "{err}");
}

#[test]
fn lock_and_unknown_command() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(&fake, "lock").unwrap();
    assert!(!fake.status().is_unlocked());
    assert!(run(&fake, "frobnicate").is_err());
}

#[test]
fn import_bitwarden_plain() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let dir = std::env::temp_dir().join(format!("pr-cli-bw-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("bw.json");
    std::fs::write(
        &file,
        r#"{"encrypted":false,"folders":[{"id":"f","name":"Bank"}],"items":[
          {"type":1,"name":"BW Login","folderId":"f","login":{"username":"bob","password":"pw1",
           "uris":[{"uri":"https://bw.example","match":null}]}},
          {"type":2,"name":"BW Note","notes":"hello"},
          {"type":5,"name":"BW Key"}]}"#,
    )
    .unwrap();
    let out = run(&fake, &format!("import --bitwarden {}", file.display())).unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(out.contains("Imported 2 items."), "{out}");
    assert!(out.contains("item type 5"), "{out}");
    assert!(!out.contains("pw1"), "{out}");
    let got = run(&fake, "get BW Login").unwrap();
    assert!(got.contains("bob") && got.contains("Bank"), "{got}");
}

#[test]
fn status_sync_lines_in_plain_words() {
    use pr_client::{Connection, LockState, Status, TrustState};
    let mut s = Status {
        lock: LockState::Unlocked,
        account: None,
        trust: TrustState::Ok,
        connection: Connection::Offline,
        pending_writes: 3,
        conflicts: 1,
    };
    let l = crate::cmd::sync_lines(&s, Some(1_000), 1_000 + 300).join("\n");
    assert!(l.contains("offline, changes will be sent later"), "{l}");
    assert!(l.contains("3 changes waiting for the server"), "{l}");
    assert!(l.contains("Last sync:    5 minutes ago"), "{l}");
    assert!(l.contains("1 item changed on two devices"), "{l}");
    s.connection = Connection::Online;
    s.pending_writes = 0;
    s.conflicts = 0;
    let l = crate::cmd::sync_lines(&s, None, 5).join("\n");
    assert!(l.contains("online, connected"), "{l}");
    assert!(l.contains("none, the server has all changes"), "{l}");
    assert!(l.contains("not yet on this device"), "{l}");
    assert!(l.contains("Conflicts:    none"), "{l}");
    s.lock = LockState::Locked;
    assert_eq!(crate::cmd::sync_lines(&s, Some(1), 2).len(), 1);
}
