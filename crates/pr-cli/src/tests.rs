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
fn generate_password_and_passphrase() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let pw = run(&fake, "generate --length 16 --no-symbols").unwrap();
    let pw = pw.trim_end();
    assert_eq!(pw.chars().count(), 16, "{pw}");
    assert!(pw.chars().all(char::is_alphanumeric), "{pw}");
    let phrase = run(&fake, "generate --words 4 --separator .").unwrap();
    assert_eq!(phrase.trim_end().split('.').count(), 4, "{phrase}");
    assert!(run(&fake, "generate --words 4 --length 12").is_err());
    assert!(run(&fake, "generate --words two").is_err());
    let out = run(
        &fake,
        "add Phrase Login --username bob --generate --words 5 --capitalize",
    )
    .unwrap();
    assert!(out.contains("Added \"Phrase Login\""), "{out}");
}

#[test]
fn generate_usernames() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let plus = run(&fake, "generate --user --email me@mail.test").unwrap();
    assert!(
        plus.trim_end().starts_with("me+") && plus.trim_end().ends_with("@mail.test"),
        "{plus}"
    );
    let catch = run(&fake, "generate --user --domain example.org").unwrap();
    assert!(catch.trim_end().ends_with("@example.org"), "{catch}");
    assert!(run(&fake, "generate --user --email a@b.test --domain c.test").is_err());
}

#[test]
fn totp_command_and_get_show_the_code() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let all = crate::exec::block_on(fake.vault().list(ListFilter::default())).unwrap();
    let item = all
        .iter()
        .find(|s| s.has_totp)
        .expect("sample has a TOTP item");
    let id = item.id.to_string();
    let out = run(&fake, &format!("totp {id}")).unwrap();
    assert!(out.contains("s left of 30 s"), "{out}");
    let code = out.split_whitespace().next().unwrap();
    assert!(
        code.len() >= 6 && code.bytes().all(|b| b.is_ascii_digit()),
        "{out}"
    );
    let get = run(&fake, &format!("get {id}")).unwrap();
    assert!(get.contains("s left)"), "{get}");
    assert!(run(&fake, "totp").is_err());
}
