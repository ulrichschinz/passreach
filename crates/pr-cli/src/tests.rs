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

#[test]
fn import_csv_and_keepass() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let dir = std::env::temp_dir().join(format!("pr-cli-csv-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let chrome = dir.join("chrome.csv");
    std::fs::write(
        &chrome,
        "name,url,username,password,note\nCsv Shop,https://csv.example,erin,csvpw1,\n",
    )
    .unwrap();
    let out = run(&fake, &format!("import --csv {}", chrome.display())).unwrap();
    assert!(
        out.contains("Imported 1 items.") && out.contains("delete it"),
        "{out}"
    );
    assert!(!out.contains("csvpw1"), "{out}");
    assert!(run(&fake, "get Csv Shop").unwrap().contains("erin"));

    let generic = dir.join("g.csv");
    std::fs::write(
        &generic,
        "Site,Who,Secret\nhttps://gen.example,fred,genpw\n",
    )
    .unwrap();
    assert!(run(&fake, &format!("import --csv {}", generic.display())).is_err());
    let out = run(
        &fake,
        &format!(
            "import --csv {} --map url=Site,username=Who,password=Secret",
            generic.display()
        ),
    )
    .unwrap();
    assert!(out.contains("Imported 1 items."), "{out}");
    assert!(run(&fake, "get gen.example").unwrap().contains("fred"));

    let kp = dir.join("kp.xml");
    std::fs::write(
        &kp,
        "<KeePassFile><Root><Group><Name>DB</Name><Group><Name>Home</Name><Entry>\
         <String><Key>Title</Key><Value>KP Router</Value></String>\
         <String><Key>UserName</Key><Value>admin</Value></String>\
         <String><Key>Password</Key><Value ProtectInMemory=\"True\">kppw</Value></String>\
         </Entry></Group></Group></Root></KeePassFile>",
    )
    .unwrap();
    let out = run(&fake, &format!("import --keepass {}", kp.display())).unwrap();
    assert!(
        out.contains("Imported 1 items.") && !out.contains("kppw"),
        "{out}"
    );
    let got = run(&fake, "get KP Router").unwrap();
    assert!(got.contains("admin") && got.contains("Home"), "{got}");
    assert!(
        run(
            &fake,
            &format!(
                "import --keepass {} --csv {}",
                kp.display(),
                chrome.display()
            )
        )
        .is_err()
    );
    assert!(
        run(
            &fake,
            &format!("import --keepass {} --map a=b", kp.display())
        )
        .is_err()
    );
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn passreach_export_import_roundtrip() {
    let source = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let run_ok = |c: &dyn Client, l: &str| run(c, l).unwrap();
    run_ok(
        &source,
        "add Export Probe --url https://probe.example --username carol --generate --tag x/y",
    );
    // Reprompt items in the sample vault: open the access window once, as
    // `export` does on a terminal.
    crate::exec::block_on(
        source
            .account()
            .confirm_access(pr_client::AccessProof::Password(
                FakeClient::PASSWORD.into(),
            )),
    )
    .unwrap();
    let ctx_items = {
        let mut sink = Vec::new();
        let ctx = Ctx {
            client: &source,
            shell: true,
            out: &mut sink,
        };
        crate::cmd::export_items(&ctx).unwrap()
    };
    assert!(ctx_items.iter().any(|i| i.name == "Export Probe"));
    let file =
        pr_import::passreach::seal(&ctx_items, b"export password", &pr_crypto::KdfParams::PIN)
            .unwrap();
    let opened = pr_import::passreach::open(&file, b"export password").unwrap();
    assert_eq!(opened, ctx_items);
    assert!(pr_import::passreach::open(&file, b"wrong").is_err());

    let target = FakeClient::unlocked(FakeClient::DEFAULT_SEED.wrapping_add(1));
    let before = crate::exec::block_on(target.vault().list(ListFilter::default()))
        .unwrap()
        .len();
    let (created, _report) = {
        let mut sink = Vec::new();
        let ctx = Ctx {
            client: &target,
            shell: true,
            out: &mut sink,
        };
        crate::cmd::import_export_items(&ctx, opened).unwrap()
    };
    assert_eq!(created, ctx_items.len());
    let after = crate::exec::block_on(target.vault().list(ListFilter::default()))
        .unwrap()
        .len();
    let archived = ctx_items.iter().filter(|i| i.archived).count();
    assert_eq!(after, before + created - archived);
    let got = run_ok(&target, "get Export Probe --show");
    let orig = run_ok(&source, "get Export Probe --show");
    assert!(got.contains("carol") && got.contains("x/y"), "{got}");
    // Same generated password on both sides.
    let pw = |s: &str| {
        s.lines()
            .find(|l| l.to_lowercase().contains("password"))
            .map(str::to_owned)
    };
    assert_eq!(pw(&got), pw(&orig), "{got}\n{orig}");
}

#[test]
fn export_refuses_existing_file() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let dir = std::env::temp_dir().join(format!("pr-cli-ex-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("exists.prx");
    std::fs::write(&file, b"keep").unwrap();
    let err = run(&fake, &format!("export --out {}", file.display())).unwrap_err();
    assert!(err.contains("exists"), "{err}");
    assert_eq!(std::fs::read(&file).unwrap(), b"keep");
    // A file that is not PRX1 is refused before any prompt.
    let err = run(&fake, &format!("import --passreach {}", file.display())).unwrap_err();
    assert!(err.contains("PRX1"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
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

#[test]
fn match_lists_items_for_a_page() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let first = crate::exec::block_on(fake.vault().list(ListFilter::default())).unwrap();
    let with_host = first.iter().find(|i| i.host.is_some()).unwrap();
    let host = with_host.host.clone().unwrap();
    let out = run(&fake, &format!("match https://{host}/login")).unwrap();
    assert!(out.starts_with("Here:"), "{out}");
    assert!(out.contains(&with_host.name), "{out}");
    // Without a scheme the address counts as https.
    assert!(
        run(&fake, &format!("match {host}"))
            .unwrap()
            .contains(&with_host.name)
    );
    assert!(run(&fake, "match ftp://x.test").is_err());
}

#[test]
fn attach_add_ls_get_rm() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(&fake, "add Attach Test --username a --generate").unwrap();
    let dir = std::env::temp_dir().join(format!("pr-cli-attach-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let src = dir.join("scan.txt");
    std::fs::write(&src, b"scanned passport").unwrap();
    let out = run(
        &fake,
        &format!("attach add 'Attach Test' {}", src.display()),
    )
    .unwrap();
    assert!(out.contains("Attached \"scan.txt\""), "{out}");
    let out = run(&fake, "attach ls 'Attach Test'").unwrap();
    assert!(out.contains("scan.txt"), "{out}");
    let dst = dir.join("back.txt");
    run(
        &fake,
        &format!("attach get 'Attach Test' scan.txt --out {}", dst.display()),
    )
    .unwrap();
    assert_eq!(std::fs::read(&dst).unwrap(), b"scanned passport");
    // Never overwrites without --force.
    assert!(
        run(
            &fake,
            &format!("attach get 'Attach Test' scan.txt --out {}", dst.display()),
        )
        .is_err()
    );
    run(&fake, "attach rm 'Attach Test' scan.txt --yes").unwrap();
    let out = run(&fake, "attach ls 'Attach Test'").unwrap();
    assert!(out.contains("no attachments"), "{out}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn add_typed_identity_and_refusals() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let out = run(
        &fake,
        "add Ada --type identity --field \"First name=Ada\" --field \"Last name=Lovelace\" \
         --field \"Date of birth=1815-12-10\" --field Email=ada@example.org \
         --field Phone=123 --field Address=London --field Club=Analytical",
    )
    .unwrap();
    assert!(out.contains("Added Identity \"Ada\""), "{out}");
    let got = run(&fake, "get Ada").unwrap();
    assert!(
        got.contains("Lovelace") && got.contains("Analytical"),
        "{got}"
    );
    let err = run(&fake, "add X --type nosuch").unwrap_err();
    assert!(
        err.contains("unknown type") && err.contains("wifi"),
        "{err}"
    );
    let err = run(&fake, "add Visa --type card --field card_number=4111").unwrap_err();
    assert!(err.contains("hidden field"), "{err}");
}

#[test]
fn recovery_code_status_and_usage() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let out = run(&fake, "recovery-code").unwrap();
    assert!(out.contains("recovery code"), "{out}");
    assert!(
        run(&fake, "recovery-code bogus")
            .unwrap_err()
            .contains("usage")
    );
    assert!(run(&fake, "recover").unwrap_err().contains("unlocked"));
}
