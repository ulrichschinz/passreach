// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Smoke tests against the fake backend (no prompts: the client is unlocked
//! beforehand, so no command reads stdin).

#![allow(clippy::unwrap_used, reason = "tests")]

use pr_client::fake::FakeClient;
use pr_client::{AccessProof, Client, ListFilter, SecretString};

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
    assert!(out.contains("Imported 2 item(s)."), "{out}");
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
        out.contains("Imported 1 item(s).") && out.contains("delete it"),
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
    assert!(out.contains("Imported 1 item(s)."), "{out}");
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
        out.contains("Imported 1 item(s).") && !out.contains("kppw"),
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
    // `--number` takes a value only after `conflicts resolve`.
    let phrase = run(&fake, "generate --words 4 --number").unwrap();
    assert!(phrase.contains(|c: char| c.is_ascii_digit()), "{phrase}");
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

#[test]
fn rotate_status_and_usage() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let out = run(&fake, "rotate status").unwrap();
    assert!(out.contains("No key rotation is open"), "{out}");
    assert!(run(&fake, "rotate bogus").unwrap_err().contains("usage"));
    assert!(
        run(&fake, "rotate confirm-kit --yes")
            .unwrap_err()
            .contains("emergency kit"),
        "no open rotation"
    );
}

/// An open rotation has a fixed list: `--keep` and `--drop` are refused
/// instead of ignored.
#[test]
fn rotate_refuses_a_device_list_while_a_rotation_is_open() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let preview = crate::exec::block_on(fake.devices().stay_preview(None)).unwrap();
    let pw = AccessProof::Password(SecretString::from(FakeClient::PASSWORD));
    crate::exec::block_on(fake.account().rotate_keys(preview.suggested(), pw)).unwrap();
    for line in ["rotate --yes --drop Phone", "rotate --yes --keep Phone"] {
        let e = run(&fake, line).unwrap_err();
        assert!(
            e.contains("already open") && e.contains("devices revoke"),
            "{e}"
        );
    }
    let list = crate::exec::block_on(fake.devices().list()).unwrap();
    assert!(list.iter().any(|d| d.name == "Phone" && !d.revoked));
}

/// SCR-15: the list of devices that stay names the date and who added each
/// one, honours `--keep` and `--drop`, and never drops this device.
#[test]
fn choosing_the_devices_that_stay() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let preview = crate::exec::block_on(fake.devices().stay_preview(None)).unwrap();
    let choose = |line: &str| {
        let args = Args::parse(crate::term::split_words(line).unwrap()).unwrap();
        let mut out = Vec::new();
        let mut ctx = Ctx {
            client: &fake,
            shell: true,
            out: &mut out,
        };
        let r = crate::cmd::choose_stay(&mut ctx, &args, &preview, true);
        (r, String::from_utf8(out).unwrap())
    };
    let (all, text) = choose("rotate");
    assert_eq!(all.unwrap(), preview.suggested());
    assert!(
        text.contains("added by") && text.contains("(this device)"),
        "{text}"
    );
    let (some, text) = choose("rotate --drop Phone");
    assert_eq!(some.unwrap().remaining.len(), preview.devices.len() - 1);
    assert!(text.contains("These are removed too:"), "{text}");
    let this = preview
        .devices
        .iter()
        .find(|d| d.device.this_device)
        .unwrap();
    assert!(
        choose(&format!("rotate --drop {}", this.device.id))
            .0
            .is_err()
    );
    assert!(choose("rotate --drop Phone --keep Phone").0.is_err());
    assert!(
        run(&fake, "devices revoke")
            .unwrap_err()
            .contains("--revoke-only")
    );
}

/// The date shown for each device.
#[test]
fn days_are_civil_dates() {
    for (t, want) in [
        (0, "1970-01-01"),
        (951_782_400, "2000-02-29"),
        (1_798_761_599, "2026-12-31"),
        (1_798_761_600, "2027-01-01"),
    ] {
        assert_eq!(crate::cmd::day(t), want);
    }
}

#[test]
fn l02_item_commands_and_json() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(
        &fake,
        "add L02 Item --url https://l02.example --username bob --generate --tag l02",
    )
    .unwrap();
    // --json read commands parse as JSON and carry no hidden values.
    let ls: serde_json::Value = serde_json::from_str(&run(&fake, "ls --json").unwrap()).unwrap();
    assert!(ls.as_array().is_some_and(|a| !a.is_empty()));
    let got: serde_json::Value =
        serde_json::from_str(&run(&fake, "get L02 Item --json").unwrap()).unwrap();
    assert_eq!(got["name"], "L02 Item");
    let fields = got["fields"].as_array().unwrap();
    assert!(
        fields
            .iter()
            .filter(|f| f["sensitive"] == true)
            .all(|f| f["value"].is_null()),
        "{got}"
    );
    let shown: serde_json::Value =
        serde_json::from_str(&run(&fake, "get L02 Item --json --show").unwrap()).unwrap();
    assert!(
        shown["fields"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["sensitive"] == true && f["value"].is_string())
    );
    let status: serde_json::Value =
        serde_json::from_str(&run(&fake, "status --json").unwrap()).unwrap();
    assert_eq!(status["lock"], "unlocked");
    let tags = run(&fake, "tags --json").unwrap();
    assert!(tags.contains("\"l02\""), "{tags}");
    // Favourite, archive, trash and back.
    assert!(run(&fake, "fav L02 Item").unwrap().contains("favourite"));
    run(&fake, "archive L02 Item").unwrap();
    assert!(run(&fake, "ls --archive").unwrap().contains("L02 Item"));
    run(&fake, "unarchive L02 Item").unwrap();
    run(&fake, "rm L02 Item").unwrap();
    assert!(run(&fake, "ls --trash").unwrap().contains("L02 Item"));
    run(&fake, "restore L02 Item").unwrap();
    assert!(!run(&fake, "ls --trash").unwrap().contains("L02 Item"));
    assert!(
        run(&fake, "duplicate L02 Item")
            .unwrap()
            .contains("Created")
    );
    run(&fake, "edit L02 Item --username carol").unwrap();
    let hist = run(&fake, "history L02 Item --json").unwrap();
    let hist: serde_json::Value = serde_json::from_str(&hist).unwrap();
    assert!(hist.as_array().is_some_and(|a| !a.is_empty()), "{hist}");
    // Go back to the oldest version, with both spellings.
    let oldest = hist.as_array().unwrap().last().unwrap()["revision"]
        .as_u64()
        .unwrap();
    let out = run(&fake, &format!("restore L02 Item --revision {oldest}")).unwrap();
    assert!(
        out.contains(&format!("Restored revision {oldest}")),
        "{out}"
    );
    // The number in the message is the one `history` lists as newest.
    let newest = |fake: &FakeClient| {
        let h = run(fake, "history L02 Item --json").unwrap();
        let h: serde_json::Value = serde_json::from_str(&h).unwrap();
        h.as_array().unwrap()[0]["revision"].as_u64().unwrap()
    };
    let now = newest(&fake);
    assert!(
        out.contains(&format!("it is now revision {now}.")),
        "{out} / {now}"
    );
    let out = run(
        &fake,
        &format!("history restore L02 Item --revision {oldest}"),
    )
    .unwrap();
    assert!(out.contains("Restored revision"), "{out}");
    let now = newest(&fake);
    assert!(
        out.contains(&format!("it is now revision {now}.")),
        "{out} / {now}"
    );
    let e = run(&fake, "restore L02 Item --revision x").unwrap_err();
    assert_eq!(crate::extra::exit_code(&e), 2, "{e}");
    // Usage errors map to exit code 2, misses to 4.
    let e = run(&fake, "restore").unwrap_err();
    assert_eq!(crate::extra::exit_code(&e), 2, "{e}");
    let e = run(&fake, "get zzzz-no-such-item-zzzz").unwrap_err();
    assert_eq!(crate::extra::exit_code(&e), 4, "{e}");
}

#[test]
fn l02_health_attach_run() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let h: serde_json::Value = serde_json::from_str(&run(&fake, "health --json").unwrap()).unwrap();
    assert!(h["score"].is_number(), "{h}");
    assert!(
        h["totp_offered"].is_array() && h["no_url"].is_array(),
        "{h}"
    );
    let text = run(&fake, "health").unwrap();
    assert!(
        text.contains("Score:") && text.contains("Without address"),
        "{text}"
    );
    run(
        &fake,
        "add L02 Attach --url https://att.example --username a --generate",
    )
    .unwrap();
    let dir = std::env::temp_dir().join(format!("pr-cli-l02-attach-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    // Attachments are covered by attach_add_ls_get_rm (C-12 syntax).
    // run: the password reaches the child's environment.
    let marker = dir.join("env.txt");
    run(
        &fake,
        &format!(
            "run --env PR_SECRET=L02\\ Attach -- sh -c 'printf %s \"$PR_SECRET\" > {}'",
            marker.display()
        ),
    )
    .unwrap();
    let got = std::fs::read_to_string(&marker).unwrap();
    assert!(got.len() >= 16, "{got}");
    assert!(run(&fake, "run --env 1BAD=x -- true").is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn l02_conflicts_log_recovery_doctor() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let c: serde_json::Value =
        serde_json::from_str(&run(&fake, "conflicts --json").unwrap()).unwrap();
    assert!(c.is_array(), "{c}");
    assert!(run(&fake, "conflicts").is_ok());
    let log: serde_json::Value =
        serde_json::from_str(&run(&fake, "security-log --json").unwrap()).unwrap();
    assert!(log.is_array(), "{log}");
    let d: serde_json::Value =
        serde_json::from_str(&run(&fake, "doctor https://vault.ok.test --json").unwrap()).unwrap();
    assert_eq!(d["problems"], 0, "{d}");
    assert!(
        run(&fake, "doctor https://vault.ok.test")
            .unwrap()
            .contains("No problems found.")
    );
    // A-03: a failing step fails the command and names a remedy.
    let e = run(&fake, "doctor https://refused.example").unwrap_err();
    assert!(e.contains("1 problem"), "{e}");
    assert_eq!(c[0]["conflicts"][0]["number"], 1, "{c}");
    let e = run(&fake, "conflicts resolve x").unwrap_err();
    assert_eq!(crate::extra::exit_code(&e), 2, "{e}");
}

/// Both values are shown (secrets only with `--show`) and each conflict is
/// resolved on its own.
#[test]
fn conflicts_show_both_values_and_resolve_one_by_one() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let list = || -> serde_json::Value {
        serde_json::from_str(&run(&fake, "conflicts --json --show").unwrap()).unwrap()
    };
    let before = list();
    let entry = &before[0];
    let id = entry["item"]["id"].as_str().unwrap().to_owned();
    let all = entry["conflicts"].as_array().unwrap();
    assert_eq!(all.len(), 2, "{entry}");
    assert_eq!(all[0]["label"], "name");
    assert_eq!(all[0]["current"], entry["item"]["name"]);
    let (now, other) = (&all[1]["current"], &all[1]["other"]);
    assert!(
        now.is_string() && other.is_string() && now != other,
        "{entry}"
    );

    let hidden = run(&fake, "conflicts").unwrap();
    assert!(hidden.contains("--show"), "{hidden}");
    assert!(!hidden.contains(other.as_str().unwrap()), "{hidden}");

    assert!(run(&fake, &format!("conflicts resolve {id} --number 3 --keep")).is_err());
    let out = run(
        &fake,
        &format!("conflicts resolve {id} --number 2 --use-other"),
    )
    .unwrap();
    assert!(out.contains("1 left"), "{out}");
    let after = list();
    assert_eq!(after[0]["conflicts"].as_array().unwrap().len(), 1);
    let got = run(&fake, &format!("get {id} --show")).unwrap();
    assert!(got.contains(other.as_str().unwrap()), "{got}");
    run(&fake, &format!("conflicts resolve {id} --keep")).unwrap();
    assert!(
        list()
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["item"]["id"] != id)
    );
}

/// Two other values of one target: taking both would leave only the last.
#[test]
fn use_other_needs_a_number_when_one_value_has_two_others() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let note = |notes: &str| pr_client::ItemDraft {
        template: "note".into(),
        name: "Two Losers".into(),
        notes: notes.into(),
        ..Default::default()
    };
    let v = crate::exec::block_on(fake.vault().create(note("start"))).unwrap();
    let (id, first) = (v.summary.id, v.revision);
    for notes in ["now", "other-1", "other-2"] {
        crate::exec::block_on(fake.vault().update(id.clone(), first, note(notes))).unwrap();
    }
    let e = run(&fake, "conflicts resolve Two Losers --use-other").unwrap_err();
    assert!(e.contains("--number"), "{e}");
    let v = crate::exec::block_on(fake.vault().get(id.clone())).unwrap();
    assert_eq!((v.notes.as_str(), v.conflicts.len()), ("now", 2));

    let out = run(&fake, "conflicts resolve Two Losers --number 2 --use-other").unwrap();
    assert!(out.contains("notes: replaced now"), "{out}");
    run(&fake, "conflicts resolve Two Losers --keep").unwrap();
    let v = crate::exec::block_on(fake.vault().get(id)).unwrap();
    assert_eq!((v.notes.as_str(), v.conflicts.len()), ("other-2", 0));
}

#[test]
fn l02_secure_note_and_reprompt() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let out = run(
        &fake,
        "add L02 Note --note --notes \"door code 1234\" --tag home",
    )
    .unwrap();
    assert!(out.contains("Added \"L02 Note\""), "{out}");
    let got: serde_json::Value =
        serde_json::from_str(&run(&fake, "get L02 Note --json").unwrap()).unwrap();
    assert_eq!(got["type"], "note", "{got}");
    assert_eq!(got["notes"], "door code 1234");
    assert!(run(&fake, "add Bad --note --username x").is_err());
    run(&fake, "edit L02 Note --reprompt").unwrap();
}

#[test]
fn l02_bitwarden_export_roundtrips_through_the_import() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    // Reprompt items: one confirmation up front, as `export` does.
    crate::exec::block_on(
        fake.account()
            .confirm_access(pr_client::AccessProof::Password(
                pr_client::SecretString::from(FakeClient::PASSWORD),
            )),
    )
    .unwrap();
    let mut sink = Vec::new();
    let ctx = Ctx {
        client: &fake,
        shell: true,
        out: &mut sink,
    };
    let items = crate::cmd::export_items(&ctx).unwrap();
    let plain = crate::extra::bitwarden_json(&items).unwrap();
    let sealed = pr_import::bitwarden::seal_protected(plain.as_bytes(), "pw for export").unwrap();
    let back = pr_import::bitwarden::import(sealed.as_bytes(), Some("pw for export")).unwrap();
    assert_eq!(back.items.len(), items.len());
    let logins = items.iter().filter(|i| i.template == "login").count();
    let back_logins = back
        .items
        .iter()
        .filter(|i| i.kind == pr_import::ImportedKind::Login)
        .count();
    assert_eq!(logins, back_logins);
}

#[test]
fn l02_account_settings() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(&fake, "settings set default-match domain").unwrap();
    run(&fake, "settings never-save add Bank.Example").unwrap();
    let v: serde_json::Value =
        serde_json::from_str(&run(&fake, "settings --json").unwrap()).unwrap();
    assert_eq!(v["default_match"], "domain", "{v}");
    assert!(v["never_save"].to_string().contains("bank.example"), "{v}");
    assert!(run(&fake, "settings set servers http://plain.example").is_err());
}

#[test]
fn pick_fuzzy_unique_shows_item() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(&fake, "add Zebra Quokka Vault --username zq --generate").unwrap();
    let out = run(&fake, "pick zqv --show").unwrap();
    assert!(
        out.contains("Zebra Quokka Vault") && out.contains("zq"),
        "{out}"
    );
    assert!(run(&fake, "pick qqqqxxxxjjjj").is_err());
}

#[test]
fn shell_completion_commands_and_items() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(&fake, "add Zebra Quokka Vault --username zq --generate").unwrap();
    let c = super::complete_word(&fake, &[], "pi");
    assert_eq!(c, vec!["pick".to_owned()]);
    let c = super::complete_word(&fake, &["copy".to_owned()], "zebra");
    assert_eq!(c, vec!["Zebra Quokka Vault".to_owned()]);
    assert!(super::complete_word(&fake, &["generate".to_owned()], "z").is_empty());
    // Locked: no item names.
    let locked = FakeClient::new(FakeClient::DEFAULT_SEED);
    assert!(super::complete_word(&locked, &["copy".to_owned()], "").is_empty());
}

#[test]
fn pick_candidates_from_ls_json() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let listing = run(&fake, "ls --json").unwrap();
    let c = super::pick_candidates(&listing).unwrap();
    assert!(!c.is_empty() && c.iter().all(|(n, _, id)| !n.is_empty() && id.len() == 32));
    assert!(super::pick_candidates("not json").is_err());
}

#[test]
fn utc_time_formats_civil_dates() {
    assert_eq!(crate::extra::utc_time(0), "1970-01-01 00:00 UTC");
    assert_eq!(
        crate::extra::utc_time(1_765_752_600),
        "2025-12-14 22:50 UTC"
    );
    assert_eq!(crate::extra::utc_time(951_782_400), "2000-02-29 00:00 UTC");
}

#[test]
fn ssh_key_prints_the_public_key() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let out = run(&fake, "ssh-key SSH key 1").unwrap();
    assert!(out.starts_with("ssh-ed25519 "), "{out}");
    assert!(!out.contains("PRIVATE"), "{out}");
    let err = run(&fake, "ssh-key Wi-Fi 1").unwrap_err();
    assert!(err.contains("no SSH public key"), "{err}");
}

#[test]
fn open_accepts_only_web_addresses() {
    use crate::keys::web_address;
    assert_eq!(
        web_address("https://example.com/a").as_deref(),
        Some("https://example.com/a")
    );
    assert_eq!(
        web_address("example.com/login").as_deref(),
        Some("https://example.com/login")
    );
    assert_eq!(web_address("javascript:alert(1)"), None);
    assert_eq!(web_address("file:///etc/passwd"), None);
    assert_eq!(web_address("androidapp://com.example"), None);
    assert_eq!(web_address(""), None);
}

#[test]
fn wifi_payload_escapes_and_picks_the_type() {
    use crate::keys::wifi_payload;
    assert_eq!(
        wifi_payload("Home;1", "WPA3", "p:w\"d"),
        r#"WIFI:T:WPA;S:Home\;1;P:p\:w\"d;;"#
    );
    assert_eq!(wifi_payload("Cafe", "none", ""), "WIFI:T:nopass;S:Cafe;;");
    assert_eq!(wifi_payload("Old", "WEP", "x"), "WIFI:T:WEP;S:Old;P:x;;");
}

#[test]
fn ssh_add_refuses_items_without_a_private_key() {
    // Without SSH_AUTH_SOCK it fails closed before reading the item; with
    // one it must refuse a non-SSH item. Either way: an error, no ssh-add.
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let err = run(&fake, "ssh-add Wi-Fi 1").unwrap_err();
    assert!(
        err.contains("SSH_AUTH_SOCK") || err.contains("no SSH private key"),
        "{err}"
    );
}

#[test]
fn ssh_key_item_from_file_then_public_key() {
    let dir = std::env::temp_dir().join(format!("pr-cli-ssh-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("id_test");
    let generated = std::process::Command::new("ssh-keygen")
        .args(["-q", "-t", "ed25519", "-N", "", "-C", "pr-test", "-f"])
        .arg(&key)
        .status();
    if !generated.is_ok_and(|s| s.success()) {
        eprintln!("ssh-keygen not available; skipped");
        return;
    }
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let out = run(
        &fake,
        &format!(
            "add Test Deploy Key --type ssh_key --key-file {}",
            key.display()
        ),
    )
    .unwrap();
    assert!(out.contains("Added"), "{out}");
    let public = run(&fake, "ssh-key Test Deploy Key").unwrap();
    let expected = std::fs::read_to_string(key.with_extension("pub")).unwrap();
    assert_eq!(public.trim(), expected.trim());
    // ssh-add through a private ssh-agent, when one can be started.
    if std::env::var_os("SSH_AUTH_SOCK").is_some() {
        // The test does not touch the user's agent.
        eprintln!("SSH_AUTH_SOCK set; ssh-add path not exercised here");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn ssh_add_lifetime_must_be_seconds() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let err = run(&fake, "ssh-add SSH key 1 --lifetime soon").unwrap_err();
    assert!(err.starts_with("usage:"), "{err}");
}

#[test]
fn log_shows_labels_dates_and_limit() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(
        &fake,
        "add Log Test --url https://log.example --username a --generate",
    )
    .unwrap();
    let all: serde_json::Value = serde_json::from_str(&run(&fake, "log --json").unwrap()).unwrap();
    let one: serde_json::Value =
        serde_json::from_str(&run(&fake, "log --json --limit 1").unwrap()).unwrap();
    assert!(one.as_array().unwrap().len() <= 1, "{one}");
    if let Some(first) = all.as_array().unwrap().first() {
        assert!(first["label"].is_string(), "{first}");
        let text = run(&fake, "log").unwrap();
        assert!(text.contains(" UTC  "), "{text}");
    }
    assert_eq!(crate::extra::utc_minutes(0), "1970-01-01 00:00");
    assert_eq!(crate::extra::utc_minutes(1_781_481_600), "2026-06-15 00:00");
    assert!(run(&fake, "log --limit x").is_err());
}

#[test]
fn type_dry_run_plans_username_tab_password_without_values() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(
        &fake,
        "add Type Test --username alice --generate --length 20",
    )
    .unwrap();
    let out = run(&fake, "type Type Test --dry-run").unwrap();
    assert!(out.contains("Would type"), "{out}");
    assert!(
        out.contains("(5 characters), Tab,") && out.contains("(20 characters)"),
        "{out}"
    );
    assert!(!out.contains("alice"), "values never shown: {out}");
    let out = run(&fake, "type Type Test --dry-run --enter").unwrap();
    assert!(out.trim_end().ends_with("Return of “Type Test”."), "{out}");
    let out = run(&fake, "type Type Test --dry-run --field password").unwrap();
    assert!(!out.contains("Tab"), "{out}");
    let out = run(&fake, "type Type Test --dry-run --no-tab").unwrap();
    assert!(out.contains("(5 characters) of"), "{out}");
}

#[test]
fn type_refuses_bad_input_before_typing() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    run(&fake, "add Type Two --username bob --generate").unwrap();
    assert!(run(&fake, "type").unwrap_err().contains("usage"));
    let e = run(&fake, "type Type Two --delay 99").unwrap_err();
    assert!(e.contains("0 to 30"), "{e}");
    let e = run(&fake, "type Type Two --field Nope --dry-run").unwrap_err();
    assert!(e.contains("no field"), "{e}");
    run(&fake, "add Type Note --note --notes hello").unwrap();
    let e = run(&fake, "type Type Note --dry-run").unwrap_err();
    assert!(e.contains("neither"), "{e}");
}

#[test]
fn kit_link_is_found_in_a_kit_file() {
    let file =
        "PassReach Emergency Kit\n  Kit link:  passreach:kit?u=x&k=Y\nMaster password: ____\n";
    assert_eq!(crate::cmd::kit_link_in(file), "passreach:kit?u=x&k=Y");
    assert_eq!(
        crate::cmd::kit_link_in("  passreach:kit?u=1\n"),
        "passreach:kit?u=1"
    );
    assert_eq!(crate::cmd::kit_link_in(" ABCD-EFGH \n"), "ABCD-EFGH");
}

/// Conflicts of an item with "ask again" want the master password (ADR 0714).
#[test]
fn conflicts_of_an_ask_again_item_ask_for_the_master_password() {
    let fake = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
    let note = |notes: &str| pr_client::ItemDraft {
        template: "note".into(),
        name: "Asks Again".into(),
        notes: notes.into(),
        reprompt: true,
        ..Default::default()
    };
    let v = crate::exec::block_on(fake.vault().create(note("start"))).unwrap();
    let (id, first) = (v.summary.id, v.revision);
    for notes in ["now", "other"] {
        crate::exec::block_on(fake.vault().update(id.clone(), first, note(notes))).unwrap();
    }
    let resolve = "conflicts resolve Asks Again --use-other";
    // No terminal here: the question cannot be answered.
    run(&fake, resolve).unwrap_err();
    let v = crate::exec::block_on(fake.vault().get(id.clone())).unwrap();
    assert_eq!((v.notes.as_str(), v.conflicts.len()), ("now", 1));
    crate::exec::block_on(
        fake.account()
            .confirm_access(pr_client::AccessProof::Password(
                pr_client::SecretString::from(FakeClient::PASSWORD),
            )),
    )
    .unwrap();
    run(&fake, resolve).unwrap();
    let v = crate::exec::block_on(fake.vault().get(id)).unwrap();
    assert_eq!((v.notes.as_str(), v.conflicts.len()), ("other", 0));
}
