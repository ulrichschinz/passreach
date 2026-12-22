// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `import` and `export` with the real client against the in-process mock
//! server (ADR 0745). The prompts are the only part left out: the tests
//! hand the passwords to the functions behind them.

#![allow(clippy::unwrap_used, reason = "tests")]

use std::path::PathBuf;
use std::sync::Arc;

use pr_client::real::{RealClient, invite_link};
use pr_client::{
    Client, DeviceInfo, DevicePlatform, ImportRequest, ListFilter, SecretBytes, SecretString,
};
use pr_import::passreach;
use pr_mock_server::server::{Config, MockServer, ResponseSigner};
use pr_sync::native::HyperHttp;

use super::{Args, Ctx, dispatch};
use crate::exec::{block_on, enter};
use crate::transfer::{run_export, run_import};

const PW: &str = "correct horse battery staple";
const FILE_PW: &str = "export password 1";
const FIXTURE: &str = include_str!("../../pr-import/tests/fixtures/bitwarden-full.json");

#[derive(Debug)]
struct Signer(pr_crypto::SigningKey, Vec<u8>);

impl ResponseSigner for Signer {
    fn public(&self) -> &[u8] {
        &self.1
    }
    fn server_id(&self) -> [u8; 32] {
        pr_crypto::h(&self.1)
    }
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        self.0
            .sign(pr_crypto::labels::SERVER_RESPONSE, input)
            .unwrap()
    }
}

struct Bench {
    mock: MockServer,
    dir: PathBuf,
}

impl Bench {
    fn new(name: &str) -> Self {
        let key = pr_crypto::SigningKey::generate().unwrap();
        let public = key.verifying_key().as_bytes().to_vec();
        let cfg = Config {
            listen: "127.0.0.1:0".parse().unwrap(),
            signer: Some(Arc::new(Signer(key, public))),
            ..Config::default()
        };
        let dir = std::env::temp_dir().join(format!("pr-cli-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self {
            mock: block_on(MockServer::start(cfg)).unwrap(),
            dir,
        }
    }

    fn account(&self) -> RealClient {
        let _in = enter();
        let token = self.mock.add_invite(None);
        let link = invite_link(&self.mock.base_url(), &self.mock.server_id(), &token);
        let c = RealClient::new(Arc::new(HyperHttp::new()));
        block_on(c.onboarding().create_account(
            &link,
            SecretString::from(PW),
            DeviceInfo {
                name: "cli".into(),
                platform: DevicePlatform::Cli,
            },
        ))
        .unwrap();
        c
    }

    fn file(&self, name: &str, content: &str) -> String {
        let path = self.path(name);
        std::fs::write(&path, content).unwrap();
        path
    }

    fn path(&self, name: &str) -> String {
        self.dir.join(name).display().to_string()
    }
}

impl Drop for Bench {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn with(
    client: &dyn Client,
    f: impl FnOnce(&mut Ctx<'_>) -> Result<(), String>,
) -> Result<String, String> {
    let mut out = Vec::new();
    f(&mut Ctx {
        client,
        shell: true,
        out: &mut out,
    })?;
    Ok(String::from_utf8(out).unwrap())
}

fn run(client: &dyn Client, line: &str) -> Result<String, String> {
    let args = Args::parse(crate::term::split_words(line)?)?;
    with(client, |ctx| dispatch(ctx, &args).map(drop))
}

fn export(client: &dyn Client, path: &str, bitwarden: bool) -> String {
    with(client, |ctx| {
        run_export(ctx, path, bitwarden, PW.into(), &FILE_PW.into())
    })
    .unwrap()
}

fn import(client: &dyn Client, path: &str) -> Result<String, String> {
    let request = ImportRequest {
        content: SecretBytes::from(std::fs::read(path).unwrap()),
        format: None,
        password: Some(FILE_PW.into()),
    };
    with(client, |ctx| run_import(ctx, request, Vec::new(), false))
}

fn items(path: &str) -> Vec<passreach::ExportItem> {
    let mut items = passreach::open(&std::fs::read(path).unwrap(), FILE_PW.as_bytes())
        .unwrap()
        .items;
    items.sort_by_key(|i| (i.name.clone(), i.created_at));
    items
}

#[test]
fn bitwarden_in_and_prx1_into_an_empty_account() {
    let b = Bench::new("move");
    let first = b.account();
    let bw = b.file("bw.json", FIXTURE);
    let out = run(&first, &format!("import --bitwarden {bw}")).unwrap();
    assert!(out.contains("Imported 14 of 14 item(s)."), "{out}");
    for words in [
        "passkey for rsa.example.test not taken over",
        "contract.pdf",
        "\"brandNew\" is unknown",
        "delete it",
    ] {
        assert!(out.contains(words), "{words}\n{out}");
    }
    assert!(!out.contains("-secret-"), "{out}");
    // Again: nothing is added, and it says so.
    let out = run(&first, &format!("import --bitwarden {bw}")).unwrap();
    assert!(out.contains("Imported 0 of 14"), "{out}");
    assert!(out.contains("14 already in the vault"), "{out}");

    let prx = b.path("all.prx");
    let out = export(&first, &prx, false);
    assert!(out.contains("Exported 14 item(s)"), "{out}");
    assert!(
        out.contains("1 in the archive, 1 in the trash, 2 old password(s), 2 passkey(s)"),
        "{out}"
    );
    assert!(!out.contains("Not in the file"), "{out}");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&prx).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    let second = b.account();
    let out = import(&second, &prx).unwrap();
    // Only items that ask again may be named (ADR 0745, 8).
    let mut lines = out.lines().filter(|l| {
        !l.starts_with("Not imported or changed (") && !l.contains("its secrets cannot be opened")
    });
    assert_eq!(lines.next(), Some("Imported 14 of 14 item(s)."));
    assert_eq!(lines.next(), None, "{out}");
    let again = b.path("again.prx");
    export(&second, &again, false);
    assert_eq!(items(&again), items(&prx));
    let out = import(&second, &prx).unwrap();
    assert!(out.contains("14 already in the vault"), "{out}");
}

#[test]
fn bitwarden_export_names_what_it_leaves_out() {
    let b = Bench::new("bwout");
    let c = b.account();
    run(
        &c,
        &format!("import --bitwarden {}", b.file("bw.json", FIXTURE)),
    )
    .unwrap();
    let path = b.path("out.json");
    let out = export(&c, &path, true);
    assert!(out.contains("Exported 13 item(s)"), "{out}");
    for words in [
        "In the trash: is in the trash",
        "Everything Login: 2 passkey(s)",
        "Archived: that it is archived",
    ] {
        assert!(out.contains(words), "{words}\n{out}");
    }
    let json = std::fs::read_to_string(&path).unwrap();
    assert!(!json.contains("Everything"), "encrypted");
    let empty = b.account();
    let out = import(&empty, &path).unwrap();
    assert!(out.contains("Imported 13 of 13"), "{out}");
}

#[test]
fn csv_and_keepass() {
    let b = Bench::new("csv");
    let c = b.account();
    let chrome = b.file(
        "chrome.csv",
        "name,url,username,password,note\nCsv Shop,https://csv.example,erin,csvpw1,\n",
    );
    let out = run(&c, &format!("import --csv {chrome}")).unwrap();
    assert!(
        out.contains("Imported 1 of 1") && out.contains("delete it"),
        "{out}"
    );
    assert!(!out.contains("csvpw1"), "{out}");
    assert!(run(&c, "get Csv Shop").unwrap().contains("erin"));
    let out = run(&c, &format!("import --csv {chrome} --include-duplicates")).unwrap();
    assert!(out.contains("Imported 1 of 1"), "{out}");

    let generic = b.file(
        "g.csv",
        "Site,Who,Secret,Colour\nhttps://gen.example,fred,genpw,red\n",
    );
    assert!(run(&c, &format!("import --csv {generic}")).is_err());
    let mapped = format!("import --csv {generic} --map url=Site,username=Who,password=Secret");
    let out = run(&c, &mapped).unwrap();
    assert!(out.contains("Imported 1 of 1"), "{out}");
    assert!(out.contains("Colour"), "{out}");
    assert!(run(&c, "get gen.example").unwrap().contains("fred"));
    assert!(run(&c, &mapped).unwrap().contains("1 already in the vault"));

    let kp = b.file(
        "kp.xml",
        "<KeePassFile><Root><Group><Name>DB</Name><Group><Name>Home</Name><Entry>\
         <String><Key>Title</Key><Value>KP Router</Value></String>\
         <String><Key>UserName</Key><Value>admin</Value></String>\
         <String><Key>Password</Key><Value ProtectInMemory=\"True\">kppw</Value></String>\
         </Entry></Group></Group></Root></KeePassFile>",
    );
    let out = run(&c, &format!("import --keepass {kp}")).unwrap();
    assert!(
        out.contains("Imported 1 of 1") && !out.contains("kppw"),
        "{out}"
    );
    let got = run(&c, "get KP Router").unwrap();
    assert!(got.contains("admin") && got.contains("Home"), "{got}");
    assert!(run(&c, &format!("import --keepass {kp} --csv {chrome}")).is_err());
    assert!(run(&c, &format!("import --keepass {kp} --map a=b")).is_err());
}

#[test]
fn refusals_leave_no_file_and_no_item() {
    let b = Bench::new("refuse");
    let c = b.account();
    let path = b.path("x.prx");
    for (master, pw) in [("wrong password", FILE_PW), (PW, "short")] {
        with(&c, |ctx| {
            run_export(ctx, &path, false, master.into(), &pw.into())
        })
        .unwrap_err();
    }
    assert!(!std::path::Path::new(&path).exists());
    export(&c, &path, false);
    let err = with(&c, |ctx| {
        run_export(ctx, &path, false, PW.into(), &FILE_PW.into())
    })
    .unwrap_err();
    assert!(
        err.contains("exists") || err.contains("input/output"),
        "{err}"
    );
    let mut broken = std::fs::read(&path).unwrap();
    *broken.last_mut().unwrap() ^= 1;
    std::fs::write(&path, broken).unwrap();
    let err = import(&c, &path).unwrap_err();
    assert!(err.contains("password"), "{err}");
    assert!(
        block_on(c.vault().list(ListFilter::default()))
            .unwrap()
            .is_empty()
    );
    let garbage = b.file("bad.json", "{\"a\":1}");
    assert!(run(&c, &format!("import --bitwarden {garbage}")).is_err());
}
