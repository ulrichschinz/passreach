// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! PassReach server daemon (`passreachd`), sprint alpha.
//!
//! ```text
//! passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] [--no-rate-limits] [--no-request-log]
//!            [--seed-key FILE]
//! ```
//!
//! With `--seed-key FILE` (or a systemd credential `passreachd-seed-key`)
//! the server key seed is stored wrapped (ADR 0694).
//!
//! Serves the `/v1` API of `spec/api.md` on loopback (default
//! `127.0.0.1:8787`). The request handling is the F-05 mock's
//! (`pr-mock-server`), run with a real composite response signer
//! (`passreach/v1/server-response`, pr-crypto), without the `/mock/*`
//! control surface, with the rate limits of api.md §1.6, and with its state
//! kept in SQLite (`DIR/passreachd.sqlite3`).
//!
//! ALPHA LIMITS: client signatures (chain entries, commits, auth
//! challenges) are NOT verified yet; see the crate report.

#![forbid(unsafe_code)]

use pr_server::{backup, invite_link, lock, seedwrap, store, verify};

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use pr_crypto::labels::SERVER_RESPONSE;
use pr_crypto::{SIGNING_SEED_LEN, SigningKey, SymmetricKey};
use pr_mock_server::util::hex;
use pr_mock_server::{Config, MockServer, PersistHook, ResponseSigner};

const USAGE: &str = "usage: passreachd --data DIR [--port N] [--listen ADDR] [--new-invite] \
                     [--no-rate-limits] [--test-control] [--seed-key FILE]";

/// Name and version of this binary, as shown to the user.
fn banner() -> String {
    format!("passreachd {}", env!("CARGO_PKG_VERSION"))
}

/// Command line.
#[derive(Debug)]
struct Args {
    data: PathBuf,
    listen: SocketAddr,
    new_invite: bool,
    rate_limits: bool,
    /// One structured line per request on stderr (no secrets).
    request_log: bool,
    test_control: bool,
    seed_key: Option<PathBuf>,
}

fn parse_args(args: &[String]) -> Result<Args, String> {
    let mut data = None;
    let mut listen = SocketAddr::from(([127, 0, 0, 1], 8787));
    let mut new_invite = false;
    let mut rate_limits = true;
    let mut request_log = true;
    let mut test_control = false;
    let mut seed_key = None;
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        let mut value = |name: &str| {
            it.next()
                .cloned()
                .ok_or_else(|| format!("{name} needs a value"))
        };
        match arg.as_str() {
            "--data" => data = Some(PathBuf::from(value("--data")?)),
            "--port" => {
                let p: u16 = value("--port")?
                    .parse()
                    .map_err(|e| format!("--port: {e}"))?;
                listen.set_port(p);
            }
            "--listen" => {
                listen = value("--listen")?
                    .parse()
                    .map_err(|e| format!("--listen: {e}"))?;
            }
            "--new-invite" => new_invite = true,
            "--seed-key" => seed_key = Some(PathBuf::from(value("--seed-key")?)),
            "--no-rate-limits" => rate_limits = false,
            "--no-request-log" => request_log = false,
            // Contract tests only: serves the F-05 `/mock/*` control
            // endpoints (reset, invites, clock) and accepts placeholder
            // client signatures. Never for real data.
            "--test-control" => test_control = true,
            "-h" | "--help" => return Err(USAGE.to_owned()),
            other => return Err(format!("unknown argument {other}\n{USAGE}")),
        }
    }
    if !listen.ip().is_loopback() {
        return Err(format!(
            "--listen {listen}: the alpha listens on loopback only (no TLS, client \
             signatures not yet verified)"
        ));
    }
    let data = data.ok_or_else(|| format!("--data is required\n{USAGE}"))?;
    Ok(Args {
        data,
        listen,
        new_invite,
        rate_limits,
        request_log,
        test_control,
        seed_key,
    })
}

/// The server identity: a composite ML-DSA-87 + ECDSA P-384 key (pr-crypto).
struct RealSigner {
    key: SigningKey,
    public: Vec<u8>,
    server_id: [u8; 32],
}

impl std::fmt::Debug for RealSigner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealSigner")
            .field("server_id", &hex(&self.server_id))
            .finish_non_exhaustive()
    }
}

impl RealSigner {
    fn new(key: SigningKey) -> RealSigner {
        let public = key.verifying_key().as_bytes().to_vec();
        let server_id = pr_crypto::h(&public);
        RealSigner {
            key,
            public,
            server_id,
        }
    }
}

impl ResponseSigner for RealSigner {
    fn public(&self) -> &[u8] {
        &self.public
    }
    fn server_id(&self) -> [u8; 32] {
        self.server_id
    }
    fn sign(&self, input: &[u8]) -> Vec<u8> {
        match self.key.sign(SERVER_RESPONSE, input) {
            Ok(sig) => sig,
            Err(e) => {
                // An empty signature fails every client check: the response
                // is refused rather than trusted.
                eprintln!("passreachd: signing failed: {e:?}");
                Vec::new()
            }
        }
    }
}

/// Loads the server key from the store or creates and stores a new one.
///
/// With a wrap key (ADR 0694): a wrapped seed is opened (fail closed on any
/// error); a legacy plaintext seed is wrapped and the plaintext removed in
/// one transaction; a new seed is stored wrapped only. Without a wrap key:
/// a wrapped seed is refused; a plaintext seed is used with a warning.
fn server_key(db: &store::Store, wrap_key: Option<&SymmetricKey>) -> Result<SigningKey, String> {
    fn from_seed(seed: &[u8]) -> Result<SigningKey, String> {
        let seed: zeroize::Zeroizing<[u8; SIGNING_SEED_LEN]> = zeroize::Zeroizing::new(
            seed.try_into()
                .map_err(|_| "stored server key has the wrong length".to_owned())?,
        );
        SigningKey::from_seed_bytes(&seed).map_err(|e| format!("server key: {e:?}"))
    }
    if let Some(wrapped) = db.server_seed_wrapped()? {
        let key = wrap_key.ok_or_else(|| {
            format!(
                "the server key is stored wrapped: pass --seed-key FILE or provide the \
                 systemd credential {}",
                seedwrap::CREDENTIAL_NAME
            )
        })?;
        return from_seed(seedwrap::unwrap(key, &wrapped)?.expose());
    }
    if let Some(plain) = db.server_seed()? {
        if plain.len() != SIGNING_SEED_LEN {
            return Err(
                "the server key was migrated to wrapped storage, but the wrapped key is \
                 missing; refusing to create a new identity (ADR 0694)"
                    .to_owned(),
            );
        }
        let plain = zeroize::Zeroizing::new(plain);
        let signing = from_seed(&plain)?;
        match wrap_key {
            Some(key) => {
                db.set_server_seed_wrapped(&seedwrap::wrap(key, &plain)?)?;
                eprintln!("passreachd: server key seed is now stored wrapped (ADR 0694)");
            }
            None => eprintln!(
                "passreachd: WARNING the server key seed is stored unencrypted; \
                 use --seed-key FILE (ADR 0694)"
            ),
        }
        return Ok(signing);
    }
    let key = SigningKey::generate().map_err(|e| format!("server key generation: {e:?}"))?;
    let seed = key.to_seed_bytes();
    match wrap_key {
        Some(k) => db.set_server_seed_wrapped(&seedwrap::wrap(k, &seed[..])?)?,
        None => {
            eprintln!(
                "passreachd: WARNING storing the server key seed unencrypted; \
                 use --seed-key FILE (ADR 0694)"
            );
            db.set_server_seed(&seed[..])?;
        }
    }
    Ok(key)
}

fn run(args: Args) -> Result<(), String> {
    let db = Arc::new(store::Store::open(&args.data)?);
    // Held until the process ends: the admin tool refuses changes meanwhile.
    let _lock = lock::acquire(&args.data)?;
    let wrap_key = seedwrap::key_path(args.seed_key.clone())
        .map(|p| seedwrap::read_key(&p))
        .transpose()?;
    let signer = RealSigner::new(server_key(&db, wrap_key.as_ref())?);
    let client_verifier: Option<Arc<dyn pr_mock_server::domain::ClientVerifier>> =
        if args.test_control {
            // Contract fixtures carry placeholder signatures.
            None
        } else {
            Some(Arc::new(verify::RealVerifier {
                server_id: signer.server_id,
            }))
        };
    // Fail early if the OS generator does not work.
    pr_crypto::random_bytes(&mut [0u8; 32]).map_err(|e| format!("random: {e:?}"))?;
    let rng = pr_mock_server::util::ExternalRng(Arc::new(|out: &mut [u8]| {
        if pr_crypto::random_bytes(out).is_err() {
            // No randomness: never hand out predictable tokens.
            eprintln!("passreachd: the OS random generator failed; stopping");
            std::process::abort();
        }
    }));
    let mut config = Config {
        listen: args.listen,
        signer: Some(Arc::new(signer)),
        capabilities: Some(if args.test_control {
            vec!["mock", "events"]
        } else {
            vec!["events"]
        }),
        admin: args.test_control,
        persist_selfcheck: args.test_control,
        client_verifier,
        rng_seed: None,
        rng_external: Some(rng),
        initial_snapshot: db.load_snapshot()?,
        blob_store: Some(Arc::new(store::SqliteBlobs(db.clone()))),
        ..Config::default()
    };
    config.rate_limits.enabled = args.rate_limits;
    config.access_log = args.request_log;
    let hook_db = db.clone();
    config.persist = Some(PersistHook(Arc::new(move |snap: &[u8]| {
        if let Err(e) = hook_db.save_snapshot(snap) {
            eprintln!("passreachd: cannot persist state: {e}");
        }
    })));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start the runtime: {e}"))?;
    runtime.block_on(async move {
        let server = MockServer::start(config)
            .await
            .map_err(|e| format!("cannot start: {e}"))?;
        println!("{}", banner());
        println!("data       {}", args.data.display());
        println!("base URL   {}", server.base_url());
        println!("server_id  {}", hex(&server.server_id()));
        // The value users compare at `passreach init` (the link's `f=`).
        println!(
            "fingerprint {}",
            pr_account::base32_encode(&server.server_id())
        );
        if args.new_invite {
            let token = server.add_invite(None);
            server.persist_now();
            println!("invite     {}", hex(&token));
            println!(
                "link       {}",
                invite_link(&server.base_url(), &server.server_id(), &token)
            );
        }
        if args.test_control {
            println!(
                "WARNING    --test-control: /mock/* control endpoints are open; \
                 contract tests only, never real data"
            );
        }
        println!("Ctrl-C or SIGTERM stops the server (in-flight requests finish first).");
        server.run_until_signal().await;
        Ok(())
    })
}

/// `backup-key`, `backup` and `restore` (ADR 0688).
fn ops(cmd: &str, args: &[String]) -> Result<(), String> {
    let mut opts = std::collections::BTreeMap::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "-h" | "--help" => {
                println!("{}", ops_help(cmd));
                return Ok(());
            }
            "--data" | "--key" | "--out" | "--from" | "--seed-key" => {
                let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
                opts.insert(a.clone(), PathBuf::from(v));
            }
            other => return Err(format!("unknown argument {other}\n{OPS_USAGE}")),
        }
    }
    let need = |k: &str| {
        opts.get(k)
            .cloned()
            .ok_or_else(|| format!("{cmd}: {k} is required\n{OPS_USAGE}"))
    };
    let seed_key = seedwrap::key_path(opts.get("--seed-key").cloned())
        .map(|p| seedwrap::read_key(&p))
        .transpose()?;
    match cmd {
        "backup-key" => {
            let out = need("--out")?;
            backup::keygen(&out)?;
            println!("backup key written to {}", out.display());
            println!("keep a copy OFF this machine: without it no backup opens");
        }
        "backup" => {
            let key = backup::read_key(&need("--key")?)?;
            let out = need("--out")?;
            let id = backup::backup(&need("--data")?, &key, &out, seed_key.as_ref())?;
            println!("backup     {}", out.display());
            println!("server_id  {}", hex(&id));
        }
        _ => {
            let key = backup::read_key(&need("--key")?)?;
            let data = need("--data")?;
            let id = backup::restore(&need("--from")?, &key, &data, seed_key.as_ref())?;
            println!("restored   {}", data.display());
            println!("server_id  {}", hex(&id));
        }
    }
    Ok(())
}

/// `--help` of one of the operations.
fn ops_help(cmd: &str) -> &'static str {
    match cmd {
        "backup-key" => {
            "usage: passreachd backup-key --out KEYFILE\n\n\
             Writes a new random backup key (mode 0600, never overwrites).\n\
             Keep a copy off this machine: without it no backup opens."
        }
        "backup" => {
            "usage: passreachd backup --data DIR --key KEYFILE --out FILE [--seed-key FILE]\n\n\
             Writes an encrypted, consistent copy of the database of DIR to FILE\n\
             (works while the server runs). --seed-key is needed if the server key\n\
             is stored wrapped (ADR 0694)."
        }
        _ => {
            "usage: passreachd restore --from FILE --key KEYFILE --data DIR [--seed-key FILE]\n\n\
             Opens a backup made by `passreachd backup` and installs it as the\n\
             database of DIR. The server must be stopped."
        }
    }
}

const OPS_USAGE: &str = "usage: passreachd backup-key --out KEYFILE\n       \
                         passreachd backup --data DIR --key KEYFILE --out FILE [--seed-key FILE]\n       \
                         passreachd restore --from FILE --key KEYFILE --data DIR [--seed-key FILE]";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Some(cmd @ ("backup-key" | "backup" | "restore")) = args.first().map(String::as_str) {
        return match ops(cmd, args.get(1..).unwrap_or_default()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("passreachd {cmd}: {e}");
                ExitCode::FAILURE
            }
        };
    }
    let args = match parse_args(&args) {
        Ok(a) => a,
        Err(msg) => {
            eprintln!("{msg}");
            return ExitCode::from(2);
        }
    };
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("passreachd: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn seed_is_wrapped_migrated_and_fails_closed() {
        let dir = std::env::temp_dir().join(format!("passreachd-seedwrap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = store::Store::open(&dir).unwrap();
        // Legacy install: plaintext seed, no wrap key.
        let legacy = server_key(&db, None).unwrap();
        let public = legacy.verifying_key().as_bytes().to_vec();
        assert!(db.server_seed().unwrap().is_some());
        // Wrap key given: same key, plaintext removed, wrapped stored.
        let k = SymmetricKey::generate().unwrap();
        let again = server_key(&db, Some(&k)).unwrap();
        assert_eq!(again.verifying_key().as_bytes().to_vec(), public);
        assert_eq!(db.server_seed().unwrap().unwrap(), vec![0u8]);
        let wrapped = db.server_seed_wrapped().unwrap().unwrap();
        let seed = legacy.to_seed_bytes();
        assert!(!wrapped.windows(16).any(|w| w == &seed[..16]));
        // Reopen with the key: same identity.
        let third = server_key(&db, Some(&k)).unwrap();
        assert_eq!(third.verifying_key().as_bytes().to_vec(), public);
        // Fail closed: no key, or a wrong key.
        assert!(server_key(&db, None).is_err());
        assert!(server_key(&db, Some(&SymmetricKey::generate().unwrap())).is_err());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn new_seed_with_key_is_never_stored_plain() {
        let dir = std::env::temp_dir().join(format!("passreachd-seednew-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = store::Store::open(&dir).unwrap();
        let k = SymmetricKey::generate().unwrap();
        server_key(&db, Some(&k)).unwrap();
        // Only the one-byte tombstone, never the seed.
        assert_eq!(db.server_seed().unwrap().unwrap(), vec![0u8]);
        assert!(db.server_seed_wrapped().unwrap().is_some());
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn key_file_permissions_and_formats() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("passreachd-seedkey-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("k");
        std::fs::write(&p, format!("{}\n", "ab".repeat(32))).unwrap();
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(seedwrap::read_key(&p).is_err());
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(seedwrap::read_key(&p).unwrap().as_bytes(), &[0xab; 32]);
        std::fs::write(&p, [5u8; 32]).unwrap();
        assert_eq!(seedwrap::read_key(&p).unwrap().as_bytes(), &[5; 32]);
        std::fs::write(&p, [5u8; 31]).unwrap();
        assert!(seedwrap::read_key(&p).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn ops_accept_help() {
        for cmd in ["backup-key", "backup", "restore"] {
            assert!(ops(cmd, &a(&["--help"])).is_ok());
            assert!(ops_help(cmd).contains(cmd));
        }
    }

    #[test]
    fn banner_names_the_binary() {
        assert!(banner().starts_with("passreachd "));
    }

    #[test]
    fn parses_arguments() {
        let x = parse_args(&a(&["--data", "/tmp/x", "--port", "9000"])).unwrap();
        assert_eq!(x.listen.port(), 9000);
        assert!(x.rate_limits);
        assert!(x.request_log, "request log on by default");
        let q = parse_args(&a(&["--data", "/tmp/x", "--no-request-log"])).unwrap();
        assert!(!q.request_log);
        assert!(parse_args(&a(&["--port", "1"])).is_err());
        assert!(parse_args(&a(&["--data", "d", "--listen", "0.0.0.0:1"])).is_err());
    }
}
