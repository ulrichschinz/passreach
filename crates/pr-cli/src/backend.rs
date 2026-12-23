// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Chooses the client behind `&dyn Client`.
//!
//! - `--fake` (or `PASSREACH_BACKEND=fake`): pr-client's `FakeClient`, an
//!   in-memory demo with the 200-item sample vault (password
//!   `correct horse battery staple`). It keeps nothing between runs; use
//!   `passreach --fake shell` to work with one instance over many commands.
//! - otherwise the real client (`pr_client::real::RealClient`) with a
//!   SQLite store and file-backed slots in the data dir (alpha, see
//!   `native.rs`).

use std::path::PathBuf;
use std::sync::{Arc, OnceLock, Weak};

use pr_client::Client;
use pr_client::real::RealClient;

/// The open client, for what is not part of the client API.
static LIVE: OnceLock<Weak<RealClient>> = OnceLock::new();

/// The client [`open`] has made, if it is the real one.
pub fn live() -> Option<Arc<RealClient>> {
    LIVE.get()?.upgrade()
}

/// Global options that pick and configure the backend.
#[derive(Debug, Clone, Default)]
pub struct Options {
    /// Use the fake backend.
    pub fake: bool,
    /// Fake only: start without an account (for `init`/`login`).
    pub empty: bool,
    /// Fake only: the seed of the sample vault.
    pub seed: Option<u64>,
    /// Real client: where the local store lives (default
    /// `$PASSREACH_DIR` or `~/.passreach`).
    pub data_dir: Option<PathBuf>,
}

impl Options {
    /// The data directory of the real client.
    pub fn data_dir(&self) -> PathBuf {
        if let Some(d) = &self.data_dir {
            return d.clone();
        }
        if let Some(d) = std::env::var_os("PASSREACH_DIR") {
            return PathBuf::from(d);
        }
        let home = std::env::var_os("HOME").map_or_else(|| PathBuf::from("."), PathBuf::from);
        home.join(".passreach")
    }

    /// Whether the fake backend is selected (flag or environment).
    pub fn use_fake(&self) -> bool {
        self.fake || std::env::var("PASSREACH_BACKEND").is_ok_and(|v| v == "fake")
    }
}

/// Opens the selected backend. `onboarding` asks for a device without an
/// account (the fake then starts empty; the real client opens its store
/// either way).
pub fn open(opts: &Options, onboarding: bool) -> Result<Arc<dyn Client>, String> {
    if opts.use_fake() {
        return open_fake(opts, onboarding);
    }
    open_real(opts)
}

#[cfg(feature = "fake")]
fn open_fake(opts: &Options, onboarding: bool) -> Result<Arc<dyn Client>, String> {
    use pr_client::fake::FakeClient;
    let seed = opts.seed.unwrap_or(FakeClient::DEFAULT_SEED);
    if onboarding || opts.empty {
        Ok(Arc::new(FakeClient::without_account(seed)))
    } else {
        Ok(Arc::new(FakeClient::new(seed)))
    }
}

#[cfg(not(feature = "fake"))]
fn open_fake(_opts: &Options, _onboarding: bool) -> Result<Arc<dyn Client>, String> {
    Err("this build has no fake backend (feature `fake`)".to_owned())
}

/// Integration point for the real client (branch `sprint-core`): construct
/// it here from `opts.data_dir()` (local store, pr-store) and return it.
/// Construction runs inside the tokio runtime (`crate::exec::enter`), as
/// the hyper transport requires; every later call goes through
/// `crate::exec::block_on` on the same runtime.
fn open_real(opts: &Options) -> Result<Arc<dyn Client>, String> {
    let _rt = crate::exec::enter();
    let dir = opts.data_dir();
    crate::native::private_dir(&dir)
        .map_err(|e| format!("cannot create data dir {}: {e}", dir.display()))?;
    let store = pr_store::SqliteStore::open(&dir.join("client.sqlite3"))
        .map_err(|e| format!("cannot open the local store in {}: {e:?}", dir.display()))?;
    let http = Arc::new(pr_sync::native::HyperHttp::new());
    let platform = Arc::new(crate::native::NativePlatform::new(&dir));
    let client = pr_client::real::RealClient::with_storage(http, Arc::new(store), platform);
    crate::exec::block_on(client.load()).map_err(|e| {
        format!(
            "cannot load the stored account: {}",
            crate::cmd::client_err(&e)
        )
    })?;
    let client = Arc::new(client);
    let _ = LIVE.set(Arc::downgrade(&client));
    Ok(client)
}
