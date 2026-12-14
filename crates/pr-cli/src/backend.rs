// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Chooses the client behind `&dyn Client`.
//!
//! - `--fake` (or `PASSREACH_BACKEND=fake`): pr-client's `FakeClient`, an
//!   in-memory demo with the 200-item sample vault (password
//!   `correct horse battery staple`). It keeps nothing between runs; use
//!   `passreach --fake shell` to work with one instance over many commands.
//! - otherwise the real client. It is not in this build yet (branch
//!   `sprint-core`); [`open_real`] is the single integration point.

use std::path::PathBuf;

use pr_client::Client;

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
pub fn open(opts: &Options, onboarding: bool) -> Result<Box<dyn Client>, String> {
    if opts.use_fake() {
        return open_fake(opts, onboarding);
    }
    open_real(opts)
}

#[cfg(feature = "fake")]
fn open_fake(opts: &Options, onboarding: bool) -> Result<Box<dyn Client>, String> {
    use pr_client::fake::FakeClient;
    let seed = opts.seed.unwrap_or(FakeClient::DEFAULT_SEED);
    if onboarding || opts.empty {
        Ok(Box::new(FakeClient::without_account(seed)))
    } else {
        Ok(Box::new(FakeClient::new(seed)))
    }
}

#[cfg(not(feature = "fake"))]
fn open_fake(_opts: &Options, _onboarding: bool) -> Result<Box<dyn Client>, String> {
    Err("this build has no fake backend (feature `fake`)".to_owned())
}

/// Integration point for the real client (branch `sprint-core`): construct
/// it here from `opts.data_dir()` (local store, pr-store) and return it.
/// Construction runs inside the tokio runtime (`crate::exec::enter`), as
/// the hyper transport requires; every later call goes through
/// `crate::exec::block_on` on the same runtime.
fn open_real(opts: &Options) -> Result<Box<dyn Client>, String> {
    let _rt = crate::exec::enter();
    Err(format!(
        "the real backend is not part of this build yet (data dir would be {}).\n\
         Use --fake for the demo backend, e.g. `passreach --fake shell`.",
        opts.data_dir().display()
    ))
}
