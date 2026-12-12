// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The client contract suite (`05` §4, F-04, ADR 0579).
//!
//! Every test talks to a `&dyn Client` obtained from a [`Fixture`] and
//! asserts only what the API documentation promises. It runs against the
//! fake here; C-07 adds a fixture for the real client and must pass the
//! same tests. Tests that need the fake's switches (clock, trust state,
//! forced errors) live in `fake.rs` and are not part of the contract.

#![allow(
    clippy::unwrap_used,
    clippy::panic,
    reason = "test helpers outside #[test] functions fail loudly, like the tests"
)]

mod autofill;
mod errors;
mod fake;
mod misc;
mod onboarding;
mod pending;
mod states;
mod vault;

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::task::Wake;
use std::thread::{self, Thread};

use pr_client::fake::FakeClient;
use pr_client::{Client, ItemSummary, ListFilter, ListView, SecretString};

/// What the suite needs from an implementation.
pub trait Fixture {
    /// A device without account.
    fn fresh(&self) -> Box<dyn Client>;
    /// A device with the sample account and sample vault, locked.
    fn sample(&self) -> Box<dyn Client>;
    /// The sample account's master password.
    fn password(&self) -> &'static str;
    /// A valid, an expired and a used invitation link.
    fn invites(&self) -> [&'static str; 3];
    /// A pairing code an existing device of the sample account shows.
    fn pairing_code(&self) -> &'static str;
    /// The sample account's emergency-kit key.
    fn kit(&self) -> &'static str;
}

/// The fixture of the fake.
pub struct FakeFixture;

impl Fixture for FakeFixture {
    fn fresh(&self) -> Box<dyn Client> {
        Box::new(FakeClient::without_account(FakeClient::DEFAULT_SEED))
    }
    fn sample(&self) -> Box<dyn Client> {
        Box::new(FakeClient::new(FakeClient::DEFAULT_SEED))
    }
    fn password(&self) -> &'static str {
        FakeClient::PASSWORD
    }
    fn invites(&self) -> [&'static str; 3] {
        [
            FakeClient::INVITE_LINK,
            FakeClient::EXPIRED_INVITE_LINK,
            FakeClient::USED_INVITE_LINK,
        ]
    }
    fn pairing_code(&self) -> &'static str {
        FakeClient::PAIRING_CODE
    }
    fn kit(&self) -> &'static str {
        FakeClient::EMERGENCY_KIT
    }
}

/// The fixture under test.
pub fn fixture() -> &'static dyn Fixture {
    &FakeFixture
}

/// Drives a future to completion on this thread with a real waker, so the
/// suite also works for clients whose futures are not ready at once.
pub fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        if let Poll::Ready(v) = future.as_mut().poll(&mut cx) {
            return v;
        }
        thread::park();
    }
}

/// The sample client, unlocked.
pub fn unlocked() -> Box<dyn Client> {
    let f = fixture();
    let c = f.sample();
    block_on(c.unlock_with_password(SecretString::from(f.password()))).unwrap();
    c
}

/// The item of the sample vault with this exact name (any view).
pub fn item(c: &dyn Client, name: &str) -> ItemSummary {
    for view in [ListView::All, ListView::Archive, ListView::Trash] {
        let list = block_on(c.vault().list(ListFilter {
            view,
            ..ListFilter::default()
        }))
        .unwrap();
        if let Some(i) = list.into_iter().find(|i| i.name == name) {
            return i;
        }
    }
    panic!("sample item {name:?} missing");
}
