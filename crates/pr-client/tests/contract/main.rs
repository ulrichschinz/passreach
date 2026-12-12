// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The client contract suite (`05` §4, F-04, ADR 0579).
//!
//! Every test talks to a `&dyn Client` obtained from a [`Fixture`] and
//! asserts only what the API documentation promises. It runs against the
//! fake here; C-07 adds a fixture for the real client and must pass the
//! same tests. Tests that need the fake's switches (clock, trust state,
//! forced errors) and assertions of rules only the fake fixes live in
//! `fake.rs` and are not part of the contract.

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
mod sample_data;
mod states;
mod time;
mod vault;

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::task::Wake;
use std::thread::{self, Thread};

use pr_client::fake::FakeClient;
use pr_client::platform::FixedPlatform;
use pr_client::{
    Client, DeviceInfo, DevicePlatform, FieldDraft, FieldInput, FieldValue, ItemDraft, ItemSummary,
    ItemView, ListFilter, ListView, SecretString,
};

/// States a test needs that the sample vault data cannot express (sync
/// states). A fixture prepares them on an unlocked client of the sample
/// account, for the sample item named in each variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scenario {
    /// `Mail` has an unresolved conflict on its password from another
    /// device.
    Conflict,
    /// `Mail` has a local change the server has not accepted yet.
    PendingWrite,
    /// The latest record of `Note 1` does not open (item state `Damaged`),
    /// written by another device.
    Damaged,
    /// `Shop` and `News` share the weak password `123456`.
    HealthFindings,
    /// `Atlas` has been in the trash for 29 days and 23 hours.
    TrashNearlyExpired,
}

/// What the suite needs from an implementation.
///
/// The sample account holds the sample vault of
/// `tests/contract/sample-vault.json` (neutral data: C-07 imports it into a
/// test account on the mock server). Clients made by one fixture share one
/// server and one clock: a `fresh()` client can pair with a `sample()`
/// client, and [`Fixture::advance`] ages them all.
pub trait Fixture {
    /// A device without account.
    fn fresh(&self) -> Box<dyn Client>;
    /// A device with the sample account and sample vault, locked.
    fn sample(&self) -> Box<dyn Client>;
    /// A device with the sample account, unlocked, prepared for `scenario`.
    fn seeded(&self, scenario: Scenario) -> Box<dyn Client>;
    /// Moves the clock of every client this fixture made, and of their
    /// server, forward by `secs` (C-07: through the injected
    /// `Platform::now` and the mock server's clock).
    fn advance(&self, secs: u64);
    /// The sample account's master password.
    fn password(&self) -> &'static str;
    /// Well-formed invitation links (`spec/protocol.md` §9.3) the server
    /// treats as valid, expired and used.
    fn invites(&self) -> [&'static str; 3];
    /// The sample account's emergency-kit key.
    fn kit(&self) -> &'static str;
    /// The sample account's recovery code.
    fn recovery_code(&self) -> &'static str;
}

/// The fixture of the fake: every client it makes reads one clock.
pub struct FakeFixture {
    clock: Arc<FixedPlatform>,
}

impl FakeFixture {
    fn new() -> Self {
        Self {
            clock: Arc::new(FixedPlatform::new(FakeClient::START, 1)),
        }
    }

    fn on_clock(&self, c: FakeClient) -> Box<dyn Client> {
        Box::new(c.with_clock(self.clock.clone()))
    }
}

impl Fixture for FakeFixture {
    fn fresh(&self) -> Box<dyn Client> {
        self.on_clock(FakeClient::without_account(FakeClient::DEFAULT_SEED))
    }
    fn sample(&self) -> Box<dyn Client> {
        self.on_clock(FakeClient::new(FakeClient::DEFAULT_SEED))
    }
    fn seeded(&self, scenario: Scenario) -> Box<dyn Client> {
        use pr_client::fake::Scenario as S;
        let c = FakeClient::unlocked(FakeClient::DEFAULT_SEED);
        c.seed(match scenario {
            Scenario::Conflict => S::Conflict,
            Scenario::PendingWrite => S::PendingWrite,
            Scenario::Damaged => S::Damaged,
            Scenario::HealthFindings => S::HealthFindings,
            Scenario::TrashNearlyExpired => S::TrashNearlyExpired,
        });
        self.on_clock(c)
    }
    fn advance(&self, secs: u64) {
        self.clock.advance(secs);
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
    fn kit(&self) -> &'static str {
        FakeClient::EMERGENCY_KIT
    }
    fn recovery_code(&self) -> &'static str {
        FakeClient::RECOVERY_CODE
    }
}

/// A new fixture under test, with its own clock. Tests that move the
/// clock make all their clients from one fixture.
pub fn fixture() -> Box<dyn Fixture> {
    Box::new(FakeFixture::new())
}

/// This device as a test introduces it.
pub fn device(name: &str) -> DeviceInfo {
    DeviceInfo {
        name: name.to_owned(),
        platform: DevicePlatform::Chromium,
    }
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

/// A draft that rewrites `v` unchanged (sensitive values are kept).
pub fn draft_of(v: &ItemView) -> ItemDraft {
    ItemDraft {
        template: v.summary.template.clone(),
        name: v.summary.name.clone(),
        fields: v
            .fields
            .iter()
            .map(|f| FieldDraft {
                field_id: Some(f.field_id.clone()),
                kind: f.kind.clone(),
                label: f.label.clone(),
                section: f.section.clone(),
                sensitive: f.sensitive,
                value: match &f.value {
                    FieldValue::Plain { value } => {
                        FieldInput::Set(SecretString::from(value.as_str()))
                    }
                    _ => FieldInput::Keep,
                },
            })
            .collect(),
        uris: v.uris.clone(),
        tags: v.summary.tags.clone(),
        notes: v.notes.clone(),
        favorite: v.summary.favorite,
        reprompt: v.summary.reprompt,
        sigil_override: v.sigil_override.clone(),
    }
}
