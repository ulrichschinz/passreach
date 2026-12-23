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
mod server;
mod states;
mod time;
mod vault;

use core::future::Future;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::sync::Arc;
use std::task::Wake;
use std::thread::{self, Thread};

use pr_client::fake::{FakeClient, FakeServer};
use pr_client::platform::FixedPlatform;
use pr_client::{
    AccessProof, Client, DeviceId, DeviceInfo, DevicePlatform, FieldDraft, FieldInput, FieldValue,
    ItemDraft, ItemSummary, ItemView, ListFilter, ListView, SecretString, StayChoice,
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

/// What the shared server does (C-07: switches of the mock server F-05
/// and cases of the attack server T-01). One condition holds at a time;
/// [`ServerCondition::Honest`] ends the others. A fixture starts honest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServerCondition {
    /// Honest and up to date.
    Honest,
    /// The server dropped every session token early (restart): a request
    /// with such a token gets `401`.
    DroppedTokens,
    /// Dropped tokens, and someone at the same source keeps the failure
    /// bucket full: a dropped token gets `429`, never `401`
    /// (`spec/api.md` §1.6).
    DroppedTokensBusySource,
    /// Someone at the same source keeps the failure bucket full; the
    /// clients' tokens are valid.
    BusySource,
    /// Commits pages are empty although their head is above the client's
    /// `after` (`spec/api.md` §1.8).
    WithholdsCommits,
    /// Chain and bootstrap pages are empty although their head is above
    /// the client's `after`.
    WithholdsChainEntries,
    /// Commits pulls get `SnapshotRequired`; the snapshot head is above
    /// the client's known head. Ends when a client loads the snapshot.
    SnapshotRequired,
    /// Like `SnapshotRequired`, with a snapshot head equal to the client's
    /// known head.
    SnapshotRequiredSameHead,
    /// Restored from a backup: the server head is an ancestor of the
    /// client's (`spec/protocol.md` §6.9). Ends when a client re-uploads.
    RestoredBehind,
    /// Restored from a backup to a head inside the gap that the client's
    /// last snapshot load left (`k < c < H`, `spec/protocol.md` §6.9).
    RestoredIntoSnapshotGap,
    /// The response to the next creating request (`POST /v1/accounts`, an
    /// Enroll append) is lost after the server applied it.
    LoseNextResponse,
    /// The client's repeat of the next creating request races the first
    /// (both authenticated before the first was applied).
    RacingRepeat,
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
    /// Switches what the shared server does from now on.
    fn server(&self, condition: ServerCondition);
    /// Someone else who holds the pairing `link` stores a decision on the
    /// safety number in its mailbox: a `PairingConfirm` with a valid MAC
    /// over the hello in the mailbox (`spec/protocol.md` §9.1 step 3;
    /// C-07: a raw `PUT /v1/pairing/{id}/confirm` against the mock). Needs
    /// a hello in the mailbox.
    fn foreign_pairing_decision(&self, link: &SecretString, accept: bool);
}

/// The fixture of the fake: every client it makes reads one clock.
pub struct FakeFixture {
    clock: Arc<FixedPlatform>,
    server: FakeServer,
}

impl FakeFixture {
    fn new() -> Self {
        Self {
            clock: Arc::new(FixedPlatform::new(FakeClient::START, 1)),
            server: FakeServer::new(),
        }
    }

    fn on_clock(&self, c: FakeClient) -> Box<dyn Client> {
        Box::new(
            c.with_clock(self.clock.clone())
                .with_server(self.server.clone()),
        )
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
    fn server(&self, condition: ServerCondition) {
        use pr_client::fake::ServerCondition as S;
        self.server.set(match condition {
            ServerCondition::Honest => S::Honest,
            ServerCondition::DroppedTokens => S::DroppedTokens,
            ServerCondition::DroppedTokensBusySource => S::DroppedTokensBusySource,
            ServerCondition::BusySource => S::BusySource,
            ServerCondition::WithholdsCommits => S::WithholdsCommits,
            ServerCondition::WithholdsChainEntries => S::WithholdsChainEntries,
            ServerCondition::SnapshotRequired => S::SnapshotRequired,
            ServerCondition::SnapshotRequiredSameHead => S::SnapshotRequiredSameHead,
            ServerCondition::RestoredBehind => S::RestoredBehind,
            ServerCondition::RestoredIntoSnapshotGap => S::RestoredIntoSnapshotGap,
            ServerCondition::LoseNextResponse => S::LoseNextResponse,
            ServerCondition::RacingRepeat => S::RacingRepeat,
        });
    }
    fn foreign_pairing_decision(&self, link: &SecretString, accept: bool) {
        FakeClient::foreign_pairing_decision(link.expose(), accept).unwrap();
    }
}

/// A new fixture under test, with its own clock. Tests that move the
/// clock make all their clients from one fixture.
pub fn fixture() -> Box<dyn Fixture> {
    Box::new(FakeFixture::new())
}

/// The default choice of the devices that stay (SCR-15); an empty one if
/// there is no preview (the call under test then fails before it counts).
pub fn stay(c: &dyn Client, removing: Option<&DeviceId>) -> StayChoice {
    block_on(c.devices().stay_preview(removing.cloned())).map_or(
        StayChoice {
            head_seq: 0,
            remaining: Vec::new(),
        },
        |p| p.suggested(),
    )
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

/// Drives two futures together on this thread until both are done, as two
/// devices that wait for each other (the two halves of a pairing,
/// `spec/protocol.md` §9.1).
pub fn join<A: Future, B: Future>(a: A, b: B) -> (A::Output, B::Output) {
    let mut a = pin!(a);
    let mut b = pin!(b);
    let (mut out_a, mut out_b) = (None, None);
    block_on(core::future::poll_fn(|cx| {
        if out_a.is_none()
            && let Poll::Ready(v) = a.as_mut().poll(cx)
        {
            out_a = Some(v);
        }
        if out_b.is_none()
            && let Poll::Ready(v) = b.as_mut().poll(cx)
        {
            out_b = Some(v);
        }
        if out_a.is_some() && out_b.is_some() {
            Poll::Ready(())
        } else {
            Poll::Pending
        }
    }));
    (out_a.unwrap(), out_b.unwrap())
}

/// Whether a future is still waiting after one poll.
pub fn still_waiting<F: Future>(future: core::pin::Pin<&mut F>) -> bool {
    future
        .poll(&mut Context::from_waker(Waker::noop()))
        .is_pending()
}

/// The sample account's master password as a proof: the strong proof that
/// G3 secrets, pairing and new unlock methods need (ADR 0572).
pub fn pw() -> AccessProof {
    AccessProof::Password(SecretString::from(fixture().password()))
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
