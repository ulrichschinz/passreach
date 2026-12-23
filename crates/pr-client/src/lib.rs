// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach public client API: handles and the locked/unlocked state
//! machine.
//!
//! `pr-client` is the only interface the apps use (`07` §5). This crate
//! defines that interface, frozen at checkpoint G0 (`05` §2.1):
//!
//! - [`Client`] and its namespaces ([`Vault`], [`Autofill`],
//!   [`PendingSaves`], …): the API of `04` §3.1 as object-safe traits
//!   with boxed futures (ADR 0570, ADR 0571);
//! - the types they exchange; sensitive values are [`SecretHandle`]s or
//!   [`SecretString`]s (ADR 0572);
//! - [`ClientError`], mapped to I-01 user texts (ADR 0573);
//! - [`platform::Store`], [`platform::Transport`] and
//!   [`platform::Platform`], the three interfaces of `08` §10 (ADR 0578);
//! - with the feature `fake`, [`fake::FakeClient`]: a deterministic
//!   in-memory client with a 200-item sample vault (ADR 0576).
//!
//! ```
//! # #[cfg(feature = "fake")] {
//! use pr_client::{Client, ListFilter, SecretString, fake::FakeClient};
//! # fn block_on<F: core::future::Future>(f: F) -> F::Output {
//! #     let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
//! #     let mut f = core::pin::pin!(f);
//! #     loop { if let core::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) { return v; } }
//! # }
//! let fake = FakeClient::new(FakeClient::DEFAULT_SEED);
//! let client: &dyn Client = &fake;
//! block_on(client.unlock_with_password(SecretString::from(FakeClient::PASSWORD))).unwrap();
//! let items = block_on(client.vault().list(ListFilter::default())).unwrap();
//! assert!(!items.is_empty());
//! # }
//! ```

#![forbid(unsafe_code)]

/// Adds the serde and TypeScript derives of the `wasm` feature to a struct
/// or enum (field and variant names in camelCase, as JavaScript expects).
macro_rules! wire {
    ($(#[$meta:meta])* pub struct $($rest:tt)*) => {
        #[cfg_attr(
            feature = "wasm",
            derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
            serde(rename_all = "camelCase")
        )]
        $(#[$meta])*
        pub struct $($rest)*
    };
    ($(#[$meta:meta])* pub enum $($rest:tt)*) => {
        #[cfg_attr(
            feature = "wasm",
            derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
            serde(rename_all = "camelCase", rename_all_fields = "camelCase")
        )]
        $(#[$meta])*
        pub enum $($rest)*
    };
}

mod api;
mod autofill;
mod error;
mod future;
#[cfg(any(feature = "fake", feature = "real"))]
pub(crate) mod health;
mod ids;
mod item;
mod model;
pub mod search;
mod secret;
mod status;

pub mod platform;

#[cfg(feature = "fake")]
pub mod fake;

#[cfg(any(feature = "fake", feature = "real"))]
pub(crate) mod matching;

#[cfg(feature = "real")]
pub mod real;

pub use api::{
    Account, Autofill, Client, Conflicts, Devices, Diagnostics, EventStream, Generator, Health,
    Onboarding, Passkeys, PendingSaves, SettingsApi, Sharing, SyncApi, Templates, Totp, Transfer,
    Vault,
};
pub use autofill::{
    AppIdentity, Candidate, Candidates, Classification, Confirmation, ConfirmationKind, FillMode,
    FillPayload, FillRequest, FillTarget, FillValue, MatchLevel, MismatchReason, Origin, Site,
    fillable, is_payment,
};
pub use error::{
    ArgValue, ClientError, ConnectionProblem, InvalidReason, MessageArg, NotFoundKind,
    UntrustedReason, UserMessage,
};
pub use future::{ApiFuture, BoxFuture, ClientResult, MaybeSend, MaybeSync};
pub use ids::{
    AccountId, AttachmentId, ConfirmationToken, ConflictId, DeviceId, FieldId, ImportPlanId,
    ItemId, PairingId, PendingSaveId, VaultId,
};
pub use item::{
    AppLink, AttachmentView, ConflictRef, ConflictView, FieldDraft, FieldInput, FieldKind,
    FieldValue, FieldView, ItemDraft, ItemSummary, ItemView, ListFilter, ListView, MatchMode,
    PasskeyView, PasswordHistoryView, Revision, SecretHandle, SecretTarget, SigilKind,
    SigilOverride, SigilRef, SortOrder, TagCount, UriView,
};
pub use model::{
    AccessProof, AddedBy, CapturedLogin, ClientEvent, Contact, Device, DeviceInfo, DevicePlatform,
    DiagOutcome, DiagResult, DiagStep, EmergencyKit, ExportFile, ExportFormat, ExportRequest,
    FormatGuess, GeneratedValue, HealthReport, ImportChoice, ImportEntryStatus, ImportFormat,
    ImportPlan, ImportPlanEntry, ImportReport, ImportRequest, ImportSkip, InviteInfo,
    ItemConflicts, LockReason, NewDevice, PairingOffer, PairingPeer, PairingSession, PairingStatus,
    PasskeyAssertion, PasskeyCandidate, PasskeyCreateRequest, PasskeyCreated, PasskeyGetRequest,
    PassphraseOptions, PasswordOptions, PendingSave, PendingSaveKind, PlatformKeyAssertion,
    ReanchorBlock, ReanchorOutcome, ReanchorPreview, Resolution, RestoreDevice, RestorePhase,
    RevokeOutcome, RotationProgress, SecurityEvent, SecurityEventKind, Settings, StayChoice,
    StayDevice, StayDoubt, StayPreview, SyncPhase, SyncReport, SyncState, Template, TemplateField,
    TimeoutAction, TotpCode, TotpSetup, UnlockMethods, UserVerification, UsernameOptions,
    VaultInfo, VaultKind, WasUnlocked,
};
pub use secret::{SecretBytes, SecretString};
pub use status::{AccountInfo, Connection, LockState, Status, TrustState};
