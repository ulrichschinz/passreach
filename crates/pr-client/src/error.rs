// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Typed errors and their user texts (ADR 0573).
//!
//! Every error the API returns is a [`ClientError`]. [`ClientError::message`]
//! names the message of the I-01 Fluent files (`i18n/*/*.ftl`) the UI shows
//! for it, with its arguments. Errors that are programming mistakes, or for
//! which I-01 has no text yet, return `None`; ADR 0573 lists the texts
//! requested from I-01.

use core::fmt;

use crate::Confirmation;

wire! {
    /// Everything that can go wrong in an API call.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    #[non_exhaustive]
    pub enum ClientError {
        /// There is no account on this device yet (state `NoAccount`).
        NoAccount,
        /// The call needs a device without account, but one exists.
        AccountExists,
        /// The account was made by a test version whose format nothing can
        /// use any more (`spec/errors.md` `AccountFormatOld`, SCR-22).
        /// Nothing was changed. The way on is to export with that version,
        /// remove this device's local data, create a new account and import.
        AccountFormatOld,
        /// The vault is locked; unlock first.
        Locked,
        /// The master password does not match.
        WrongPassword {
            /// Failed attempts since the last successful unlock.
            attempts: u32,
        },
        /// The PIN does not match (`08` §10.1). After the last allowed
        /// attempt the PIN slot is deleted and the next try gives
        /// [`ClientError::PinUnavailable`].
        WrongPin {
            /// Attempts left before the PIN slot is deleted.
            remaining: u32,
        },
        /// The password of an import file does not open it.
        WrongFilePassword,
        /// Too many failed attempts; the next is accepted after a pause.
        TooManyAttempts {
            /// Seconds until the next attempt is accepted.
            retry_after_secs: u32,
        },
        /// PIN unlock is not set up, or was switched off after five wrong PINs
        /// or a browser restart (`08` §10.1).
        PinUnavailable,
        /// Unlock with a platform key (passkey PRF) is not set up or not valid
        /// any more.
        PlatformKeyUnavailable,
        /// The item asks to confirm the master password, PIN or passkey
        /// first ("Erneut bestätigen", `07` §1.1); see
        /// [`crate::Account::confirm_access`].
        RepromptRequired,
        /// Something the call names does not exist.
        NotFound {
            /// What was not found.
            what: NotFoundKind,
        },
        /// An argument is not acceptable.
        InvalidInput {
            /// The argument, for developers; never shown to users.
            argument: String,
            /// Why it was rejected.
            reason: InvalidReason,
        },
        /// The call is not possible in the item's or client's current state,
        /// for example restoring an item that is not in the trash.
        InvalidState {
            /// Why, for developers; never shown to users.
            reason: String,
        },
        /// Filling needs the user's explicit confirmation first (`08` §6,
        /// SCR-02, `04` §6.2): every warning the fill needs, in the order
        /// the UI shows them. After the user agreed to all, call again with
        /// their tokens in [`crate::FillRequest::confirmations`].
        ConfirmationRequired {
            /// The warnings, each with its single-use token.
            confirmations: Vec<Confirmation>,
        },
        /// A size limit of `spec/protocol.md` §2.4 is exceeded.
        TooLarge {
            /// The limit in bytes or entries.
            limit: u64,
        },
        /// The key-derivation parameters of an envelope are below the
        /// client's lower bound; Argon2id is not run (`spec/errors.md` §2).
        KdfTooWeak,
        /// The master password is too short.
        PasswordTooShort {
            /// Minimum number of characters.
            min: u32,
        },
        /// Data from the server failed verification; nothing more is taken
        /// over, local data stays usable (`spec/errors.md` §2).
        ServerUntrusted {
            /// The sub-code shown in diagnostics.
            reason: UntrustedReason,
        },
        /// The server's signature key is not the pinned one.
        ServerIdentityMismatch {
            /// The pinned fingerprint.
            expected: String,
            /// The fingerprint the server presented.
            received: String,
        },
        /// The device is offline; local changes wait in the outbox.
        Offline,
        /// The server cannot be reached or the connection is not secure.
        Connection {
            /// What failed.
            problem: ConnectionProblem,
        },
        /// The server rejected the emergency kit, recovery code or password
        /// (`BadCredentials`, `spec/errors.md` §1). Counts toward the
        /// server's rate limit.
        BadCredentials,
        /// The server's rate limit was hit (`RateLimited`); try again after
        /// the given time.
        RateLimited {
            /// Seconds from the server's `Retry-After` header.
            retry_after_secs: u32,
        },
        /// The account's storage quota is exhausted (`QuotaExceeded`): the
        /// user must delete data (for example attachments) before more is
        /// accepted.
        QuotaExceeded,
        /// The server does not know this device (`UnknownDevice`): it must be
        /// paired again.
        UnknownDevice,
        /// This device has neither the account's newest keys nor a grant for
        /// them that passes its checks (`spec/errors.md` §2 `GrantRejected`).
        /// The old keys stay in use, and what is on the device stays readable
        /// and can be exported. The way back is a new sign-in with the newest
        /// emergency kit; without one, a new account and an import.
        GrantRejected,
        /// The server answered with an API error the client does not handle
        /// itself (`spec/errors.md` §1), also a code the client does not
        /// know: it acts on such a code by its HTTP status class (4xx: shown,
        /// not retried; 5xx: retried with back-off before it is reported).
        /// Codes with their own client action never appear here: for
        /// example `RangeNotSatisfiable` makes the client fetch the
        /// attachment without `Range` (a blob shorter than its item says is
        /// a damaged attachment), and `SnapshotRequired` is checked as
        /// [`UntrustedReason::SnapshotUnexpected`] says.
        Server {
            /// The API error code, e.g. `QuotaExceeded`.
            code: String,
        },
        /// The session expired; unlocking signs in again.
        SessionExpired,
        /// An attachment's content does not open: shorter than its item
        /// says, or it fails its check (`spec/api.md` §2.8). The device
        /// that uploaded it or the server damaged it; nothing is returned.
        AttachmentDamaged,
        /// This device was removed from the account.
        DeviceRevoked,
        /// The invitation link cannot be used: not an invitation link, or
        /// the server does not know the invitation or it has expired
        /// (`spec/errors.md` `InviteInvalid`).
        InviteInvalid,
        /// The invitation was already used.
        InviteUsed,
        /// The pairing was aborted because the safety numbers differ: this
        /// device's user said so (`matches = false`), or, after this
        /// device's `true`, the other device's user did (on the existing
        /// device: the new device's decision, ADR 0124). Nothing was
        /// handed over. Its message is the text for the second case; after
        /// its own "no" the UI shows its own help instead.
        PairingMismatch,
        /// The pairing session expired (10 minutes), or the existing device
        /// locked and dropped it. On the new device also the end of a
        /// pairing the existing device rejected: no message travels that
        /// way (`spec/protocol.md` §9.1).
        PairingExpired,
        /// Someone else used this pairing link (`AlreadySet`,
        /// `spec/errors.md` §1): another hello was stored first, or a
        /// different decision on the safety number
        /// (`spec/protocol.md` §9.1 step 3). The new device aborts and
        /// waits for nothing; the user must cancel the pairing on the
        /// existing device and start again.
        PairingAlreadyAnswered,
        /// A device was added or removed after the user confirmed which
        /// devices stay (SCR-15). Nothing was changed: show the new list
        /// ([`crate::Devices::stay_preview`]) and ask again.
        DevicesChanged,
        /// The function is not available in this build or phase.
        Unsupported {
            /// The function, for developers.
            feature: String,
        },
        /// An unexpected internal error; `detail` never contains secrets.
        Internal {
            /// For developers.
            detail: String,
        },
    }
}

wire! {
    /// What a [`ClientError::NotFound`] refers to.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum NotFoundKind {
        /// An item.
        Item,
        /// A field of an item.
        Field,
        /// An attachment.
        Attachment,
        /// A revision in an item's history.
        Revision,
        /// A conflict entry.
        Conflict,
        /// A pending save.
        PendingSave,
        /// A device.
        Device,
        /// A pairing session.
        Pairing,
        /// A passkey.
        Passkey,
        /// An import plan.
        ImportPlan,
    }
}

wire! {
    /// Why an argument was rejected.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum InvalidReason {
        /// Not in the expected format.
        Malformed,
        /// Empty where a value is required.
        Empty,
        /// Out of the allowed range.
        OutOfRange,
        /// Not allowed for this item or origin.
        NotAllowed,
    }
}

wire! {
    /// Sub-codes of `ServerUntrusted` (`spec/errors.md` §2).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    #[allow(missing_docs, reason = "the names are the spec's sub-codes, documented in spec/errors.md")]
    pub enum UntrustedReason {
        /// `ChainGap`: A chain entry is missing between two known ones.
        ChainGap,
        /// `ChainFork`: Two different chain entries at the same position.
        ChainFork,
        /// `ChainSignature`: A chain entry signature does not verify.
        ChainSignature,
        /// `ChainSigner`: A chain entry is signed by a key not valid at its position.
        ChainSigner,
        /// `GenesisMismatch`: The chain does not start at the pinned genesis.
        GenesisMismatch,
        /// `CommitGap`: A commit is missing between two known ones.
        CommitGap,
        /// `CommitFork`: Two different commits with the same counter.
        CommitFork,
        /// `CommitSignature`: A commit signature does not verify.
        CommitSignature,
        /// `CommitAuthor`: A commit is signed by a device not allowed to write.
        CommitAuthor,
        /// `CommitAfterRevoke`: A commit by a device after its revocation.
        CommitAfterRevoke,
        /// `RecordHashMismatch`: A record does not match the hash in its commit.
        RecordHashMismatch,
        /// `RecordMissing`: A record named by a commit is missing.
        RecordMissing,
        /// `StateRootMismatch`: The state root does not match the records.
        StateRootMismatch,
        /// `Rollback`: The server shows an older state than one already verified.
        Rollback,
        /// `MinSuite`: The data uses a suite below the signed minimum.
        MinSuite,
        /// `ChainCurrentIk`: Signed by an identity key that is not current.
        ChainCurrentIk,
        /// `ChainExcludedDevice`: Signed by a revoked or excluded device.
        ChainExcludedDevice,
        /// `ChainDeviceReused`: A device id is reused in the chain.
        ChainDeviceReused,
        /// `ChainRotationOrder`: Rotation entries are out of order.
        ChainRotationOrder,
        /// `HeadHash`: The head hash does not match the last entry or commit.
        HeadHash,
        /// `SnapshotAuthor`: The head commit of a snapshot fails the author checks.
        SnapshotAuthor,
        /// `CommitRevision`: An op does not raise the revision of an item in
        /// the state (`spec/protocol.md` §6.4 step 6, SCR-03).
        CommitRevision,
        /// `SnapshotUnexpected`: `SnapshotRequired` although this device's
        /// last pull that reached the server head is less than 89 days old,
        /// or a snapshot head equal to the head this device knows
        /// (`spec/protocol.md` §6.7, SCR-03). In the first case every sync
        /// checks again, and it clears by itself once that pull is at least
        /// 89 days old.
        SnapshotUnexpected,
        /// An envelope's hash is not the latest chain entry
        /// (`EnvelopeNotAnchored`, "treat as ServerUntrusted").
        EnvelopeNotAnchored,
        /// `DeviceRemoved`: No fault of the server. This device was removed
        /// from the account and may hold something the others do not have: it
        /// stays readable and can export, without a sync (SCR-20, ADR 0799).
        DeviceRemoved,
    }
}

wire! {
    /// Why the server cannot be reached safely (`07` §2 item 6).
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    #[non_exhaustive]
    pub enum ConnectionProblem {
        /// The host name is not known on this network.
        Dns {
            /// The server host.
            host: String,
        },
        /// No answer within the time limit.
        Timeout {
            /// The server host.
            host: String,
        },
        /// The host answers, but nothing listens on the port.
        Refused {
            /// The server host.
            host: String,
            /// The port.
            port: u16,
        },
        /// The server is probably only reachable from the home network.
        Vpn,
        /// A captive portal wants a sign-in.
        Captive,
        /// The certificate expired.
        TlsExpired {
            /// The server host.
            host: String,
            /// Expiry date, ISO 8601.
            date: String,
        },
        /// The certificate is for another name.
        TlsName {
            /// The server host.
            host: String,
        },
        /// The certificate is not trusted.
        TlsUntrusted {
            /// The server host.
            host: String,
        },
        /// Someone intercepts the TLS connection.
        TlsIntercepted,
        /// The server offers only outdated TLS.
        TlsOutdated,
    }
}

wire! {
    /// A user text from the I-01 Fluent files with its arguments.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UserMessage {
        /// The Fluent message id, e.g. `lock-wrong`.
        pub id: String,
        /// The Fluent arguments by name.
        pub args: Vec<MessageArg>,
    }
}

wire! {
    /// One Fluent argument.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct MessageArg {
        /// The variable name without `$`.
        pub name: String,
        /// The value.
        pub value: ArgValue,
    }
}

wire! {
    /// The value of a Fluent argument.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "type", content = "value"))]
    pub enum ArgValue {
        /// Text, e.g. a host name.
        Text(String),
        /// A number (plural rules apply).
        Number(i64),
    }
}

impl UserMessage {
    pub(crate) fn new(id: &str) -> Self {
        Self {
            id: id.to_owned(),
            args: Vec::new(),
        }
    }

    pub(crate) fn text(mut self, name: &str, value: &str) -> Self {
        self.args.push(MessageArg {
            name: name.to_owned(),
            value: ArgValue::Text(value.to_owned()),
        });
        self
    }

    pub(crate) fn number(mut self, name: &str, value: i64) -> Self {
        self.args.push(MessageArg {
            name: name.to_owned(),
            value: ArgValue::Number(value),
        });
        self
    }
}

impl ClientError {
    /// The user text for this error, if I-01 has one (ADR 0573).
    ///
    /// `None` means the error is a programming mistake or still lacks a
    /// text; the UI then shows its generic error text.
    pub fn message(&self) -> Option<UserMessage> {
        let m = UserMessage::new;
        Some(match self {
            Self::Locked => m("lock-title"),
            Self::WrongPassword { .. } => m("lock-wrong"),
            Self::TooManyAttempts { retry_after_secs } => {
                m("lock-wait").number("seconds", i64::from(*retry_after_secs))
            }
            Self::PinUnavailable => m("lock-pin-off"),
            Self::ConfirmationRequired { confirmations } => {
                return confirmations.first().and_then(|c| c.message.clone());
            }
            Self::WrongPin { .. } => m("lock-wrong"),
            Self::RateLimited { retry_after_secs } => {
                m("lock-wait").number("seconds", i64::from(*retry_after_secs))
            }
            Self::UnknownDevice => m("diag-login-revoked"),
            Self::PasswordTooShort { min } => {
                m("setup-password-too-short").number("min", i64::from(*min))
            }
            Self::ServerUntrusted { reason } => m(untrusted_message(*reason)),
            Self::ServerIdentityMismatch { .. } => m("conn-identity-title"),
            Self::Offline => m("conn-offline-title"),
            Self::Connection { problem } => connection_message(problem),
            Self::Server { code } if code == "Restoring" => m("diag-vault-restoring"),
            Self::Server { .. } => m("conn-server-error-title"),
            Self::SessionExpired => m("diag-login-expired"),
            Self::DeviceRevoked => m("diag-login-revoked"),
            Self::InviteInvalid => m("setup-server-link-unusable"),
            Self::PairingMismatch => m("pair-rejected"),
            Self::PairingAlreadyAnswered => m("pair-taken"),
            Self::DevicesChanged => m("stay-changed"),
            Self::AccountFormatOld => m("account-format-old"),
            Self::GrantRejected => m("diag-grant-rejected"),
            Self::NoAccount
            | Self::AccountExists
            | Self::PlatformKeyUnavailable
            | Self::RepromptRequired
            | Self::NotFound { .. }
            | Self::InvalidInput { .. }
            | Self::InvalidState { .. }
            | Self::TooLarge { .. }
            | Self::KdfTooWeak
            | Self::InviteUsed
            | Self::PairingExpired
            | Self::WrongFilePassword
            | Self::BadCredentials
            | Self::QuotaExceeded
            | Self::AttachmentDamaged
            | Self::Unsupported { .. }
            | Self::Internal { .. } => return None,
        })
    }

    /// A stable code for logs and the CLI's `--json` output; never
    /// contains secrets.
    pub fn code(&self) -> &'static str {
        match self {
            Self::NoAccount => "NoAccount",
            Self::AccountFormatOld => "AccountFormatOld",
            Self::AccountExists => "AccountExists",
            Self::Locked => "Locked",
            Self::WrongPassword { .. } => "WrongPassword",
            Self::WrongPin { .. } => "WrongPin",
            Self::WrongFilePassword => "WrongFilePassword",
            Self::BadCredentials => "BadCredentials",
            Self::RateLimited { .. } => "RateLimited",
            Self::QuotaExceeded => "QuotaExceeded",
            Self::UnknownDevice => "UnknownDevice",
            Self::GrantRejected => "GrantRejected",
            Self::TooManyAttempts { .. } => "TooManyAttempts",
            Self::PinUnavailable => "PinUnavailable",
            Self::PlatformKeyUnavailable => "PlatformKeyUnavailable",
            Self::RepromptRequired => "RepromptRequired",
            Self::NotFound { .. } => "NotFound",
            Self::InvalidInput { .. } => "InvalidInput",
            Self::InvalidState { .. } => "InvalidState",
            Self::ConfirmationRequired { .. } => "ConfirmationRequired",
            Self::TooLarge { .. } => "TooLarge",
            Self::KdfTooWeak => "KdfTooWeak",
            Self::PasswordTooShort { .. } => "PasswordTooShort",
            Self::ServerUntrusted { .. } => "ServerUntrusted",
            Self::ServerIdentityMismatch { .. } => "ServerIdentityMismatch",
            Self::Offline => "Offline",
            Self::Connection { .. } => "Connection",
            Self::Server { .. } => "Server",
            Self::SessionExpired => "SessionExpired",
            Self::AttachmentDamaged => "AttachmentDamaged",
            Self::DeviceRevoked => "DeviceRevoked",
            Self::InviteInvalid => "InviteInvalid",
            Self::InviteUsed => "InviteUsed",
            Self::PairingMismatch => "PairingMismatch",
            Self::PairingExpired => "PairingExpired",
            Self::PairingAlreadyAnswered => "PairingAlreadyAnswered",
            Self::DevicesChanged => "DevicesChanged",
            Self::Unsupported { .. } => "Unsupported",
            Self::Internal { .. } => "Internal",
        }
    }

    /// Shorthand for [`ClientError::NotFound`].
    pub fn not_found(what: NotFoundKind) -> Self {
        Self::NotFound { what }
    }

    /// Shorthand for [`ClientError::InvalidInput`].
    pub fn invalid(argument: &str, reason: InvalidReason) -> Self {
        Self::InvalidInput {
            argument: argument.to_owned(),
            reason,
        }
    }
}

fn untrusted_message(reason: UntrustedReason) -> &'static str {
    use UntrustedReason as R;
    match reason {
        R::ChainFork
        | R::CommitFork
        | R::Rollback
        | R::GenesisMismatch
        | R::HeadHash
        | R::CommitRevision
        | R::SnapshotUnexpected => "conn-rollback-body",
        R::DeviceRemoved => "removed-body",
        R::ChainSignature | R::CommitSignature | R::ChainSigner | R::CommitAuthor => {
            "conn-signature-body"
        }
        _ => "status-untrusted",
    }
}

fn connection_message(problem: &ConnectionProblem) -> UserMessage {
    use ConnectionProblem as P;
    let m = UserMessage::new;
    match problem {
        P::Dns { host } => m("conn-dns-body").text("host", host),
        P::Timeout { host } => m("conn-timeout-body").text("host", host),
        P::Refused { host, port } => m("conn-refused-body")
            .text("host", host)
            .number("port", i64::from(*port)),
        P::Vpn => m("conn-vpn-body"),
        P::Captive => m("conn-captive-body"),
        P::TlsExpired { host, date } => m("conn-tls-expired-body")
            .text("host", host)
            .text("date", date),
        P::TlsName { host } => m("conn-tls-name-body").text("host", host),
        P::TlsUntrusted { host } => m("conn-tls-untrusted-body").text("host", host),
        P::TlsIntercepted => m("conn-tls-intercepted-body"),
        P::TlsOutdated => m("conn-tls-old-body"),
    }
}

impl fmt::Display for ClientError {
    /// A developer-facing description (English, no secrets). Users see the
    /// text of [`ClientError::message`] instead.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotFound { what } => write!(f, "NotFound: {what:?}"),
            Self::InvalidInput { argument, reason } => {
                write!(f, "InvalidInput: {argument} ({reason:?})")
            }
            Self::InvalidState { reason } => write!(f, "InvalidState: {reason}"),
            Self::ServerUntrusted { reason } => write!(f, "ServerUntrusted: {reason:?}"),
            Self::Server { code } => write!(f, "Server: {code}"),
            Self::Unsupported { feature } => write!(f, "Unsupported: {feature}"),
            Self::Internal { detail } => write!(f, "Internal: {detail}"),
            other => f.write_str(other.code()),
        }
    }
}

impl core::error::Error for ClientError {}
