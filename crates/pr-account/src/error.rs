// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Typed errors (ADR 0660). No variant carries secret or attacker-chosen
//! bytes; chain errors carry the rule and the `seq` of the entry that broke
//! it.

use core::fmt;

use pr_format::{DecodeError, EncodeError, Rule};

/// Which account-chain rule an entry broke (`spec/protocol.md` §5.3–§5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ChainRule {
    /// A signature is not by the key its entry type requires
    /// (`chain-signature`).
    Signature,
    /// `device_add_recovery` or the old-IK signature of `identity_rotate`
    /// is not by the current `IK_sig` (`chain-current-ik`).
    CurrentIk,
    /// The signer is unknown, revoked or excluded by a `rotation_begin`
    /// (`chain-signer-valid`).
    SignerValid,
    /// A device id is added a second time (`chain-device-unique`).
    DeviceUnique,
    /// `device_revoke` names an unknown or inactive device
    /// (`chain-revoke-target`).
    RevokeTarget,
    /// `device_rename` names another device than its signer
    /// (`chain-rename-self`, SCR-10).
    RenameSelf,
    /// `prev_hash` does not match the previous entry of the same page
    /// (`chain-page-linked`).
    PageLinked,
    /// An entry is missing: `seq` jumps (`chain-page-linked`).
    Gap,
    /// The entries contradict the verified history: a different entry at a
    /// known `seq`, or a first new entry that does not link to the
    /// remembered head (`chain-page-linked`).
    Fork,
    /// An entry belongs to another account (`chain-page-linked`).
    AccountMismatch,
    /// The head hash is not `H(embedded bytes)` of the last entry
    /// (`chain-head-hash`).
    HeadHash,
    /// Rotation order, epochs or remaining devices (`chain-rotation-order`).
    RotationOrder,
    /// The first entry is not a genesis entry.
    NotGenesis,
    /// The genesis hash differs from the pinned one (kit, pairing link,
    /// account creation).
    GenesisMismatch,
    /// The server's head is older than a head this device must not go
    /// below (remembered, or received in pairing), and not a server that is
    /// merely behind (`spec/protocol.md` §5.5).
    Rollback,
    /// `security_state.min_suite` is above the suite this client implements.
    MinSuite,
    /// More than 10 000 entries.
    TooLong,
}

impl ChainRule {
    /// The spec rule id (`spec/tools/validate.py`) this rule belongs to, if
    /// it is one of them.
    #[must_use]
    pub const fn spec_rule(self) -> Option<&'static str> {
        Some(match self {
            Self::Signature => "chain-signature",
            Self::CurrentIk => "chain-current-ik",
            Self::SignerValid => "chain-signer-valid",
            Self::DeviceUnique => "chain-device-unique",
            Self::RevokeTarget => "chain-revoke-target",
            Self::RenameSelf => "chain-rename-self",
            Self::PageLinked | Self::Gap | Self::Fork | Self::AccountMismatch => {
                "chain-page-linked"
            }
            Self::HeadHash => "chain-head-hash",
            Self::RotationOrder => "chain-rotation-order",
            Self::NotGenesis
            | Self::GenesisMismatch
            | Self::Rollback
            | Self::MinSuite
            | Self::TooLong => return None,
        })
    }
}

/// A chain entry that does not verify.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainError {
    /// The broken rule.
    pub rule: ChainRule,
    /// `seq` of the entry that broke it (for head checks: the head's `seq`).
    pub seq: u64,
}

impl ChainError {
    pub(crate) const fn new(rule: ChainRule, seq: u64) -> Self {
        Self { rule, seq }
    }
}

/// Why a rotation grant was not accepted (`spec/protocol.md` §8.2). The
/// grant is discarded and the event is shown; nothing else changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum GrantError {
    /// The grant's epoch is not that of the latest `identity_rotate` of the
    /// verified chain, or there is none.
    NotLatestEpoch,
    /// The epoch is not higher than this device's account epoch (replay).
    NotNewer,
    /// This device is not active in the verified chain.
    DeviceNotActive,
    /// The grant does not open with this device's `DK_kem`, or its content
    /// is not a `RekeyGrant` of this account and epoch.
    Open,
    /// The key envelope is not the one the `identity_rotate` entry anchors.
    KeyEnvelopeNotAnchored,
    /// The URK of the grant does not open the anchored key envelope.
    UrkMismatch,
    /// The ASK of the grant differs from the ASK inside the key envelope.
    AskMismatch,
    /// The vault root of the grant's URK is not the one `identity_rotate`
    /// commits to (SCR-22).
    VaultRoot,
}

/// Why a rotation cannot be prepared (`spec/protocol.md` §5.3 rule 5, §8.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RotationError {
    /// No rotation is open, or its `identity_rotate` is missing.
    NotOpen,
    /// The signer is not in `remaining`.
    SignerNotRemaining,
    /// A device in `remaining` is unknown or not active.
    DeviceNotActive,
    /// `remaining` is empty or longer than 64.
    RemainingSize,
    /// The new ASK equals the old one (never by chance; a broken generator).
    SameAsk,
    /// The account epoch cannot grow any more.
    EpochOverflow,
}

/// Malformed Account Secret Key text (`spec/protocol.md` §9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TextError {
    /// Wrong number of characters or groups.
    Length,
    /// A character outside the upper-case Base32 alphabet (or the group
    /// separator in the wrong place).
    Character,
    /// The unused trailing bits are not zero (not canonical).
    NonCanonical,
    /// The 4 check bits do not match.
    Checksum,
}

/// Malformed kit link (`spec/protocol.md` §9.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkError {
    /// Not `passreach:kit?`.
    Scheme,
    /// Parameters missing, extra, out of order or without a value.
    Parameters,
    /// A server URL is not `https://host[:port]`, not canonically
    /// percent-encoded, or there are not 1–8 of them.
    ServerUrl,
    /// A Base32 parameter is malformed.
    Value(TextError),
}

/// Every error of this crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AccountError {
    /// Bytes that are not a valid encoding (from `pr-format`).
    Decode(DecodeError),
    /// A value that cannot be encoded (from `pr-format`).
    Encode(EncodeError),
    /// A chain entry or head that does not verify. The account goes into
    /// `ServerUntrusted` (`spec/errors.md`).
    Chain(ChainError),
    /// A rule of a request or response body that needs a hash
    /// (`create-account-genesis`, `envelope-update-entry`,
    /// `recovery-update-entry`, `rekey-entry`, `rekey-atomic`,
    /// `restore-envelope`, ADR 0521).
    Rule(Rule),
    /// The envelope is not the one the latest chain entry anchors (also a
    /// KDF downgrade by the server; `spec/protocol.md` §4.2).
    EnvelopeNotAnchored,
    /// KDF parameters below the client's floor (m ≥ 64 MiB, t ≥ 3, p = 1).
    WeakKdf,
    /// An envelope, grant or link of another account.
    AccountMismatch,
    /// Wrong password, wrong ASK, wrong recovery code, or a tampered
    /// envelope; the cases are not told apart.
    Decrypt,
    /// A password KDF output derived elsewhere was made for another salt
    /// or other parameters than the envelope needs.
    KdfMismatch,
    /// The vault root of the URK is not the one the chain commits to
    /// (SCR-22).
    VaultRoot,
    /// The recovery envelope is not valid at the chain head (no
    /// `recovery_set` after the latest `identity_rotate`, revoked, or
    /// another envelope; `spec/protocol.md` §4.4).
    RecoveryNotValid,
    /// A rotation grant was not accepted.
    Grant(GrantError),
    /// A rotation cannot be prepared or ended.
    Rotation(RotationError),
    /// The signing device is not active at the chain head, or unknown.
    DeviceNotActive,
    /// The target device of a revocation is not active.
    RevokeTarget,
    /// Account Secret Key text.
    Text(TextError),
    /// Kit link.
    Link(LinkError),
    /// The CSPRNG failed, or a key could not be loaded.
    Crypto(pr_crypto::Error),
}

impl AccountError {
    /// The spec rule id this error reports, if any (for the spec vectors,
    /// `tools/vectors/README.md`).
    #[must_use]
    pub const fn rule_id(&self) -> Option<&'static str> {
        match self {
            Self::Chain(c) => c.rule.spec_rule(),
            Self::Rule(r) => Some(r.id()),
            Self::Decode(DecodeError::Rule(r)) => Some(r.id()),
            _ => None,
        }
    }

    /// Whether the error means the server (or a page it delivered) cannot
    /// be trusted: a chain that does not verify, a broken body rule, or an
    /// envelope that the chain does not anchor (`ServerUntrusted`).
    #[must_use]
    pub const fn server_untrusted(&self) -> bool {
        matches!(
            self,
            Self::Chain(_) | Self::Rule(_) | Self::EnvelopeNotAnchored | Self::RecoveryNotValid
        )
    }
}

impl From<ChainError> for AccountError {
    fn from(e: ChainError) -> Self {
        Self::Chain(e)
    }
}

impl From<DecodeError> for AccountError {
    fn from(e: DecodeError) -> Self {
        Self::Decode(e)
    }
}

impl From<EncodeError> for AccountError {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}

impl From<GrantError> for AccountError {
    fn from(e: GrantError) -> Self {
        Self::Grant(e)
    }
}

impl From<RotationError> for AccountError {
    fn from(e: RotationError) -> Self {
        Self::Rotation(e)
    }
}

impl From<TextError> for AccountError {
    fn from(e: TextError) -> Self {
        Self::Text(e)
    }
}

impl From<LinkError> for AccountError {
    fn from(e: LinkError) -> Self {
        Self::Link(e)
    }
}

/// `Decrypt` from `pr-crypto` is the one opening error; everything else
/// (RNG, invalid key, input limits) keeps its kind.
impl From<pr_crypto::Error> for AccountError {
    fn from(e: pr_crypto::Error) -> Self {
        match e {
            pr_crypto::Error::Decrypt => Self::Decrypt,
            pr_crypto::Error::KdfParams => Self::WeakKdf,
            other => Self::Crypto(other),
        }
    }
}

impl fmt::Display for ChainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "account chain entry {} breaks {:?}", self.seq, self.rule)?;
        if let Some(id) = self.rule.spec_rule() {
            write!(f, " ({id})")?;
        }
        Ok(())
    }
}

impl fmt::Display for AccountError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Decode(e) => write!(f, "decode: {e}"),
            Self::Encode(e) => write!(f, "encode: {e}"),
            Self::Chain(e) => e.fmt(f),
            Self::Rule(r) => write!(f, "rule {} broken", r.id()),
            Self::EnvelopeNotAnchored => {
                f.write_str("envelope is not anchored in the account chain")
            }
            Self::WeakKdf => f.write_str("KDF parameters below the client's floor"),
            Self::AccountMismatch => f.write_str("belongs to another account"),
            Self::Decrypt => f.write_str("cannot open (wrong secret or tampered)"),
            Self::KdfMismatch => f.write_str("password KDF output for another salt or parameters"),
            Self::VaultRoot => f.write_str("vault root differs from the one in the account chain"),
            Self::RecoveryNotValid => {
                f.write_str("recovery envelope is not valid at the chain head")
            }
            Self::Grant(g) => write!(f, "rotation grant refused: {g:?}"),
            Self::Rotation(r) => write!(f, "rotation: {r:?}"),
            Self::DeviceNotActive => f.write_str("device is not active in the account chain"),
            Self::RevokeTarget => f.write_str("device to revoke is not active"),
            Self::Text(t) => write!(f, "account secret key text: {t:?}"),
            Self::Link(l) => write!(f, "kit link: {l:?}"),
            Self::Crypto(e) => write!(f, "crypto: {e}"),
        }
    }
}

impl core::error::Error for ChainError {}
impl core::error::Error for AccountError {}
