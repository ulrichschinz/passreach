// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! PassReach importers. Implemented: Bitwarden JSON (unencrypted and
//! password-protected export, ADR 0684) and the encrypted PassReach export
//! PRX1 (ADR 0685, SCR-09), CSV (Bitwarden CSV, Chrome/Edge and Firefox
//! password CSV, generic CSV with a column mapping) and the KeePass 2.x XML
//! export. Every importer yields [`Records`]: the entries as export items
//! ([`passreach::ExportItem`]) plus a note for everything that is not taken
//! over; [`body`] turns them into vault items and back. KeePass KDBX, CXF and 1Password 1PUX arrive with their work
//! packages.

#![forbid(unsafe_code)]

pub mod bitwarden;
mod bitwarden_items;
pub mod body;
pub mod csv;
pub mod keepass;
mod otp;
pub mod passreach;
mod record;

pub use record::{Entry, Note, Records};

use zeroize::Zeroizing;

/// One field of an item of the CSV and KeePass importers. Secret values (passwords, card numbers,
/// hidden custom fields, TOTP seeds) are marked so the caller seals them like
/// every other secret field and never logs them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedField {
    /// Field name as in the source (`username`, `password`, `uri`, `totp`,
    /// `card.number`, custom field names, ...).
    pub name: String,
    /// Field value. Wiped on drop.
    pub value: Zeroizing<String>,
    /// True if the source marks the value as secret.
    pub secret: bool,
    /// What the field is. Set only by the built-in mapping; user-named custom
    /// fields are always [`FieldRole::Custom`], whatever their name, so a
    /// custom field called `uri` or `password` never becomes one.
    pub role: FieldRole,
    /// Source URI match rule for [`FieldRole::Uri`] (Bitwarden: 0 domain,
    /// 1 host, 2 starts-with, 3 exact, 4 regex, 5 never; `None` = default).
    pub uri_match: Option<u64>,
}

/// Role of an imported field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FieldRole {
    /// Login user name.
    Username,
    /// Login password.
    Password,
    /// TOTP seed or otpauth URI.
    Totp,
    /// A website URI (autofill origin).
    Uri,
    /// A user-defined custom field.
    Custom,
}

/// Kind of an imported item, mapped onto the PassReach templates.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportedKind {
    /// Login (template `login`).
    Login,
    /// Secure note (template `note`).
    Note,
}

/// One item read from a foreign export, before it is sealed into a vault.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImportedItem {
    /// Item kind.
    pub kind: ImportedKind,
    /// Display title.
    pub title: String,
    /// Fields in source order.
    pub fields: Vec<ImportedField>,
    /// Free-text notes (secret: notes often carry recovery codes).
    pub notes: Option<Zeroizing<String>>,
    /// Tags: the source folder name.
    pub tags: Vec<String>,
    /// Marked as favourite in the source.
    pub favorite: bool,
    /// The source asks for the master password again before showing it.
    pub reprompt: bool,
}

/// What an import did not take over, one line per finding. Never contains a
/// secret value, only item titles and field or type names.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ImportReport {
    /// Items imported.
    pub imported: usize,
    /// Human-readable lines about everything skipped or changed.
    pub skipped: Vec<String>,
}

/// Result of an import: the items plus the report.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Import {
    /// The items.
    pub items: Vec<ImportedItem>,
    /// The report.
    pub report: ImportReport,
}

/// Import errors. Fail closed: a wrong password, a bad MAC or a malformed
/// file yields an error and no partial result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    /// The file is not valid JSON or not an export of the expected kind.
    Format(String),
    /// The export is password-protected and no password was given.
    PasswordRequired,
    /// Wrong password or tampered file (MAC check failed).
    WrongPasswordOrTampered,
    /// The export is encrypted with the account key (not a password export);
    /// it cannot be read outside Bitwarden.
    AccountKeyEncrypted,
    /// KDF parameters out of the accepted range.
    KdfParams(String),
}

impl core::fmt::Display for ImportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Format(m) => write!(f, "not a readable export: {m}"),
            Self::PasswordRequired => f.write_str("the export is password-protected; a password is required"),
            Self::WrongPasswordOrTampered => f.write_str("wrong password or damaged file"),
            Self::AccountKeyEncrypted => f.write_str(
                "the export is encrypted with the Bitwarden account key; export again as \"password protected\" or unencrypted",
            ),
            Self::KdfParams(m) => write!(f, "KDF parameters rejected: {m}"),
        }
    }
}

impl std::error::Error for ImportError {}
