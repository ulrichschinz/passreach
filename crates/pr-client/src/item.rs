// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Items as the UI sees them (`spec/protocol.md` §7.1, `07` §5).
//!
//! An item is a template id plus `fields[]`. Sensitive values never appear
//! in these types: they are [`SecretHandle`]s that
//! [`crate::Vault::reveal`] turns into a value on explicit request
//! (ADR 0572).

use crate::{AttachmentId, ConflictId, DeviceId, FieldId, ItemId, SecretString};

/// The kind of a field (`spec/protocol.md` §7.1). Unknown kinds are kept
/// and shown as text, or hidden if the field is sensitive.
///
/// On the wire (WASM) a kind is its protocol name, e.g. `"password"`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(
    feature = "wasm",
    derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
    serde(from = "String", into = "String"),
    tsify(type = "string")
)]
pub enum FieldKind {
    /// Protocol kind `text`.
    Text,
    /// Protocol kind `secret`.
    Secret,
    /// Protocol kind `username`.
    Username,
    /// Protocol kind `password`.
    Password,
    /// Protocol kind `totp`.
    Totp,
    /// Protocol kind `url`.
    Url,
    /// Protocol kind `email`.
    Email,
    /// Protocol kind `phone`.
    Phone,
    /// Protocol kind `date`.
    Date,
    /// Protocol kind `month_year`.
    MonthYear,
    /// Protocol kind `boolean`.
    Boolean,
    /// Protocol kind `multiline`.
    Multiline,
    /// Protocol kind `card_number`.
    CardNumber,
    /// Protocol kind `cvv`.
    Cvv,
    /// Protocol kind `iban`.
    Iban,
    /// Protocol kind `ssh_private`.
    SshPrivate,
    /// Protocol kind `ssh_public`.
    SshPublic,
    /// Protocol kind `pin`.
    Pin,
    /// The value is the `field_id` of another field of the same item.
    Linked,
    /// A kind this client does not know; preserved unchanged.
    Unknown(String),
}

impl FieldKind {
    /// Every known kind, in protocol order.
    pub const KNOWN: [FieldKind; 19] = [
        Self::Text,
        Self::Secret,
        Self::Username,
        Self::Password,
        Self::Totp,
        Self::Url,
        Self::Email,
        Self::Phone,
        Self::Date,
        Self::MonthYear,
        Self::Boolean,
        Self::Multiline,
        Self::CardNumber,
        Self::Cvv,
        Self::Iban,
        Self::SshPrivate,
        Self::SshPublic,
        Self::Pin,
        Self::Linked,
    ];

    /// The protocol name.
    pub fn name(&self) -> &str {
        match self {
            Self::Text => "text",
            Self::Secret => "secret",
            Self::Username => "username",
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Url => "url",
            Self::Email => "email",
            Self::Phone => "phone",
            Self::Date => "date",
            Self::MonthYear => "month_year",
            Self::Boolean => "boolean",
            Self::Multiline => "multiline",
            Self::CardNumber => "card_number",
            Self::Cvv => "cvv",
            Self::Iban => "iban",
            Self::SshPrivate => "ssh_private",
            Self::SshPublic => "ssh_public",
            Self::Pin => "pin",
            Self::Linked => "linked",
            Self::Unknown(name) => name,
        }
    }

    /// The kind with this protocol name; unknown names give
    /// [`FieldKind::Unknown`].
    pub fn from_name(name: &str) -> Self {
        Self::KNOWN
            .iter()
            .find(|k| k.name() == name)
            .cloned()
            .unwrap_or_else(|| Self::Unknown(name.to_owned()))
    }

    /// Whether new fields of this kind are sensitive by default.
    pub fn sensitive_by_default(&self) -> bool {
        matches!(
            self,
            Self::Secret
                | Self::Password
                | Self::Totp
                | Self::CardNumber
                | Self::Cvv
                | Self::Iban
                | Self::SshPrivate
                | Self::Pin
        )
    }
}

impl From<String> for FieldKind {
    fn from(value: String) -> Self {
        Self::from_name(&value)
    }
}

impl From<FieldKind> for String {
    fn from(value: FieldKind) -> Self {
        value.name().to_owned()
    }
}

wire! {
    /// How an item URI is matched against a page (`spec/protocol.md` §13).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum MatchMode {
        /// Same host (ignoring a leading `www.`), scheme and port. Default.
        #[default]
        Host,
        /// Same registrable domain.
        Domain,
        /// Exactly this origin.
        Exact,
        /// The page address starts with the URI.
        Prefix,
        /// A regular expression over the page address.
        Regex,
        /// Never matches (the URI is only kept for "open").
        Never,
    }
}

wire! {
    /// Which secret value a [`SecretHandle`] points to.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum SecretTarget {
        /// The value of a field.
        Field {
            /// The field.
            field_id: FieldId,
        },
        /// An entry of the password history (0 = newest).
        PasswordHistory {
            /// Position, newest first.
            index: u32,
        },
        /// The other value of a conflict entry.
        Conflict {
            /// The conflict.
            conflict_id: ConflictId,
        },
    }
}

wire! {
    /// A reference to a sensitive value. It contains no secret; pass it to
    /// [`crate::Vault::reveal`] when the user asks to see or copy the value.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct SecretHandle {
        /// The item.
        pub item_id: ItemId,
        /// The value within the item.
        pub target: SecretTarget,
    }
}

wire! {
    /// A field value as the UI receives it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum FieldValue {
        /// A non-sensitive value, shown as is. Booleans are `"true"` or
        /// `"false"`, dates ISO 8601 (`YYYY-MM-DD`, `YYYY-MM`).
        Plain {
            /// The value.
            value: String,
        },
        /// A sensitive value: reveal it explicitly.
        Hidden {
            /// The handle.
            handle: SecretHandle,
        },
        /// A `linked` field.
        Linked {
            /// The target field.
            target: Option<FieldId>,
            /// `true` if the target does not exist in the item (shown as a
            /// broken link, the value is preserved).
            broken: bool,
        },
    }
}

wire! {
    /// One field of an item.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FieldView {
        /// The field id.
        pub field_id: FieldId,
        /// The kind.
        pub kind: FieldKind,
        /// The user's label.
        pub label: String,
        /// The section heading, if any.
        pub section: Option<String>,
        /// Whether the value is sensitive.
        pub sensitive: bool,
        /// The value or its handle.
        pub value: FieldValue,
    }
}

wire! {
    /// An address of an item.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct UriView {
        /// The URI as stored.
        pub uri: String,
        /// The match mode.
        pub match_mode: MatchMode,
    }
}

wire! {
    /// A verified Android app of an item (wave B).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AppLink {
        /// The package name.
        pub package: String,
        /// SHA-256 of the signing certificate, hex.
        pub cert_sha256: String,
        /// `true` if verified via Digital Asset Links, `false` if by the user.
        pub verified_by_assetlinks: bool,
    }
}

wire! {
    /// The user's own sign for an item instead of the computed sigil
    /// (`sigil_override`, `spec/protocol.md` §7.1 key 16, `09` §5): one or
    /// two letters or a symbol name on a tile colour.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct SigilOverride {
        /// One or two letters, or the name of a symbol of the symbol set
        /// (1–16 bytes).
        pub text: String,
        /// The tile colour index (`09` §2.3, 0–11).
        pub color: u8,
    }
}

impl SigilOverride {
    /// Number of tile colours (`09` §2.3).
    pub const COLORS: u8 = 12;

    /// Whether the override can be stored (`spec/cddl/30-item.cddl`).
    pub fn is_valid(&self) -> bool {
        (1..=16).contains(&self.text.len())
            && !self.text.chars().any(char::is_control)
            && self.color < Self::COLORS
    }
}

wire! {
    /// What the sigil of an item is computed from (`09` §5).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct SigilRef {
        /// The sigil kind.
        pub kind: SigilKind,
        /// The key: registrable domain, package name, or item id in hex.
        pub key: String,
        /// The user's own sign; if set, the UI shows it instead of the
        /// computed sigil.
        pub custom: Option<SigilOverride>,
    }
}

wire! {
    /// The kinds of sigil (`pr-sigil`, ADR 0400).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum SigilKind {
        /// A website's registrable domain.
        Web,
        /// An app package name.
        App,
        /// An item without an address (key: item id hex).
        Item,
        /// The PassReach logo.
        Brand,
    }
}

wire! {
    /// The display fields of an item, for lists. Contains nothing sensitive.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ItemSummary {
        /// The item id.
        pub id: ItemId,
        /// The template id, e.g. `login`.
        pub template: String,
        /// The name.
        pub name: String,
        /// A second line: user name, card brand with last four digits, …
        pub subtitle: Option<String>,
        /// The host of the first address, if any.
        pub host: Option<String>,
        /// What its sigil is computed from.
        pub sigil: SigilRef,
        /// Tags (with `/` hierarchy).
        pub tags: Vec<String>,
        /// Favourite.
        pub favorite: bool,
        /// In the archive.
        pub archived: bool,
        /// Time it was moved to the trash, if it is there.
        pub trashed_at: Option<u64>,
        /// Asks for confirmation before secrets are shown or filled.
        pub reprompt: bool,
        /// Has a TOTP field.
        pub has_totp: bool,
        /// Has at least one passkey.
        pub has_passkey: bool,
        /// Has unresolved conflicts.
        pub has_conflict: bool,
        /// Has local changes the server has not accepted yet.
        pub pending: bool,
        /// Item state `Damaged` (`spec/errors.md` §2): the latest record of
        /// the item, from a validly signed commit, does not open or is not a
        /// valid `ItemBody`. The value is the device that wrote the damaged
        /// record; the UI shows "damaged (by device X)" and the previous
        /// revision stays usable.
        pub damaged_by: Option<DeviceId>,
        /// Last modification, seconds since 1970.
        pub modified_at: u64,
        /// Last fill or copy, seconds since 1970.
        pub last_used_at: Option<u64>,
    }
}

wire! {
    /// An entry of the password history; the old password is a handle.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasswordHistoryView {
        /// The old password.
        pub handle: SecretHandle,
        /// When it was replaced.
        pub replaced_at: u64,
    }
}

wire! {
    /// An attachment (content via [`crate::Vault::attachment`]).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct AttachmentView {
        /// The attachment id.
        pub id: AttachmentId,
        /// The file name.
        pub name: String,
        /// Size in bytes.
        pub size: u64,
    }
}

wire! {
    /// A stored passkey (`spec/protocol.md` §7.1, provisional until C-11).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct PasskeyView {
        /// The credential id, base64url without padding.
        pub credential_id: String,
        /// The relying party id.
        pub rp_id: String,
        /// The user name shown by the relying party.
        pub user_name: String,
        /// When it was created.
        pub created_at: u64,
    }
}

wire! {
    /// What a conflict entry refers to.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum ConflictRef {
        /// A top-level key such as `name` or `notes`.
        Key {
            /// The key name.
            key: String,
        },
        /// A field.
        Field {
            /// The field.
            field_id: FieldId,
        },
    }
}

wire! {
    /// A value kept because two devices changed the same thing
    /// (`spec/protocol.md` §7.2).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ConflictView {
        /// The conflict id.
        pub id: ConflictId,
        /// What it refers to.
        pub target: ConflictRef,
        /// A readable label of the target (field label or key name).
        pub label: String,
        /// The other value (the one that did not win).
        pub other: FieldValue,
        /// The device that wrote the other value.
        pub device_id: DeviceId,
        /// The name of that device, if known.
        pub device_name: Option<String>,
        /// When the other value was written.
        pub time: u64,
    }
}

wire! {
    /// The full item. Sensitive values are handles.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct ItemView {
        /// The list fields.
        pub summary: ItemSummary,
        /// Local revision number; pass it as `base_revision` when updating.
        pub revision: u64,
        /// The fields in display order.
        pub fields: Vec<FieldView>,
        /// The addresses.
        pub uris: Vec<UriView>,
        /// Verified apps.
        pub app_links: Vec<AppLink>,
        /// Notes (not sensitive; secrets belong in fields).
        pub notes: String,
        /// Password history, newest first (at most 20).
        pub password_history: Vec<PasswordHistoryView>,
        /// Attachments.
        pub attachments: Vec<AttachmentView>,
        /// Passkeys.
        pub passkeys: Vec<PasskeyView>,
        /// Unresolved conflicts.
        pub conflicts: Vec<ConflictView>,
        /// The user's own sign instead of the computed sigil.
        pub sigil_override: Option<SigilOverride>,
        /// Creation time.
        pub created_at: u64,
    }
}

/// The value of a field in a draft.
#[derive(Clone, Debug)]
#[cfg_attr(
    feature = "wasm",
    derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
    serde(tag = "kind", content = "value", rename_all = "camelCase")
)]
pub enum FieldInput {
    /// Keep the stored value of this field unchanged (the UI need not
    /// reveal a secret to edit the rest of the item).
    Keep,
    /// Set this value.
    Set(SecretString),
}

wire! {
    /// A field in a draft.
    #[derive(Clone, Debug)]
    pub struct FieldDraft {
        /// The existing field id, or `None` for a new field.
        pub field_id: Option<FieldId>,
        /// The kind.
        pub kind: FieldKind,
        /// The label.
        pub label: String,
        /// The section heading.
        pub section: Option<String>,
        /// Whether the value is sensitive.
        pub sensitive: bool,
        /// The value.
        pub value: FieldInput,
    }
}

impl FieldDraft {
    /// A new field with a value, sensitive by the kind's default.
    pub fn new(kind: FieldKind, label: &str, value: &str) -> Self {
        Self {
            field_id: None,
            sensitive: kind.sensitive_by_default(),
            kind,
            label: label.to_owned(),
            section: None,
            value: FieldInput::Set(SecretString::from(value)),
        }
    }
}

wire! {
    /// A new or changed item. Fields not listed in an update are deleted.
    #[derive(Clone, Debug, Default)]
    pub struct ItemDraft {
        /// The template id; see [`crate::Templates::list`].
        pub template: String,
        /// The name (required, not empty).
        pub name: String,
        /// The fields in display order.
        pub fields: Vec<FieldDraft>,
        /// The addresses.
        pub uris: Vec<UriView>,
        /// Tags.
        pub tags: Vec<String>,
        /// Notes.
        pub notes: String,
        /// Favourite.
        pub favorite: bool,
        /// Ask for confirmation before secrets are shown or filled.
        pub reprompt: bool,
        /// The user's own sign instead of the computed sigil.
        pub sigil_override: Option<SigilOverride>,
    }
}

wire! {
    /// The views of the list (`09` §6.3).
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum ListView {
        /// Everything except archive and trash.
        #[default]
        All,
        /// Favourites.
        Favorites,
        /// Items with a TOTP field ("Codes").
        Codes,
        /// Items with a passkey.
        Passkeys,
        /// Cards.
        Cards,
        /// Notes.
        Notes,
        /// The archive.
        Archive,
        /// The trash.
        Trash,
    }
}

wire! {
    /// Sort order of a list.
    #[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
    pub enum SortOrder {
        /// By name, case-insensitive.
        #[default]
        Name,
        /// Most recently used first.
        LastUsed,
        /// Most recently modified first.
        Modified,
    }
}

wire! {
    /// A list query.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct ListFilter {
        /// The view.
        pub view: ListView,
        /// Only items with this tag or a tag below it (`work` matches
        /// `work/dev`).
        pub tag: Option<String>,
        /// Only items of this template.
        pub template: Option<String>,
        /// The order.
        pub sort: SortOrder,
    }
}

wire! {
    /// A tag with the number of items carrying it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct TagCount {
        /// The tag.
        pub tag: String,
        /// Items (outside the trash) carrying it.
        pub count: u32,
    }
}

wire! {
    /// One revision of an item in its local history (`08` §4.5).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Revision {
        /// The revision number.
        pub revision: u64,
        /// When it was written.
        pub modified_at: u64,
        /// The device that wrote it.
        pub device_id: DeviceId,
        /// The name of that device, if known.
        pub device_name: Option<String>,
        /// What changed against the previous revision (key names or field
        /// labels).
        pub changes: Vec<String>,
        /// Whether this is the current revision.
        pub current: bool,
    }
}
