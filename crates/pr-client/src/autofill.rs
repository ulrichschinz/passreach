// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Types of matching and filling (`08` §6, `spec/protocol.md` §13,
//! `04` §6.2, SCR-02).

use crate::{
    ClientError, ConfirmationToken, FieldKind, InvalidReason, ItemId, ItemSummary, SecretString,
    UserMessage,
};

// --- Origins and sites ----------------------------------------------------------

/// A web origin as the browser reports it for a frame: `http` or `https`,
/// a host in A-label form (lower case, no trailing dot) and a port (`None`
/// for the scheme's default port).
///
/// Every value is valid by construction: [`Origin::parse`], [`Origin::new`]
/// and the WASM deserializer reject other schemes (opaque `null`, `data:`,
/// `file:`, extension pages, `04` §6.2 rule 3), empty or malformed hosts
/// and port 0, and they normalise the default port to `None`.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(
    feature = "wasm",
    derive(serde::Serialize, serde::Deserialize, tsify::Tsify),
    serde(rename_all = "camelCase", try_from = "OriginParts")
)]
pub struct Origin {
    /// `http` or `https`.
    scheme: String,
    /// The host, lower case, A-label form.
    host: String,
    /// The port, `None` for the scheme's default port.
    port: Option<u16>,
}

/// The unchecked parts of an origin as they arrive from JavaScript.
#[cfg(feature = "wasm")]
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct OriginParts {
    scheme: String,
    host: String,
    port: Option<u16>,
}

#[cfg(feature = "wasm")]
impl TryFrom<OriginParts> for Origin {
    type Error = ClientError;

    fn try_from(p: OriginParts) -> Result<Self, ClientError> {
        Origin::new(&p.scheme, &p.host, p.port)
    }
}

/// The host in canonical form, or `None` if it is not acceptable.
///
/// Names are A-labels of lower-case letters, digits, `-` and `_`. A host
/// whose last label is numeric (`127.1`, `0x7f.1`, `2130706433`) must be a
/// dotted-quad IPv4 address in canonical form, as browsers deliver it; other
/// numeric forms are refused, so they can never pass as host names and
/// bypass the "IP addresses only exact" rule (`08` §6). An IPv6 address in
/// brackets is parsed and written in canonical form (RFC 5952).
fn canonical_host(host: &str) -> Option<String> {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        let addr: core::net::Ipv6Addr = inner.parse().ok()?;
        return Some(format!("[{addr}]"));
    }
    let labels_ok = !host.is_empty()
        && host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        });
    if !labels_ok {
        return None;
    }
    let last = host.rsplit('.').next().unwrap_or_default();
    let numeric = last.bytes().all(|b| b.is_ascii_digit()) || last.starts_with("0x");
    if numeric {
        // The WHATWG URL parser reads such a host as IPv4; accept only the
        // canonical dotted quad.
        let addr: core::net::Ipv4Addr = host.parse().ok()?;
        return (addr.to_string() == host).then(|| host.to_owned());
    }
    Some(host.to_owned())
}

impl Origin {
    /// A checked origin from its parts. The scheme and host are lowered,
    /// a trailing dot is removed and the scheme's default port becomes
    /// `None`.
    ///
    /// # Errors
    /// [`ClientError::InvalidInput`] (`origin`) for a scheme other than
    /// `http`/`https`, an empty or malformed host (also a numeric host that
    /// is not a canonical IPv4 address, or a bracketed host that is not an
    /// IPv6 address), or port 0.
    pub fn new(scheme: &str, host: &str, port: Option<u16>) -> Result<Self, ClientError> {
        let bad = |reason| ClientError::invalid("origin", reason);
        let scheme = scheme.to_ascii_lowercase();
        let default = match scheme.as_str() {
            "https" => 443,
            "http" => 80,
            _ => return Err(bad(InvalidReason::NotAllowed)),
        };
        let host = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
        let Some(host) = canonical_host(&host) else {
            return Err(bad(InvalidReason::Malformed));
        };
        let port = match port {
            Some(0) => return Err(bad(InvalidReason::OutOfRange)),
            Some(p) if p == default => None,
            p => p,
        };
        Ok(Self { scheme, host, port })
    }

    /// Parses `scheme://host[:port][/…]`; anything after the authority is
    /// ignored. The host must already be in A-label (ASCII) form.
    ///
    /// # Errors
    /// [`ClientError::InvalidInput`] if the text is not such an address or
    /// the origin is not acceptable ([`Origin::new`]).
    pub fn parse(text: &str) -> Result<Self, ClientError> {
        let bad = || ClientError::invalid("origin", InvalidReason::Malformed);
        let (scheme, rest) = text.split_once("://").ok_or_else(bad)?;
        let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
        if authority.contains('@') {
            // User info in a page address is a phishing trick, never an origin.
            return Err(bad());
        }
        let (host, port) = if authority.starts_with('[') {
            let (inner, after) = authority.split_once(']').ok_or_else(bad)?;
            (format!("{inner}]"), after.strip_prefix(':'))
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => (h.to_owned(), Some(p)),
                None => (authority.to_owned(), None),
            }
        };
        let port = match port {
            None | Some("") => None,
            Some(p) if p.bytes().all(|b| b.is_ascii_digit()) => {
                Some(p.parse::<u16>().map_err(|_| bad())?)
            }
            Some(_) => return Err(bad()),
        };
        Self::new(scheme, &host, port)
    }

    /// `http` or `https`.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// The host, lower case, A-label form.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// The port, `None` for the scheme's default port.
    pub fn port(&self) -> Option<u16> {
        self.port
    }

    /// Whether the scheme is `https`.
    pub fn is_https(&self) -> bool {
        self.scheme == "https"
    }

    /// `scheme://host[:port]`.
    pub fn to_url(&self) -> String {
        match self.port {
            Some(p) => format!("{}://{}:{}", self.scheme, self.host, p),
            None => format!("{}://{}", self.scheme, self.host),
        }
    }

    /// `host[:port]`.
    pub fn host_port(&self) -> String {
        match self.port {
            Some(p) => format!("{}:{}", self.host, p),
            None => self.host.clone(),
        }
    }
}

wire! {
    /// A verified Android app (wave B, `08` §6): the package name and the
    /// SHA-256 of its signing certificate, as the platform reports them.
    #[derive(Clone, Debug, PartialEq, Eq, Hash)]
    pub struct AppIdentity {
        /// The package name, e.g. `com.example.app`.
        pub package: String,
        /// SHA-256 of the signing certificate, 64 hex digits (compared
        /// without regard to case).
        pub cert_sha256: String,
    }
}

impl AppIdentity {
    /// Checks the identity as every API function that takes one does: a
    /// package name of at least two dot-separated segments, each starting
    /// with a letter and holding only letters, digits and `_` (at most 255
    /// characters), and a certificate digest of 64 hex digits.
    ///
    /// # Errors
    /// [`ClientError::InvalidInput`] (`app`, `Malformed`) otherwise.
    pub fn check(&self) -> Result<(), ClientError> {
        let segment_ok = |seg: &str| {
            seg.chars().next().is_some_and(|c| c.is_ascii_alphabetic())
                && seg.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        };
        let package_ok = self.package.len() <= 255
            && self.package.split('.').count() >= 2
            && self.package.split('.').all(segment_ok);
        let cert_ok =
            self.cert_sha256.len() == 64 && self.cert_sha256.bytes().all(|b| b.is_ascii_hexdigit());
        if package_ok && cert_ok {
            Ok(())
        } else {
            Err(ClientError::invalid("app", InvalidReason::Malformed))
        }
    }
}

wire! {
    /// What asks for items: a web page or an app (`04` §3.1
    /// `candidates(origin | app_identity)`).
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum Site {
        /// A web page.
        Web {
            /// The origin of the frame, from the browser.
            origin: Origin,
            /// The full address of the page in that frame, if known. Item
            /// addresses in the modes `prefix` and `regex` match against it;
            /// without it they do not match. Must have the same origin.
            url: Option<String>,
        },
        /// An app (Android, wave B).
        App {
            /// The verified app.
            app: AppIdentity,
        },
    }
}

impl Site {
    /// A web page with only its origin.
    pub fn web(origin: Origin) -> Self {
        Self::Web { origin, url: None }
    }
}

// --- Classification -------------------------------------------------------------

wire! {
    /// How well a site fits an item (`08` §6).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum MatchLevel {
        /// "Treffer": fill at once, under "Here".
        Hit,
        /// "Verwandt": same registrable domain, other host; filling needs a
        /// confirmation naming both hosts.
        Related,
        /// "Kein Bezug": only via search; filling needs a warning.
        Unrelated,
    }
}

wire! {
    /// Why a site is not a hit for an item.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    pub enum MismatchReason {
        /// Other host (and, for `Unrelated`, other registrable domain).
        OtherHost,
        /// Same host, other port (SCR-02 rule 1: unrelated).
        OtherPort,
        /// A plain-`http` page on the host of an `https` item (SCR-02
        /// rule 2: unrelated, warning `insecure-scheme`).
        InsecureScheme,
        /// An `https` page on the host of an item saved for plain `http`:
        /// the page is secure, but the schemes differ, so it is not a hit
        /// (`08` §6: a hit needs the same scheme).
        OtherScheme,
        /// The address matches the host but not the item's `prefix` or
        /// `regex` rule (or no page address was given for it).
        OtherPath,
        /// Another app, or the same package with another signing
        /// certificate.
        OtherApp,
        /// The item has no address (or app) that can match.
        NoAddress,
    }
}

wire! {
    /// The result of [`crate::Autofill::classify`].
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Classification {
        /// The level.
        pub level: MatchLevel,
        /// Why it is not a hit; `None` for hits.
        pub reason: Option<MismatchReason>,
        /// The item address (or app package) the level comes from, if any.
        pub matched_uri: Option<String>,
        /// What the item was saved for, in the form a dialog must show: the
        /// host, `host:port` if the hosts are equal, or the origin with
        /// scheme if the schemes differ. `None` if the item has no address.
        pub saved: Option<String>,
        /// The site in the same form (for an app: its package name).
        pub current: String,
    }
}

wire! {
    /// An item offered for a site.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Candidate {
        /// The item.
        pub item: ItemSummary,
        /// Hit or related.
        pub level: MatchLevel,
        /// The address that matched.
        pub matched_uri: String,
    }
}

wire! {
    /// The popup's sections for a site (`09` §6.2). Items in the archive or
    /// the trash are never candidates.
    #[derive(Clone, Debug, Default, PartialEq, Eq)]
    pub struct Candidates {
        /// "Here": hits, most recently used first.
        pub hits: Vec<Candidate>,
        /// "Related sites".
        pub related: Vec<Candidate>,
    }
}

// --- Confirmations --------------------------------------------------------------

wire! {
    /// A confirmation that filling can require (`08` §6, SCR-02, `04` §6.2).
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
    #[non_exhaustive]
    pub enum ConfirmationKind {
        /// The page is a related site (same registrable domain, other host).
        Related,
        /// The page is not related to the item; the warning names both
        /// hosts in full.
        Unrelated,
        /// The page, its frame or the form target uses plain `http`
        /// (`insecure-scheme`).
        InsecureScheme,
        /// The form is in a frame of another origin than the page; the
        /// confirmation names the frame host.
        CrossOriginFrame,
        /// The form submits to another registrable domain than the frame
        /// (SCR-02 rule 5, `cross-origin-form-action`); the confirmation
        /// names the target host.
        CrossSiteFormAction,
        /// Payment data (card number, security code, expiry, IBAN) is about
        /// to leave the item on a page that is not a hit for it. Asked in
        /// addition to the site warning; a token of another kind never
        /// covers it.
        PaymentData,
    }
}

wire! {
    /// One warning the user must confirm before a fill.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Confirmation {
        /// What is confirmed.
        pub kind: ConfirmationKind,
        /// What the item was saved for (or, for frame and form-target
        /// warnings, the page or frame), in the form the dialog must show;
        /// `None` if the item has no address.
        pub saved: Option<String>,
        /// The current page, frame or form target, in the same form.
        pub current: String,
        /// The I-01 text of the dialog; `None` while I-01 has none yet
        /// (`crates/pr-client/pending-messages.md`).
        pub message: Option<UserMessage>,
        /// Pass this back in [`FillRequest::confirmations`] once the user
        /// agreed.
        pub token: ConfirmationToken,
        /// When the token expires, seconds since 1970.
        pub expires_at: u64,
    }
}

impl Confirmation {
    /// How long a confirmation token stays valid.
    pub const TTL_SECS: u64 = 120;

    /// A confirmation with its I-01 text.
    pub fn new(
        kind: ConfirmationKind,
        saved: Option<String>,
        current: String,
        token: ConfirmationToken,
        expires_at: u64,
    ) -> Self {
        let message = confirmation_message(kind, saved.as_deref(), &current);
        Self {
            kind,
            saved,
            current,
            message,
            token,
            expires_at,
        }
    }
}

fn confirmation_message(
    kind: ConfirmationKind,
    saved: Option<&str>,
    current: &str,
) -> Option<UserMessage> {
    match (kind, saved) {
        (ConfirmationKind::CrossOriginFrame, Some(page)) => Some(
            UserMessage::new("popup-frame-confirm")
                .text("frameHost", current)
                .text("pageHost", page),
        ),
        // No I-01 texts yet for these (pending-messages.md). An unrelated
        // site needs a stronger warning than a related one (`08` §6), so it
        // does not borrow the related site's text.
        (
            ConfirmationKind::CrossSiteFormAction
            | ConfirmationKind::InsecureScheme
            | ConfirmationKind::Unrelated
            | ConfirmationKind::PaymentData,
            _,
        )
        | (_, None) => None,
        (_, Some(saved)) => Some(
            UserMessage::new("popup-wrong-site-detail")
                .text("saved", saved)
                .text("current", current),
        ),
    }
}

// --- Filling ----------------------------------------------------------------------

wire! {
    /// Where a fill goes.
    #[derive(Clone, Debug, PartialEq, Eq)]
    #[cfg_attr(feature = "wasm", serde(tag = "kind"))]
    pub enum FillTarget {
        /// A form in a web page.
        Web {
            /// The origin of the frame with the form, from the browser
            /// (`sender.origin`, never from the page).
            frame: Origin,
            /// The origin of the top-level page, if the form is in a frame.
            top: Option<Origin>,
            /// The origin of the form's effective submission target
            /// (`formaction` of the default button, else `action`), if the
            /// content script found one (SCR-02 rule 5).
            form_action: Option<Origin>,
            /// The full address of the frame's page, for `prefix` and
            /// `regex` addresses (same origin as `frame`).
            url: Option<String>,
        },
        /// An app (Android, wave B).
        App {
            /// The verified app.
            app: AppIdentity,
        },
    }
}

impl FillTarget {
    /// The site the item is matched against.
    pub fn site(&self) -> Site {
        match self {
            Self::Web { frame, url, .. } => Site::Web {
                origin: frame.clone(),
                url: url.clone(),
            },
            Self::App { app } => Site::App { app: app.clone() },
        }
    }
}

/// Whether a field of this kind may ever reach a content script or an app
/// (`04` §6.2 rules 1 and 4: "only the concrete fill payload").
///
/// `secret`, `pin`, `ssh_private` and `multiline` are never filled: no rule
/// of the specification allows putting them into a page. Neither are
/// `ssh_public`, `boolean`, `linked` or unknown kinds, which no form field
/// asks for. Fields of the fillable kinds `text`, `url`, `phone`, `date`,
/// `username` and `email` that the user marked sensitive are not filled
/// either: the mark says they are secrets.
pub fn fillable(kind: &FieldKind, sensitive: bool) -> bool {
    match kind {
        FieldKind::Password
        | FieldKind::Totp
        | FieldKind::CardNumber
        | FieldKind::Cvv
        | FieldKind::Iban
        | FieldKind::MonthYear => true,
        FieldKind::Username
        | FieldKind::Email
        | FieldKind::Text
        | FieldKind::Url
        | FieldKind::Phone
        | FieldKind::Date => !sensitive,
        FieldKind::Secret
        | FieldKind::Pin
        | FieldKind::SshPrivate
        | FieldKind::SshPublic
        | FieldKind::Multiline
        | FieldKind::Boolean
        | FieldKind::Linked
        | FieldKind::Unknown(_) => false,
    }
}

wire! {
    /// What the user chose to fill, in trusted UI (`04` §6.2 rule 1): the
    /// popup's or the context menu's "fill login", "fill card" or "fill
    /// identity". Never derived from the page or the content script.
    #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
    pub enum FillMode {
        /// User name or e-mail, password, current TOTP code and the item's
        /// non-sensitive `text` fields (matched by label).
        Login,
        /// Cardholder (`text`), card number, security code, expiry and
        /// IBAN.
        Card,
        /// Names and address parts (`text`), e-mail, phone, dates.
        Identity,
    }
}

impl FillMode {
    /// The only item template this mode fills (`login`, `card`,
    /// `identity`). Items of every other template are never filled.
    pub fn template(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Card => "card",
            Self::Identity => "identity",
        }
    }

    /// Whether a field of this kind may be in a payload of this mode.
    /// Payment kinds ([`is_payment`]) only ever leave an item in
    /// [`FillMode::Card`].
    pub fn allows(self, kind: &FieldKind) -> bool {
        match self {
            Self::Login => matches!(
                kind,
                FieldKind::Username
                    | FieldKind::Email
                    | FieldKind::Password
                    | FieldKind::Totp
                    | FieldKind::Text
            ),
            Self::Card => matches!(kind, FieldKind::Text) || is_payment(kind),
            Self::Identity => matches!(
                kind,
                FieldKind::Text | FieldKind::Email | FieldKind::Phone | FieldKind::Date
            ),
        }
    }
}

/// Whether a field kind holds payment data: card number, security code,
/// expiry or IBAN. They are filled only in [`FillMode::Card`] and, on a page
/// that is not a hit for the item, only after a
/// [`ConfirmationKind::PaymentData`] confirmation.
pub fn is_payment(kind: &FieldKind) -> bool {
    matches!(
        kind,
        FieldKind::CardNumber | FieldKind::Cvv | FieldKind::MonthYear | FieldKind::Iban
    )
}

wire! {
    /// A fill request, made only after a user action in trusted UI
    /// (`04` §6.2 rule 1).
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct FillRequest {
        /// The item to fill.
        pub item_id: ItemId,
        /// Where the values go.
        pub target: FillTarget,
        /// What the user chose to fill, in trusted UI. Must fit the item's
        /// template ([`FillMode::template`]).
        pub mode: FillMode,
        /// The kinds of the fields the content script detected in the form
        /// (it maps `autocomplete` hints: `username` → `username`,
        /// `current-password`/`new-password` → `password`, `one-time-code`
        /// → `totp`, `cc-number` → `card_number`, `cc-csc` → `cvv`,
        /// `cc-exp` → `month_year`, `tel` → `phone`, names and address
        /// parts → `text`). The content script is the least trusted part,
        /// so this only narrows the payload: it holds values of kinds that
        /// are requested here **and** allowed by [`FillRequest::mode`]
        /// **and** fillable at all ([`fillable`]).
        pub fields: Vec<FieldKind>,
        /// Tokens of the confirmations the user gave for this fill, as
        /// returned by [`ClientError::ConfirmationRequired`].
        pub confirmations: Vec<ConfirmationToken>,
    }
}

wire! {
    /// One value to fill.
    #[derive(Clone, Debug)]
    pub struct FillValue {
        /// The field kind, for the content script's field mapping.
        pub kind: FieldKind,
        /// The field label (identity forms map names and address parts by
        /// it).
        pub label: String,
        /// The value.
        pub value: SecretString,
    }
}

wire! {
    /// What the content script receives for one fill, and nothing else:
    /// only values of the requested, fillable kinds.
    #[derive(Clone, Debug)]
    pub struct FillPayload {
        /// The item that was filled.
        pub item_id: ItemId,
        /// The user name (the first `username` field, else the first
        /// `email` field), in [`FillMode::Login`] if its kind was
        /// requested.
        pub username: Option<SecretString>,
        /// The password, in [`FillMode::Login`] if `password` was
        /// requested and the item has one.
        pub password: Option<SecretString>,
        /// The current TOTP code (never the TOTP secret), in
        /// [`FillMode::Login`] if `totp` was requested and the item has a
        /// TOTP field.
        pub totp: Option<SecretString>,
        /// Further values of the requested kinds the mode allows: the
        /// login's non-sensitive `text` fields, the card's or the
        /// identity's values.
        pub fields: Vec<FillValue>,
    }
}
