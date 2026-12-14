// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Passkey authenticator (C-11): creating and using WebAuthn credentials.
//!
//! The credentials are discoverable (resident) and live in an item's
//! `passkeys[]` (`spec/cddl/30-item.cddl`, `docs/08` §4 table: a set keyed by
//! credential id). The private key never leaves this module except as the
//! encrypted item field.
//!
//! - Algorithms: ES256 (COSE −7) and EdDSA (COSE −8, Ed25519); the first one
//!   in the RP's `pubKeyCredParams` order that is supported is used, ES256
//!   when the list is empty (WebAuthn §5.4 default).
//! - Signature counter: always 0 and never incremented (`docs/08` §4,
//!   allowed for synced passkeys by WebAuthn §6.1.1).
//! - Flags: UP always, UV only with [`Confirmation::verified`], BE and BS
//!   are set because the credential is synced (backup eligible, backed up).
//! - Attestation: `"none"` with an all-zero AAGUID.
//! - Origin and rpId checks against the browser origin and the Public Suffix
//!   List are the caller's job (E-09); here the stored rpId must equal the
//!   requested one, byte for byte.
//!
//! CBOR here is written by hand in CTAP2 canonical form (shorter keys first),
//! which for these maps equals RFC 8949 §4.2.1 deterministic encoding.

use alloc::collections::BTreeMap;
use alloc::vec::Vec;
use core::fmt;

use pr_crypto::webauthn::{Ed25519Key, Es256Key};
use pr_format::{ItemBody, Passkey, SecretBytes, SecretString};

pub use pr_crypto::webauthn::{COSE_EDDSA, COSE_ES256};
/// Length of a newly created credential id.
pub const CREDENTIAL_ID_LEN: usize = 32;

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;

/// How the user approved this one ceremony (ADR 0570, `04` §6.2 rule 7).
///
/// - [`Confirmation::presence`]: the vault is unlocked and the user confirmed
///   the request in trusted UI (popup). Sets UP only.
/// - [`Confirmation::verified`]: in addition, the request carried a valid
///   access proof (master password, PIN or passkey) that the client checked.
///   Sets UP and UV. Never minted for the "confirm again" window.
///
/// The core cannot check either; the client layer mints the token after its
/// checks. It is deliberately not `Clone` and is consumed by every operation.
#[derive(Debug)]
pub struct Confirmation {
    verified: bool,
}

impl Confirmation {
    /// User presence only (UP).
    #[must_use]
    pub fn presence() -> Self {
        Self { verified: false }
    }

    /// User verified by a checked proof (UP and UV).
    #[must_use]
    pub fn verified() -> Self {
        Self { verified: true }
    }

    fn flags(&self) -> u8 {
        if self.verified {
            FLAG_UP | FLAG_UV
        } else {
            FLAG_UP
        }
    }
}

/// What can go wrong; no variant carries key material or user data.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum PasskeyError {
    /// None of the requested algorithms is supported (ES256, EdDSA).
    NoSupportedAlgorithm,
    /// The rpId is empty, too long or not lower-case ASCII.
    InvalidRpId,
    /// The user handle is longer than 64 bytes, or a text is empty.
    InvalidUser,
    /// The stored credential belongs to another rpId.
    RpMismatch,
    /// The stored key or algorithm is unusable.
    BadStoredKey,
    /// The random generator or the signature self-check failed.
    Crypto,
    /// A credential of this item already exists for the rpId and user handle
    /// (WebAuthn `excludeCredentials` / `InvalidStateError`).
    Excluded,
}

impl fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NoSupportedAlgorithm => "passkey-no-supported-algorithm",
            Self::InvalidRpId => "passkey-invalid-rp-id",
            Self::InvalidUser => "passkey-invalid-user",
            Self::RpMismatch => "passkey-rp-mismatch",
            Self::BadStoredKey => "passkey-bad-stored-key",
            Self::Crypto => "passkey-crypto",
            Self::Excluded => "passkey-excluded",
        })
    }
}

/// `authenticatorMakeCredential` input.
#[derive(Debug)]
pub struct CreateRequest<'a> {
    /// Relying party id (already checked against the origin by the caller).
    pub rp_id: &'a str,
    /// User handle, 1 … 64 bytes.
    pub user_handle: &'a [u8],
    /// User name.
    pub user_name: &'a str,
    /// User display name.
    pub display_name: Option<&'a str>,
    /// SHA-256 of the client data JSON.
    pub client_data_hash: &'a [u8; 32],
    /// `pubKeyCredParams` algorithms in the RP's order of preference; empty
    /// means ES256 (WebAuthn default).
    pub algorithms: &'a [i64],
    /// Credential ids the RP asks not to duplicate.
    pub exclude_credentials: &'a [&'a [u8]],
}

/// Result of [`create`].
#[derive(Debug)]
pub struct Created {
    /// The credential to store in the item (encrypted with it).
    pub passkey: Passkey,
    /// The credential id (also the WebAuthn `rawId`).
    pub credential_id: Vec<u8>,
    /// The authenticator data.
    pub authenticator_data: Vec<u8>,
    /// The CBOR attestation object (`fmt: "none"`).
    pub attestation_object: Vec<u8>,
    /// The COSE public key.
    pub public_key_cose: Vec<u8>,
    /// The COSE algorithm chosen.
    pub alg: i64,
}

/// Result of [`get_assertion`].
#[derive(Debug)]
pub struct Assertion {
    /// The credential id.
    pub credential_id: Vec<u8>,
    /// The authenticator data.
    pub authenticator_data: Vec<u8>,
    /// DER signature over `authenticator_data ‖ client_data_hash`.
    pub signature: Vec<u8>,
    /// The user handle (discoverable credentials return it).
    pub user_handle: Vec<u8>,
}

/// Creates a new discoverable ES256 credential.
///
/// `existing` are the passkeys already stored in the vault; any whose id is in
/// `exclude_credentials` makes the call fail with [`PasskeyError::Excluded`].
///
/// # Errors
/// See [`PasskeyError`].
pub fn create(
    req: &CreateRequest<'_>,
    existing: &[Passkey],
    confirmation: Confirmation,
    now: u64,
) -> Result<Created, PasskeyError> {
    check_rp_id(req.rp_id)?;
    if req.user_handle.is_empty() || req.user_handle.len() > 64 || req.user_name.is_empty() {
        return Err(PasskeyError::InvalidUser);
    }
    let alg = choose_alg(req.algorithms)?;
    if existing.iter().any(|p| {
        p.rp_id.expose() == req.rp_id
            && req
                .exclude_credentials
                .iter()
                .any(|id| ct_eq(id, p.credential_id.expose()))
    }) {
        return Err(PasskeyError::Excluded);
    }
    let key = CredKey::generate(alg)?;
    let mut credential_id = alloc::vec![0u8; CREDENTIAL_ID_LEN];
    pr_crypto::random_bytes(&mut credential_id).map_err(|_| PasskeyError::Crypto)?;
    let public_key_cose = key.cose();
    let mut auth_data = auth_data_prefix(
        req.rp_id,
        confirmation.flags() | FLAG_BE | FLAG_BS | FLAG_AT,
    );
    auth_data.extend_from_slice(&[0u8; 16]); // AAGUID
    let id_len = u16::try_from(credential_id.len()).map_err(|_| PasskeyError::Crypto)?;
    auth_data.extend_from_slice(&id_len.to_be_bytes());
    auth_data.extend_from_slice(&credential_id);
    auth_data.extend_from_slice(&public_key_cose);
    // Self-check: the new key signs over this authData (never sent).
    let mut msg = auth_data.clone();
    msg.extend_from_slice(req.client_data_hash);
    key.sign(&msg)?;

    let attestation_object = attestation_none(&auth_data);
    let passkey = Passkey {
        credential_id: SecretBytes::from_slice(&credential_id),
        rp_id: SecretString::from(req.rp_id),
        user_handle: SecretBytes::from_slice(req.user_handle),
        user_name: SecretString::from(req.user_name),
        display_name: req.display_name.map(SecretString::from),
        alg: i128::from(alg),
        private_key: SecretBytes::new(key.to_bytes().to_vec()),
        created_at: now,
        unknown: BTreeMap::new(),
    };
    Ok(Created {
        passkey,
        credential_id,
        authenticator_data: auth_data,
        attestation_object,
        public_key_cose,
        alg,
    })
}

/// The stored passkeys usable for `rp_id`: all of them for a discoverable
/// request (`allow` empty), else only those listed in `allow`.
#[must_use]
pub fn matching<'a>(passkeys: &'a [Passkey], rp_id: &str, allow: &[&[u8]]) -> Vec<&'a Passkey> {
    passkeys
        .iter()
        .filter(|p| p.rp_id.expose() == rp_id)
        .filter(|p| allow.is_empty() || allow.iter().any(|id| ct_eq(id, p.credential_id.expose())))
        .collect()
}

/// Signs an assertion (`authenticatorGetAssertion`) with a stored passkey.
///
/// # Errors
/// [`PasskeyError::RpMismatch`] if the passkey belongs to another rpId,
/// [`PasskeyError::BadStoredKey`] if its key is unusable.
pub fn get_assertion(
    passkey: &Passkey,
    rp_id: &str,
    client_data_hash: &[u8; 32],
    confirmation: Confirmation,
) -> Result<Assertion, PasskeyError> {
    check_rp_id(rp_id)?;
    if passkey.rp_id.expose() != rp_id {
        return Err(PasskeyError::RpMismatch);
    }
    let key = CredKey::load(passkey)?;
    let auth_data = auth_data_prefix(rp_id, confirmation.flags() | FLAG_BE | FLAG_BS);
    let mut msg = auth_data.clone();
    msg.extend_from_slice(client_data_hash);
    let signature = key.sign(&msg)?;
    Ok(Assertion {
        credential_id: passkey.credential_id.expose().to_vec(),
        authenticator_data: auth_data,
        signature,
        user_handle: passkey.user_handle.expose().to_vec(),
    })
}

/// Adds a passkey to an item body. A stored passkey with the same rpId and
/// user handle is replaced (a new registration for the same account), so the
/// set stays keyed by credential id with one credential per account.
pub fn store(body: &mut ItemBody, passkey: Passkey) {
    let list = body.passkeys.get_or_insert_with(Vec::new);
    list.retain(|p| {
        !(p.rp_id.expose() == passkey.rp_id.expose()
            && ct_eq(p.user_handle.expose(), passkey.user_handle.expose()))
            && !ct_eq(p.credential_id.expose(), passkey.credential_id.expose())
    });
    list.push(passkey);
}

/// Removes the passkey with `credential_id`; returns whether one was removed.
pub fn remove(body: &mut ItemBody, credential_id: &[u8]) -> bool {
    let Some(list) = body.passkeys.as_mut() else {
        return false;
    };
    let before = list.len();
    list.retain(|p| !ct_eq(p.credential_id.expose(), credential_id));
    let removed = list.len() != before;
    if list.is_empty() {
        body.passkeys = None;
    }
    removed
}

/// The COSE public key of a stored passkey (for display and export).
///
/// # Errors
/// [`PasskeyError::BadStoredKey`] if the key is unusable.
pub fn public_key_cose(passkey: &Passkey) -> Result<Vec<u8>, PasskeyError> {
    Ok(CredKey::load(passkey)?.cose())
}

fn choose_alg(algs: &[i64]) -> Result<i64, PasskeyError> {
    if algs.is_empty() {
        return Ok(COSE_ES256);
    }
    algs.iter()
        .copied()
        .find(|a| *a == COSE_ES256 || *a == COSE_EDDSA)
        .ok_or(PasskeyError::NoSupportedAlgorithm)
}

/// A credential key of one of the supported algorithms.
enum CredKey {
    Es256(Es256Key),
    EdDsa(Ed25519Key),
}

impl CredKey {
    fn generate(alg: i64) -> Result<Self, PasskeyError> {
        match alg {
            COSE_ES256 => Es256Key::generate().map(Self::Es256),
            COSE_EDDSA => Ed25519Key::generate().map(Self::EdDsa),
            _ => return Err(PasskeyError::NoSupportedAlgorithm),
        }
        .map_err(|_| PasskeyError::Crypto)
    }

    fn load(passkey: &Passkey) -> Result<Self, PasskeyError> {
        let d = passkey.private_key.expose();
        if passkey.alg == i128::from(COSE_ES256) {
            Es256Key::from_bytes(d).map(Self::Es256)
        } else if passkey.alg == i128::from(COSE_EDDSA) {
            Ed25519Key::from_bytes(d).map(Self::EdDsa)
        } else {
            return Err(PasskeyError::BadStoredKey);
        }
        .map_err(|_| PasskeyError::BadStoredKey)
    }

    fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        match self {
            Self::Es256(k) => k.to_bytes(),
            Self::EdDsa(k) => k.to_bytes(),
        }
    }

    fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, PasskeyError> {
        match self {
            Self::Es256(k) => k.sign(msg),
            Self::EdDsa(k) => k.sign(msg).map(|s| s.to_vec()),
        }
        .map_err(|_| PasskeyError::Crypto)
    }

    fn cose(&self) -> Vec<u8> {
        match self {
            Self::Es256(k) => cose_es256(k),
            Self::EdDsa(k) => cose_eddsa(k),
        }
    }
}

fn check_rp_id(rp_id: &str) -> Result<(), PasskeyError> {
    let ok = !rp_id.is_empty()
        && rp_id.len() <= 253
        && !rp_id.starts_with('.')
        && !rp_id.ends_with('.')
        && rp_id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(PasskeyError::InvalidRpId)
    }
}

fn auth_data_prefix(rp_id: &str, flags: u8) -> Vec<u8> {
    let mut v = Vec::with_capacity(37 + 16 + 2 + CREDENTIAL_ID_LEN + 77);
    v.extend_from_slice(&sha256(rp_id.as_bytes()));
    v.push(flags);
    v.extend_from_slice(&0u32.to_be_bytes()); // signCount: always 0
    v
}

fn sha256(data: &[u8]) -> [u8; 32] {
    pr_crypto::webauthn::sha256(data)
}

/// COSE_Key `{1: 2, 3: -7, -1: 1, -2: x, -3: y}` (EC2, ES256, P-256).
fn cose_es256(key: &Es256Key) -> Vec<u8> {
    let (x, y) = key.public_xy();
    let mut v = Vec::with_capacity(77);
    v.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    v.extend_from_slice(&x);
    v.extend_from_slice(&[0x22, 0x58, 0x20]);
    v.extend_from_slice(&y);
    v
}

/// COSE_Key `{1: 1, 3: -8, -1: 6, -2: x}` (OKP, EdDSA, Ed25519).
fn cose_eddsa(key: &Ed25519Key) -> Vec<u8> {
    let mut v = Vec::with_capacity(42);
    v.extend_from_slice(&[0xa4, 0x01, 0x01, 0x03, 0x27, 0x20, 0x06, 0x21, 0x58, 0x20]);
    v.extend_from_slice(&key.public());
    v
}

/// `{"fmt": "none", "attStmt": {}, "authData": h'…'}`.
fn attestation_none(auth_data: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(auth_data.len() + 32);
    v.push(0xa3);
    v.push(0x63);
    v.extend_from_slice(b"fmt");
    v.push(0x64);
    v.extend_from_slice(b"none");
    v.push(0x67);
    v.extend_from_slice(b"attStmt");
    v.push(0xa0);
    v.push(0x68);
    v.extend_from_slice(b"authData");
    cbor_bstr_header(&mut v, auth_data.len());
    v.extend_from_slice(auth_data);
    v
}

fn cbor_bstr_header(v: &mut Vec<u8>, len: usize) {
    if let Ok(l @ 0..24) = u8::try_from(len) {
        v.push(0x40 | l);
    } else if let Ok(l) = u8::try_from(len) {
        v.extend_from_slice(&[0x58, l]);
    } else if let Ok(l) = u16::try_from(len) {
        v.push(0x59);
        v.extend_from_slice(&l.to_be_bytes());
    } else {
        let l = u32::try_from(len).unwrap_or(u32::MAX);
        v.push(0x5a);
        v.extend_from_slice(&l.to_be_bytes());
    }
}

/// The client data JSON PassReach produces for a ceremony, in the WebAuthn
/// §5.8.1.1 serialization (`type`, `challenge`, `origin`, `crossOrigin`
/// in that order, no extra keys). The browser bridge returns exactly these
/// bytes to the page as `clientDataJSON`; the signature covers their SHA-256.
///
/// `origin` is the serialised origin (`https://host[:port]`) the browser
/// reported; it never contains `"` or `\\` (the client's `Origin` type
/// guarantees that), so no escaping is needed beyond refusing such input.
#[must_use]
pub fn client_data_json(create: bool, challenge: &[u8], origin: &str) -> Option<Vec<u8>> {
    if origin.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) {
        return None;
    }
    let mut v = Vec::with_capacity(96 + challenge.len() * 4 / 3 + origin.len());
    v.extend_from_slice(br#"{"type":""#);
    v.extend_from_slice(if create {
        b"webauthn.create"
    } else {
        b"webauthn.get"
    });
    v.extend_from_slice(br#"","challenge":""#);
    base64url_into(&mut v, challenge);
    v.extend_from_slice(br#"","origin":""#);
    v.extend_from_slice(origin.as_bytes());
    v.extend_from_slice(br#"","crossOrigin":false}"#);
    Some(v)
}

/// Base64url without padding (RFC 4648 §5), as WebAuthn uses for ids.
#[must_use]
pub fn base64url(bytes: &[u8]) -> alloc::string::String {
    let mut v = Vec::with_capacity(bytes.len() * 4 / 3 + 3);
    base64url_into(&mut v, bytes);
    v.into_iter().map(char::from).collect()
}

/// Decodes base64url without padding; `None` for anything else.
#[must_use]
pub fn base64url_decode(text: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        }))
    }
    let bytes = text.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    for chunk in bytes.chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= val(*c)? << (18 - 6 * i);
        }
        let take = chunk.len() - 1;
        let b = n.to_be_bytes();
        out.extend_from_slice(&b[1..=take]);
        // Non-canonical trailing bits (below the decoded bytes) are rejected.
        let mask = (1u32 << (24 - 8 * take)) - 1;
        if n & mask != 0 {
            return None;
        }
    }
    Some(out)
}

fn base64url_into(v: &mut Vec<u8>, bytes: &[u8]) {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for chunk in bytes.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..=chunk.len() {
            v.push(A[((n >> (18 - 6 * i)) & 63) as usize]);
        }
    }
}

/// Length-then-content comparison without an early exit inside equal lengths.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}
