// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Password, key and recovery envelopes (`spec/protocol.md` §4.1–§4.4).
//!
//! Every opening function first checks that the envelope is the one the
//! verified chain anchors (`H(enc(envelope))` equals the latest entry that
//! names it) and only then runs Argon2id or a decryption: a server can
//! neither downgrade the KDF parameters nor make the client work on an
//! envelope it never accepted (ADR 0112, ADR 0662).

use alloc::string::String;

use pr_crypto::{KdfParams, SymmetricKey, h, hkdf, hkdf_expand, labels, limits};
use pr_format::{
    Hash32, Id16, IdentityKeys, KeyEnvelope, KeyEnvelopeHeader, PwEnvelope, PwEnvelopeHeader,
    RecoveryEnvelope, RecoveryEnvelopeHeader, Sealed, Secret, Wire,
};
use unicode_normalization::UnicodeNormalization as _;
use zeroize::{Zeroize, Zeroizing};

use crate::ask::AccountSecretKey;
use crate::chain::ChainState;
use crate::error::AccountError;

/// A master password as `UTF-8(NFKC(password))`, untrimmed
/// (`spec/protocol.md` §4.1). Wiped on drop; `Debug` hides it.
///
/// [`Password::new`] is the one place that normalises, for every client
/// (ADR 0743): a password typed composed on one system and decomposed on
/// another derives the same keys, whatever Unicode version the platform has.
pub struct Password(Zeroizing<String>);

impl Password {
    /// The password as typed, normalised to NFKC and not trimmed.
    #[must_use]
    pub fn new(typed: &str) -> Self {
        let form = || typed.nfkc();
        // Sized first: a growing string would leave copies that nobody wipes.
        let mut text = Zeroizing::new(String::with_capacity(form().map(char::len_utf8).sum()));
        text.extend(form());
        Self(text)
    }

    /// The bytes Argon2id consumes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        self.0.as_bytes()
    }
}

impl core::fmt::Debug for Password {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Password(..)")
    }
}

/// Where the Argon2id output of the master password comes from
/// (`spec/protocol.md` §4.1, ADR 0304/0544).
///
/// [`Password`] runs Argon2id in this process (native clients only); a
/// [`DerivedPassword`] carries the output of an Argon2id run elsewhere,
/// such as the browser's fresh, discarded KDF instance. On wasm32 only
/// the second exists, so the long-lived core instance never runs the KDF.
pub trait PasswordKey {
    /// `Argon2id(password, salt, kdf)`, 32 bytes.
    ///
    /// # Errors
    /// [`AccountError::Crypto`] (out of memory), or
    /// [`AccountError::KdfMismatch`] if a pre-derived output was made for
    /// another salt or other parameters.
    fn argon2id(&self, salt: &[u8; 32], kdf: &KdfParams) -> Result<SymmetricKey, AccountError>;

    /// The salt a new envelope must use, if the output is already fixed;
    /// `None` lets the envelope draw a fresh random salt.
    fn fixed_salt(&self) -> Option<[u8; 32]> {
        None
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl PasswordKey for Password {
    fn argon2id(&self, salt: &[u8; 32], kdf: &KdfParams) -> Result<SymmetricKey, AccountError> {
        Ok(pr_crypto::argon2id(self.as_bytes(), salt, kdf)?)
    }
}

/// The Argon2id output of a master password, derived outside this process
/// for exactly one salt and one parameter set. Wiped on drop.
pub struct DerivedPassword {
    salt: [u8; 32],
    m_kib: u32,
    t: u32,
    out: SymmetricKey,
}

impl DerivedPassword {
    /// Wraps `out = Argon2id(password, salt, kdf)` computed elsewhere.
    #[must_use]
    pub fn new(salt: [u8; 32], kdf: &KdfParams, out: SymmetricKey) -> Self {
        Self {
            salt,
            m_kib: kdf.m_kib(),
            t: kdf.t(),
            out,
        }
    }
}

impl core::fmt::Debug for DerivedPassword {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DerivedPassword(..)")
    }
}

impl PasswordKey for DerivedPassword {
    fn argon2id(&self, salt: &[u8; 32], kdf: &KdfParams) -> Result<SymmetricKey, AccountError> {
        // Fail closed: an output for another salt or other parameters
        // would open nothing, or worse, seal under the wrong header.
        if *salt != self.salt || kdf.m_kib() != self.m_kib || kdf.t() != self.t {
            return Err(AccountError::KdfMismatch);
        }
        Ok(SymmetricKey::from_bytes(self.out.as_bytes()))
    }

    fn fixed_salt(&self) -> Option<[u8; 32]> {
        Some(self.salt)
    }
}

/// The User Root Key, 32 bytes. Not `Clone`, wiped on drop.
pub type Urk = SymmetricKey;

/// What the password and the ASK unlock: the URK, and `K_auth` for the
/// emergency-kit login.
pub struct Unlocked {
    /// The User Root Key.
    pub urk: Urk,
    /// `K_auth` (`spec/protocol.md` §4.1), sent only to
    /// `POST /v1/auth/emergency-kit`.
    pub k_auth: SymmetricKey,
}

impl core::fmt::Debug for Unlocked {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Unlocked(..)")
    }
}

/// `K_unlock` and `K_auth` from Argon2id output (§4.1).
fn derive_keys(
    argon_out: &SymmetricKey,
    ask: &AccountSecretKey,
    account_id: &Id16,
) -> Result<(SymmetricKey, SymmetricKey), AccountError> {
    let mut root = Zeroizing::new([0u8; 64]);
    hkdf(
        argon_out.as_bytes(),
        ask.expose(),
        labels::PW_ROOT,
        &[account_id],
        &mut root[..],
    )?;
    let mut k_unlock = Zeroizing::new([0u8; 32]);
    let mut k_auth = Zeroizing::new([0u8; 32]);
    hkdf_expand(&root[..], labels::UNLOCK, &[], &mut k_unlock[..])?;
    hkdf_expand(&root[..], labels::SERVER_AUTH, &[], &mut k_auth[..])?;
    Ok((
        SymmetricKey::from_zeroizing(k_unlock),
        SymmetricKey::from_zeroizing(k_auth),
    ))
}

/// The KDF parameters of an envelope, checked against the client's floor
/// (m ≥ 64 MiB, t ≥ 3, p = 1).
///
/// # Errors
/// [`AccountError::WeakKdf`].
pub fn envelope_kdf(env: &PwEnvelope) -> Result<KdfParams, AccountError> {
    let m = u32::try_from(env.kdf.m_kib).map_err(|_| AccountError::WeakKdf)?;
    let t = u32::try_from(env.kdf.t).map_err(|_| AccountError::WeakKdf)?;
    KdfParams::new(m, t, KdfParams::P).map_err(|_| AccountError::WeakKdf)
}

fn header(env: &PwEnvelope) -> PwEnvelopeHeader {
    PwEnvelopeHeader {
        account_id: env.account_id,
        kdf: env.kdf,
        salt: env.salt,
        created_at: env.created_at,
        envelope_version: env.envelope_version,
    }
}

fn sealed<const MIN: usize, const MAX: usize>(s: pr_crypto::AeadSealed) -> Sealed<MIN, MAX> {
    Sealed {
        commit: s.commit,
        nonce: s.nonce,
        ct: s.ct,
    }
}

fn open_bounded<const MIN: usize, const MAX: usize>(
    key: &SymmetricKey,
    aad: &[u8],
    s: &Sealed<MIN, MAX>,
    bound: usize,
) -> Result<pr_crypto::SecretBytes, AccountError> {
    Ok(pr_crypto::aead_open_bounded(
        key, aad, &s.commit, &s.nonce, &s.ct, bound,
    )?)
}

/// Seal `urk` into a new password envelope with a fresh salt
/// (`spec/protocol.md` §4.2). Returns the envelope and the `K_auth` of the
/// new password.
///
/// # Errors
/// [`AccountError::Crypto`] (RNG, out of memory), [`AccountError::Encode`].
pub fn seal_pw_envelope(
    account_id: &Id16,
    urk: &Urk,
    ask: &AccountSecretKey,
    password: &dyn PasswordKey,
    kdf: KdfParams,
    created_at: u64,
    envelope_version: u64,
) -> Result<(PwEnvelope, SymmetricKey), AccountError> {
    let salt = match password.fixed_salt() {
        Some(s) => s,
        None => {
            let mut s = [0u8; 32];
            pr_crypto::random_bytes(&mut s)?;
            s
        }
    };
    let fmt_kdf = pr_format::KdfParams {
        m_kib: u64::from(kdf.m_kib()),
        t: u64::from(kdf.t()),
    };
    let hdr = PwEnvelopeHeader {
        account_id: *account_id,
        kdf: fmt_kdf,
        salt,
        created_at,
        envelope_version: envelope_version.max(1),
    };
    let argon = password.argon2id(&salt, &kdf)?;
    let (k_unlock, k_auth) = derive_keys(&argon, ask, account_id)?;
    let s = pr_crypto::aead_seal_bounded(
        &k_unlock,
        &hdr.encode()?,
        urk.as_bytes(),
        limits::SEALED_KEY,
    )?;
    let env = PwEnvelope {
        account_id: hdr.account_id,
        kdf: hdr.kdf,
        salt: hdr.salt,
        created_at: hdr.created_at,
        envelope_version: hdr.envelope_version,
        sealed_urk: sealed(s),
    };
    Ok((env, k_auth))
}

/// Open the password envelope that the verified chain anchors
/// (`spec/protocol.md` §4.2): account, anchor and KDF floor are checked
/// before Argon2id runs.
///
/// Any device of the account can anchor an envelope that the user's password
/// opens but that holds something else than the URK. So the URK must open the
/// anchored key envelope `key_env` as well; if it does not, the password
/// envelope counts as one the password does not open (ADR 0816). There is no
/// way to open an anchored password envelope without this check.
///
/// # Errors
/// [`AccountError::AccountMismatch`], [`AccountError::EnvelopeNotAnchored`]
/// (either envelope; also a KDF downgrade by the server),
/// [`AccountError::WeakKdf`], [`AccountError::Decrypt`] (wrong password or
/// ASK, or not the URK of this account).
pub fn open_pw_envelope(
    state: &ChainState,
    env: &PwEnvelope,
    key_env: &KeyEnvelope,
    password: &dyn PasswordKey,
    ask: &AccountSecretKey,
) -> Result<Unlocked, AccountError> {
    check_pw_envelope(state, env)?;
    let unlocked = open_local_pw_envelope(env, password, ask, state.account_id())?;
    open_key_envelope(state, key_env, &unlocked.urk)?;
    Ok(unlocked)
}

/// Open a password envelope this device verified against its chain
/// earlier and kept locally, which the current chain no longer anchors
/// because the keys were rotated since (R-02: a device that was locked
/// during a rotation opens its old URK with it, only to unseal its own
/// device keys and then accept its rotation grant, which is checked
/// against the current chain, `spec/protocol.md` §8.2). Nothing it yields
/// is trusted beyond that: the caller must see that the URK opens the device
/// keys (ADR 0816). Account and KDF floor are checked.
///
/// # Errors
/// [`AccountError::AccountMismatch`], [`AccountError::WeakKdf`],
/// [`AccountError::Decrypt`].
pub fn open_local_pw_envelope(
    env: &PwEnvelope,
    password: &dyn PasswordKey,
    ask: &AccountSecretKey,
    account_id: &Id16,
) -> Result<Unlocked, AccountError> {
    if env.account_id != *account_id {
        return Err(AccountError::AccountMismatch);
    }
    let kdf = envelope_kdf(env)?;
    let argon = password.argon2id(&env.salt, &kdf)?;
    let (k_unlock, k_auth) = derive_keys(&argon, ask, &env.account_id)?;
    let urk = open_bounded(
        &k_unlock,
        &header(env).encode()?,
        &env.sealed_urk,
        limits::SEALED_KEY,
    )?
    .to_symmetric_key()?;
    Ok(Unlocked { urk, k_auth })
}

/// The checks of [`open_pw_envelope`] that need no secret: account, anchor
/// in the chain, KDF floor.
///
/// # Errors
/// As [`open_pw_envelope`], without `Decrypt`.
pub fn check_pw_envelope(state: &ChainState, env: &PwEnvelope) -> Result<(), AccountError> {
    if env.account_id != *state.account_id() {
        return Err(AccountError::AccountMismatch);
    }
    if h(&env.encode()?) != *state.pw_envelope_hash() {
        return Err(AccountError::EnvelopeNotAnchored);
    }
    envelope_kdf(env)?;
    Ok(())
}

/// `K_identity = HKDF(ikm = URK, info = "passreach/v1/identity", L = 32)`.
fn k_identity(urk: &Urk) -> Result<SymmetricKey, AccountError> {
    let mut k = Zeroizing::new([0u8; 32]);
    hkdf(urk.as_bytes(), &[], labels::IDENTITY, &[], &mut k[..])?;
    Ok(SymmetricKey::from_zeroizing(k))
}

/// Seal the identity keys, the ASK and the vault roots of the earlier epochs
/// under the URK (`spec/protocol.md` §4.3).
///
/// # Errors
/// [`AccountError::Crypto`], [`AccountError::Encode`];
/// [`AccountError::VaultRoot`] if there is not exactly one root per earlier
/// epoch.
pub fn seal_key_envelope(
    account_id: &Id16,
    epoch: u32,
    urk: &Urk,
    keys: &IdentityKeys,
) -> Result<KeyEnvelope, AccountError> {
    if keys.vault_roots.len() != epoch as usize {
        return Err(AccountError::VaultRoot);
    }
    let hdr = KeyEnvelopeHeader {
        account_id: *account_id,
        epoch,
    };
    let mut plain = Zeroizing::new(keys.encode()?);
    let s = pr_crypto::aead_seal_bounded(
        &k_identity(urk)?,
        &hdr.encode()?,
        &plain,
        limits::IDENTITY_KEYS,
    )?;
    plain.zeroize();
    Ok(KeyEnvelope {
        account_id: *account_id,
        epoch,
        sealed_identity: sealed(s),
    })
}

/// Open the key envelope that the verified chain anchors.
///
/// # Errors
/// [`AccountError::AccountMismatch`], [`AccountError::EnvelopeNotAnchored`],
/// [`AccountError::Decrypt`].
pub fn open_key_envelope(
    state: &ChainState,
    env: &KeyEnvelope,
    urk: &Urk,
) -> Result<IdentityKeys, AccountError> {
    if env.account_id != *state.account_id() {
        return Err(AccountError::AccountMismatch);
    }
    if h(&env.encode()?) != *state.key_envelope_hash() || env.epoch != state.epoch() {
        return Err(AccountError::EnvelopeNotAnchored);
    }
    open_key_envelope_unanchored(env, urk)
}

/// Open a key envelope whose anchor the caller has already checked.
pub(crate) fn open_key_envelope_unanchored(
    env: &KeyEnvelope,
    urk: &Urk,
) -> Result<IdentityKeys, AccountError> {
    let hdr = KeyEnvelopeHeader {
        account_id: env.account_id,
        epoch: env.epoch,
    };
    let plain = open_bounded(
        &k_identity(urk)?,
        &hdr.encode()?,
        &env.sealed_identity,
        limits::IDENTITY_KEYS,
    )?;
    // A sealed value that opens but does not decode is a broken envelope;
    // it is reported like any other opening failure.
    IdentityKeys::decode(plain.expose()).map_err(|_| AccountError::Decrypt)
}

/// A recovery code: 32 random bytes, shown once (`spec/protocol.md` §4.4,
/// R-01). Wiped on drop.
pub struct RecoveryCode(Secret<32>);

impl RecoveryCode {
    /// A fresh code from the CSPRNG.
    ///
    /// # Errors
    /// [`AccountError::Crypto`] if the generator fails.
    pub fn generate() -> Result<Self, AccountError> {
        let mut b = Zeroizing::new([0u8; 32]);
        pr_crypto::random_bytes(&mut b[..])?;
        Ok(Self(Secret::new(*b)))
    }

    /// A code from its bytes.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 32]) -> Self {
        Self(Secret::new(*bytes))
    }

    /// The bytes.
    #[must_use]
    pub fn expose(&self) -> &[u8; 32] {
        self.0.expose()
    }

    fn derive(&self, label: pr_crypto::labels::HkdfLabel) -> Result<SymmetricKey, AccountError> {
        let mut k = Zeroizing::new([0u8; 32]);
        hkdf(self.expose(), &[], label, &[], &mut k[..])?;
        Ok(SymmetricKey::from_zeroizing(k))
    }

    /// `recovery_auth = HKDF(ikm = code, info = "passreach/v1/recovery-auth", L = 32)`.
    ///
    /// # Errors
    /// [`AccountError::Crypto`].
    pub fn recovery_auth(&self) -> Result<SymmetricKey, AccountError> {
        self.derive(labels::RECOVERY_AUTH)
    }

    /// The printed form (SCR-11): `RC-` and the canonical unpadded
    /// upper-case Base32 of the 32 bytes (52 characters, the 4 unused
    /// trailing bits zero) in 13 groups of 4 separated by `-`. The `RC-`
    /// prefix keeps it apart from the Account Secret Key, which has the
    /// same length.
    #[must_use]
    pub fn to_text(&self) -> Zeroizing<String> {
        let compact = Zeroizing::new(crate::ask::base32_encode(self.expose()));
        let mut out = Zeroizing::new(String::with_capacity(3 + 52 + 12));
        out.push_str("RC");
        for (i, c) in compact.chars().enumerate() {
            if i % 4 == 0 {
                out.push('-');
            }
            out.push(c);
        }
        out
    }

    /// Parse what a person typed: an optional `RC` prefix, spaces and `-`
    /// anywhere ignored, lower case accepted; exactly 52 Base32 characters
    /// in canonical form are required.
    ///
    /// # Errors
    /// [`crate::TextError`].
    pub fn from_typed(text: &str) -> Result<Self, crate::TextError> {
        let compact: Zeroizing<String> = Zeroizing::new(
            text.chars()
                .filter(|c| *c != '-' && !c.is_whitespace())
                .map(|c| c.to_ascii_uppercase())
                .collect(),
        );
        let body = if compact.len() == 54 {
            compact.strip_prefix("RC").unwrap_or(&compact)
        } else {
            &compact
        };
        let bytes = Zeroizing::new(crate::ask::base32_decode::<32>(body)?);
        Ok(Self::from_bytes(&bytes))
    }
}

impl core::fmt::Debug for RecoveryCode {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("RecoveryCode(..)")
    }
}

/// Seal the URK under a recovery code (`spec/protocol.md` §4.4).
///
/// # Errors
/// [`AccountError::Crypto`], [`AccountError::Encode`].
pub fn seal_recovery_envelope(
    account_id: &Id16,
    urk: &Urk,
    code: &RecoveryCode,
    created_at: u64,
) -> Result<RecoveryEnvelope, AccountError> {
    let hdr = RecoveryEnvelopeHeader {
        account_id: *account_id,
        created_at,
    };
    let s = pr_crypto::aead_seal_bounded(
        &code.derive(labels::SEAL_RECOVERY)?,
        &hdr.encode()?,
        urk.as_bytes(),
        limits::SEALED_KEY,
    )?;
    Ok(RecoveryEnvelope {
        account_id: *account_id,
        created_at,
        sealed_urk: sealed(s),
    })
}

/// Open the recovery envelope if it is valid at the chain head: its hash
/// is that of the latest `recovery_set` after the latest `identity_rotate`
/// and no `recovery_revoke` followed (`spec/protocol.md` §4.4).
///
/// # Errors
/// [`AccountError::AccountMismatch`], [`AccountError::RecoveryNotValid`],
/// [`AccountError::Decrypt`] (wrong code).
pub fn open_recovery_envelope(
    state: &ChainState,
    env: &RecoveryEnvelope,
    code: &RecoveryCode,
) -> Result<Urk, AccountError> {
    if env.account_id != *state.account_id() {
        return Err(AccountError::AccountMismatch);
    }
    if state.recovery_envelope_hash() != Some(&h(&env.encode()?)) {
        return Err(AccountError::RecoveryNotValid);
    }
    let hdr = RecoveryEnvelopeHeader {
        account_id: env.account_id,
        created_at: env.created_at,
    };
    Ok(open_bounded(
        &code.derive(labels::SEAL_RECOVERY)?,
        &hdr.encode()?,
        &env.sealed_urk,
        limits::SEALED_KEY,
    )?
    .to_symmetric_key()?)
}

/// `H(enc(PwEnvelope))`.
///
/// # Errors
/// [`AccountError::Encode`].
pub fn pw_envelope_hash(env: &PwEnvelope) -> Result<Hash32, AccountError> {
    Ok(h(&env.encode()?))
}
