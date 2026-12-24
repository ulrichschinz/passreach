// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Writing the chain: account creation, devices, password and recovery
//! changes, the kit login (`spec/protocol.md` §4, §5, §9.2).
//!
//! Every builder signs the entry, runs it through the same verification a
//! receiver runs ([`ChainState::extend`] and the request checks of
//! [`crate::checks`]) and returns the entry or request together with the
//! grown state, so a client never sends what it would itself reject
//! (ADR 0666).

use alloc::borrow::ToOwned;
use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use pr_crypto::{KdfParams, KemPrivateKey, SigningKey, SymmetricKey, labels};
use pr_format::{
    ChainEntry, ChainPayload, CreateAccountRequest, DeviceCert, DeviceRenamePayload,
    DeviceRevokePayload, Embedded, EnvelopeUpdateRequest, GenesisPayload, Hash32, Id16,
    IdentityKeys, KemPub, KeyEnvelope, PwEnvelope, PwEnvelopeHashPayload, RecoveryEnvelope,
    RecoverySetPayload, RecoveryUpdateRequest, Secret, SecurityStatePayload, SigPub, Signature,
    SignedChainEntry, VaultGenesis, VaultHeads, Wire,
};

use crate::ask::AccountSecretKey;
use crate::chain::ChainState;
use crate::checks::{self, hash_of};
use crate::envelope::{
    PasswordKey, RecoveryCode, Unlocked, Urk, open_key_envelope, open_pw_envelope,
    open_recovery_envelope, seal_key_envelope, seal_pw_envelope, seal_recovery_envelope,
};
use crate::error::AccountError;
use crate::kit::EmergencyKit;
use crate::roots::{VaultRoots, vault_root, vault_root_hash};
use crate::sig::{EntrySigner, SignatureCheck};

/// A fresh random 16-byte id (`spec/protocol.md` §2.3).
///
/// # Errors
/// [`AccountError::Crypto`] if the generator fails.
pub fn random_id() -> Result<Id16, AccountError> {
    let mut id = [0u8; 16];
    pr_crypto::random_bytes(&mut id)?;
    Ok(id)
}

/// A device's own keys: `device_id`, `DK_sig`, `DK_kem`.
pub struct DeviceKeys {
    /// The device id.
    pub device_id: Id16,
    /// `DK_sig`.
    pub sig: SigningKey,
    /// `DK_kem`.
    pub kem: KemPrivateKey,
}

impl core::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeviceKeys")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

impl DeviceKeys {
    /// New keys and a new id from the CSPRNG.
    ///
    /// # Errors
    /// [`AccountError::Crypto`].
    pub fn generate() -> Result<Self, AccountError> {
        Ok(Self {
            device_id: random_id()?,
            sig: SigningKey::generate()?,
            kem: KemPrivateKey::generate()?,
        })
    }

    /// Keys loaded from storage.
    #[must_use]
    pub fn from_parts(device_id: Id16, sig: SigningKey, kem: KemPrivateKey) -> Self {
        Self {
            device_id,
            sig,
            kem,
        }
    }

    /// The certificate for the chain (`device_add`, `device_add_recovery`,
    /// genesis).
    ///
    /// # Errors
    /// [`AccountError::Encode`] if `name` is not 1–64 bytes or `platform`
    /// not 1–32 bytes.
    pub fn cert(&self, name: &str, platform: &str) -> Result<DeviceCert, AccountError> {
        let cert = DeviceCert {
            device_id: self.device_id,
            sig_pub: *self.sig.verifying_key().as_bytes(),
            kem_pub: *self.kem.public_key().as_bytes(),
            name: String::from(name),
            platform: String::from(platform),
        };
        cert.encode()?;
        Ok(cert)
    }

    /// This device as the signer of an entry.
    #[must_use]
    pub fn signer(&self) -> Signer<'_> {
        Signer {
            device_id: self.device_id,
            key: &self.sig,
        }
    }
}

/// The device that signs an entry and its `DK_sig`.
#[derive(Clone, Copy)]
pub struct Signer<'a> {
    /// The signing device.
    pub device_id: Id16,
    /// Its `DK_sig` (or a placeholder key in tests).
    pub key: &'a dyn EntrySigner,
}

impl core::fmt::Debug for Signer<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signer")
            .field("device_id", &self.device_id)
            .finish_non_exhaustive()
    }
}

/// Sign `entry` with `signers`, in the order of `spec/protocol.md` §5.3.
///
/// # Errors
/// [`AccountError::Encode`] if the entry is not valid; signing errors.
pub fn sign_entry(
    entry: ChainEntry,
    signers: &[&dyn EntrySigner],
) -> Result<SignedChainEntry, AccountError> {
    let content = Embedded::new(entry)?;
    let mut signatures = Vec::with_capacity(signers.len());
    for s in signers {
        signatures.push(Signature(s.sign(labels::CHAIN, content.hash_input())?));
    }
    Ok(SignedChainEntry {
        content,
        signatures,
    })
}

/// The genesis entry, signed by `IK_sig` and then the first device's
/// `DK_sig` (`spec/protocol.md` §5.3). `vault_ids` are the account vault and
/// the personal vault.
///
/// # Errors
/// As [`sign_entry`].
#[allow(
    clippy::too_many_arguments,
    reason = "the genesis payload has eight fields"
)]
pub fn genesis_entry(
    account_id: Id16,
    ik_sig: &dyn EntrySigner,
    ik_kem_pub: &KemPub,
    device: DeviceCert,
    dk_sig: &dyn EntrySigner,
    pw_envelope_hash: Hash32,
    key_envelope_hash: Hash32,
    vault_ids: (Id16, Id16),
    vault_root_hash: Hash32,
    time: u64,
) -> Result<SignedChainEntry, AccountError> {
    let ik_sig_pub: SigPub = ik_sig
        .public_key()
        .try_into()
        .map_err(|_| AccountError::Crypto(pr_crypto::Error::InvalidKey))?;
    let signer = Some(device.device_id);
    let payload = GenesisPayload {
        ik_sig_pub,
        ik_kem_pub: *ik_kem_pub,
        device,
        pw_envelope_hash,
        key_envelope_hash,
        account_vault_id: vault_ids.0,
        personal_vault_id: vault_ids.1,
        vault_root_hash,
    };
    let entry = ChainEntry {
        account_id,
        seq: 0,
        prev_hash: [0; 32],
        payload: ChainPayload::Genesis(Box::new(payload)),
        time,
        signer,
    };
    sign_entry(entry, &[ik_sig, dk_sig])
}

/// What account creation needs.
pub struct NewAccountInput<'a> {
    /// The first device's keys.
    pub device: DeviceKeys,
    /// Its name, 1–64 bytes.
    pub device_name: String,
    /// Its platform, 1–32 bytes.
    pub platform: String,
    /// The master password.
    pub password: &'a dyn PasswordKey,
    /// The KDF parameters ([`KdfParams::DEFAULT`] for every new account).
    pub kdf: KdfParams,
    /// Creation time (informational).
    pub time: u64,
}

/// A new account: every secret of the first device and the parts of
/// `CreateAccountRequest` this crate owns (the vault genesis commits are
/// `pr-vault`'s).
pub struct NewAccount {
    /// The account.
    pub account_id: Id16,
    /// The account vault named in the genesis entry.
    pub account_vault_id: Id16,
    /// The personal vault named in the genesis entry (SCR-22).
    pub personal_vault_id: Id16,
    /// The vault root of epoch 0.
    pub roots: VaultRoots,
    /// The Account Secret Key (secure slot, emergency kit).
    pub ask: AccountSecretKey,
    /// The User Root Key.
    pub urk: Urk,
    /// `IK_sig`.
    pub identity_sig: SigningKey,
    /// `IK_kem`.
    pub identity_kem: KemPrivateKey,
    /// The first device.
    pub device: DeviceKeys,
    /// The password envelope.
    pub pw_envelope: PwEnvelope,
    /// The key envelope (epoch 0).
    pub key_envelope: KeyEnvelope,
    /// `K_auth` for the emergency-kit login.
    pub k_auth: SymmetricKey,
    /// The signed genesis entry.
    pub genesis: SignedChainEntry,
    /// The verified chain: the genesis entry.
    pub state: ChainState,
}

impl core::fmt::Debug for NewAccount {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NewAccount")
            .field("account_id", &self.account_id)
            .finish_non_exhaustive()
    }
}

/// The identity keys and the ASK as the key envelope of epoch 0 holds them.
fn identity_keys(sig: &SigningKey, kem: &KemPrivateKey, ask: &AccountSecretKey) -> IdentityKeys {
    IdentityKeys {
        ik_sig_priv: Secret::new(*sig.to_seed_bytes()),
        ik_kem_priv: Secret::new(*kem.to_seed()),
        ask: Secret::new(*ask.expose()),
        vault_roots: Vec::new(),
    }
}

/// Create an account (`spec/protocol.md` §4, §5.1): new ids, ASK, URK and
/// identity keys; password and key envelopes; the genesis entry, verified
/// like a receiver would.
///
/// # Errors
/// [`AccountError::Crypto`], [`AccountError::Encode`] (device name or
/// platform too long).
pub fn new_account(input: NewAccountInput<'_>) -> Result<NewAccount, AccountError> {
    let account_id = random_id()?;
    let account_vault_id = random_id()?;
    let personal_vault_id = random_id()?;
    let ask = AccountSecretKey::generate()?;
    let urk = SymmetricKey::generate()?;
    let root = vault_root(&account_id, 0, &urk)?;
    let identity_sig = SigningKey::generate()?;
    let identity_kem = KemPrivateKey::generate()?;
    let cert = input.device.cert(&input.device_name, &input.platform)?;
    let (pw_envelope, k_auth) = seal_pw_envelope(
        &account_id,
        &urk,
        &ask,
        input.password,
        input.kdf,
        input.time,
        1,
    )?;
    let key_envelope = seal_key_envelope(
        &account_id,
        0,
        &urk,
        &identity_keys(&identity_sig, &identity_kem, &ask),
    )?;
    let genesis = genesis_entry(
        account_id,
        &identity_sig,
        identity_kem.public_key().as_bytes(),
        cert,
        &input.device.sig,
        hash_of(&pw_envelope)?,
        hash_of(&key_envelope)?,
        (account_vault_id, personal_vault_id),
        vault_root_hash(&account_id, 0, &root)?,
        input.time,
    )?;
    let pinned = pr_crypto::h(genesis.hash_input());
    let state =
        ChainState::verify_full(core::slice::from_ref(&genesis), &pinned, &crate::Composite)?;
    let mut roots = VaultRoots::default();
    roots.add(&state, 0, &root)?;
    Ok(NewAccount {
        account_id,
        account_vault_id,
        personal_vault_id,
        roots,
        ask,
        urk,
        identity_sig,
        identity_kem,
        device: input.device,
        pw_envelope,
        key_envelope,
        k_auth,
        genesis,
        state,
    })
}

impl NewAccount {
    /// `CreateAccountRequest` for `POST /v1/accounts` (`spec/protocol.md`
    /// §5.1): this account's genesis entry, envelopes and `K_auth`, plus the
    /// two vault genesis commits that `pr-vault` builds with this account's
    /// first device. The request is run through `create-account-genesis`
    /// ([`checks::check_create_account`]) and through `pr-format`'s decode
    /// checks before it is returned, so the client never sends what the
    /// server would reject for a reason this side can see.
    ///
    /// # Errors
    /// [`AccountError::Rule`], [`AccountError::Decode`] (for example vault
    /// genesis commits that do not belong to this account),
    /// [`AccountError::Encode`].
    pub fn create_request(
        &self,
        invite_token: [u8; 32],
        account_vault: VaultGenesis,
        personal_vault: VaultGenesis,
    ) -> Result<CreateAccountRequest, AccountError> {
        let req = CreateAccountRequest {
            invite_token: Secret::new(invite_token),
            genesis_entry: self.genesis.clone(),
            pw_envelope: self.pw_envelope.clone(),
            key_envelope: self.key_envelope.clone(),
            k_auth: Secret::new(*self.k_auth.as_bytes()),
            account_vault,
            personal_vault,
        };
        checks::check_create_account(&req, &crate::Composite)?;
        // pr-format's structural checks run on decode; a round trip applies
        // them to what this side built.
        let _ = CreateAccountRequest::decode(&req.encode()?)?;
        Ok(req)
    }
}

/// Sign the next entry after the head and verify it against `state`.
///
/// # Errors
/// [`AccountError::Chain`] if the entry breaks a rule; signing errors.
pub fn append(
    state: &ChainState,
    payload: ChainPayload,
    signer: Option<Id16>,
    signers: &[&dyn EntrySigner],
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(SignedChainEntry, ChainState), AccountError> {
    let se = sign_entry(state.next_entry(payload, signer, time), signers)?;
    let next = state.extend(core::slice::from_ref(&se), check)?;
    Ok((se, next))
}

fn require_active(state: &ChainState, id: &Id16) -> Result<(), AccountError> {
    if state.is_active(id) {
        Ok(())
    } else {
        Err(AccountError::DeviceNotActive)
    }
}

/// `device_add`: an active device adds a paired device
/// (`spec/protocol.md` §9.1 step 5).
///
/// # Errors
/// [`AccountError::DeviceNotActive`] if the signer is not active;
/// [`AccountError::Chain`] (for example a device id already used).
pub fn device_add(
    state: &ChainState,
    signer: Signer<'_>,
    cert: DeviceCert,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(SignedChainEntry, ChainState), AccountError> {
    require_active(state, &signer.device_id)?;
    append(
        state,
        ChainPayload::DeviceAdd(Box::new(cert)),
        Some(signer.device_id),
        &[signer.key],
        time,
        check,
    )
}

/// `device_add_recovery`: a device enrolled with the kit or the recovery
/// code, signed by the current `IK_sig` only (`spec/protocol.md` §9.2).
///
/// # Errors
/// [`AccountError::Chain`] (the key is not the current `IK_sig`, the id is
/// already used, a rotation is half open).
pub fn device_add_recovery(
    state: &ChainState,
    ik_sig: &dyn EntrySigner,
    cert: DeviceCert,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(SignedChainEntry, ChainState), AccountError> {
    append(
        state,
        ChainPayload::DeviceAddRecovery(Box::new(cert)),
        None,
        &[ik_sig],
        time,
        check,
    )
}

/// `device_revoke` with the current vault heads (`spec/protocol.md` §5.2;
/// the server answers `HeadsStale` if they are not current).
///
/// # Errors
/// [`AccountError::DeviceNotActive`], [`AccountError::RevokeTarget`],
/// [`AccountError::Chain`].
pub fn device_revoke(
    state: &ChainState,
    signer: Signer<'_>,
    target: Id16,
    vault_heads: VaultHeads,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(SignedChainEntry, ChainState), AccountError> {
    require_active(state, &signer.device_id)?;
    if !state.is_active(&target) {
        return Err(AccountError::RevokeTarget);
    }
    append(
        state,
        ChainPayload::DeviceRevoke(DeviceRevokePayload {
            device_id: target,
            vault_heads,
        }),
        Some(signer.device_id),
        &[signer.key],
        time,
        check,
    )
}

/// `device_rename`: the signing device gives itself a new display name
/// (`spec/protocol.md` §5.2, SCR-10). Changes no key, epoch or vault head.
///
/// # Errors
/// [`AccountError::DeviceNotActive`]; [`AccountError::Encode`] for a name
/// that is not 1 … 64 bytes long; [`AccountError::Chain`].
pub fn device_rename(
    state: &ChainState,
    signer: Signer<'_>,
    name: &str,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(SignedChainEntry, ChainState), AccountError> {
    require_active(state, &signer.device_id)?;
    append(
        state,
        ChainPayload::DeviceRename(DeviceRenamePayload {
            device_id: signer.device_id,
            name: name.to_owned(),
        }),
        Some(signer.device_id),
        &[signer.key],
        time,
        check,
    )
}

/// `security_state`: the signed security level.
///
/// # Errors
/// [`AccountError::DeviceNotActive`], [`AccountError::Chain`] (a
/// `min_suite` above this client's suite).
pub fn security_state(
    state: &ChainState,
    signer: Signer<'_>,
    min_suite: u64,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(SignedChainEntry, ChainState), AccountError> {
    require_active(state, &signer.device_id)?;
    append(
        state,
        ChainPayload::SecurityState(SecurityStatePayload {
            min_suite,
            flags: 0,
        }),
        Some(signer.device_id),
        &[signer.key],
        time,
        check,
    )
}

/// A password or KDF change (`PUT /v1/account/envelope`): a new password
/// envelope for the same URK and ASK, its `pw_envelope_hash` entry and the
/// new `K_auth`. Also the last step of a recovery on an enrolled device
/// (ADR 0125).
///
/// # Errors
/// [`AccountError::DeviceNotActive`], [`AccountError::Chain`], crypto
/// errors.
#[allow(clippy::too_many_arguments, reason = "every input is needed")]
pub fn change_password(
    state: &ChainState,
    signer: Signer<'_>,
    urk: &Urk,
    ask: &AccountSecretKey,
    password: &dyn PasswordKey,
    kdf: KdfParams,
    envelope_version: u64,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(EnvelopeUpdateRequest, ChainState), AccountError> {
    require_active(state, &signer.device_id)?;
    let (pw_envelope, k_auth) = seal_pw_envelope(
        state.account_id(),
        urk,
        ask,
        password,
        kdf,
        time,
        envelope_version,
    )?;
    let (entry, next) = append(
        state,
        ChainPayload::PwEnvelopeHash(PwEnvelopeHashPayload {
            pw_envelope_hash: hash_of(&pw_envelope)?,
        }),
        Some(signer.device_id),
        &[signer.key],
        time,
        check,
    )?;
    let req = EnvelopeUpdateRequest {
        pw_envelope,
        k_auth: Secret::new(*k_auth.as_bytes()),
        entry,
    };
    checks::check_envelope_update(&req, check)?;
    Ok((req, next))
}

/// Set a recovery code (`PUT /v1/account/recovery`, R-01):
/// the recovery envelope, its `recovery_set` entry and `recovery_auth`.
///
/// # Errors
/// [`AccountError::DeviceNotActive`], [`AccountError::Chain`], crypto
/// errors.
pub fn set_recovery(
    state: &ChainState,
    signer: Signer<'_>,
    urk: &Urk,
    code: &RecoveryCode,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(RecoveryUpdateRequest, ChainState), AccountError> {
    require_active(state, &signer.device_id)?;
    let recovery_envelope = seal_recovery_envelope(state.account_id(), urk, code, time)?;
    let (entry, next) = append(
        state,
        ChainPayload::RecoverySet(RecoverySetPayload {
            recovery_envelope_hash: hash_of(&recovery_envelope)?,
        }),
        Some(signer.device_id),
        &[signer.key],
        time,
        check,
    )?;
    let req = RecoveryUpdateRequest {
        recovery_envelope,
        entry,
        recovery_auth: Secret::new(*code.recovery_auth()?.as_bytes()),
    };
    checks::check_recovery_update(&req, check)?;
    Ok((req, next))
}

/// `recovery_revoke`.
///
/// # Errors
/// [`AccountError::DeviceNotActive`], [`AccountError::Chain`].
pub fn revoke_recovery(
    state: &ChainState,
    signer: Signer<'_>,
    time: u64,
    check: &impl SignatureCheck,
) -> Result<(SignedChainEntry, ChainState), AccountError> {
    require_active(state, &signer.device_id)?;
    append(
        state,
        ChainPayload::RecoveryRevoke,
        Some(signer.device_id),
        &[signer.key],
        time,
        check,
    )
}

/// Apply a password change received from the server or another device:
/// `envelope-update-entry` and the entry against the verified chain.
///
/// # Errors
/// As [`checks::check_envelope_update`] and [`ChainState::extend`].
pub fn apply_envelope_update(
    state: &ChainState,
    req: &EnvelopeUpdateRequest,
    check: &impl SignatureCheck,
) -> Result<ChainState, AccountError> {
    checks::check_envelope_update(req, check)?;
    Ok(state.extend(core::slice::from_ref(&req.entry), check)?)
}

/// Apply a recovery update received from the server or another device.
///
/// # Errors
/// As [`checks::check_recovery_update`] and [`ChainState::extend`].
pub fn apply_recovery_update(
    state: &ChainState,
    req: &RecoveryUpdateRequest,
    check: &impl SignatureCheck,
) -> Result<ChainState, AccountError> {
    checks::check_recovery_update(req, check)?;
    Ok(state.extend(core::slice::from_ref(&req.entry), check)?)
}

/// What a kit login or a recovery login unlocks.
pub struct AccountKeys {
    /// The User Root Key.
    pub urk: Urk,
    /// `IK_sig`, needed to sign `device_add_recovery`.
    pub identity_sig: SigningKey,
    /// `IK_kem`.
    pub identity_kem: KemPrivateKey,
    /// The ASK from the key envelope.
    pub ask: AccountSecretKey,
    /// The vault roots: that of the URK and those the envelope hands on
    /// (SCR-22).
    pub roots: VaultRoots,
    /// The epochs for which the envelope has no matching root.
    pub wrong_roots: Vec<u32>,
}

impl core::fmt::Debug for AccountKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("AccountKeys(..)")
    }
}

fn account_keys(
    state: &ChainState,
    urk: Urk,
    ik: &IdentityKeys,
) -> Result<AccountKeys, AccountError> {
    let (roots, wrong_roots) = VaultRoots::from_envelope(state, &urk, ik)?;
    Ok(AccountKeys {
        urk,
        identity_sig: SigningKey::from_seed_bytes(ik.ik_sig_priv.expose())?,
        identity_kem: KemPrivateKey::from_seed(ik.ik_kem_priv.expose())?,
        ask: AccountSecretKey::from_bytes(ik.ask.expose()),
        roots,
        wrong_roots,
    })
}

/// The emergency-kit login (`spec/protocol.md` §9.2) on a chain verified
/// from the kit's Genesis hash ([`ChainState::verify_bootstrap`], further
/// pages with [`ChainState::verify_page`]): account check, password
/// envelope (anchored, KDF floor, then Argon2id), key envelope. Returns the
/// keys and `K_auth` for `POST /v1/auth/emergency-kit`.
///
/// # Errors
/// [`AccountError::AccountMismatch`], [`AccountError::EnvelopeNotAnchored`],
/// [`AccountError::WeakKdf`], [`AccountError::Decrypt`].
pub fn kit_login(
    kit: &EmergencyKit,
    state: &ChainState,
    pw_envelope: &PwEnvelope,
    key_envelope: &KeyEnvelope,
    password: &dyn PasswordKey,
) -> Result<(AccountKeys, SymmetricKey), AccountError> {
    if *state.account_id() != kit.account_id || *state.genesis_hash() != kit.genesis_hash {
        return Err(AccountError::AccountMismatch);
    }
    let Unlocked { urk, k_auth } =
        open_pw_envelope(state, pw_envelope, key_envelope, password, &kit.ask)?;
    let ik = open_key_envelope(state, key_envelope, &urk)?;
    Ok((account_keys(state, urk, &ik)?, k_auth))
}

/// The everyday unlock on an enrolled device (`spec/protocol.md` §4.1,
/// §4.2): the master password and the ASK from the device's secure slot open
/// the password envelope anchored in the verified chain (KDF floor checked
/// before Argon2id), the URK then opens the anchored key envelope. Returns
/// the account keys and `K_auth`.
///
/// # Errors
/// [`AccountError::AccountMismatch`], [`AccountError::EnvelopeNotAnchored`],
/// [`AccountError::WeakKdf`], [`AccountError::Decrypt`] (wrong password or
/// ASK).
pub fn password_unlock(
    state: &ChainState,
    pw_envelope: &PwEnvelope,
    key_envelope: &KeyEnvelope,
    password: &dyn PasswordKey,
    ask: &AccountSecretKey,
) -> Result<(AccountKeys, SymmetricKey), AccountError> {
    let Unlocked { urk, k_auth } =
        open_pw_envelope(state, pw_envelope, key_envelope, password, ask)?;
    let ik = open_key_envelope(state, key_envelope, &urk)?;
    Ok((account_keys(state, urk, &ik)?, k_auth))
}

/// The recovery login's key part (`spec/protocol.md` §4.4): the recovery
/// envelope valid at the head opens with the code, then the anchored key
/// envelope with the URK.
///
/// # Errors
/// [`AccountError::RecoveryNotValid`], [`AccountError::Decrypt`],
/// [`AccountError::EnvelopeNotAnchored`].
pub fn recovery_unlock(
    state: &ChainState,
    recovery_envelope: &RecoveryEnvelope,
    key_envelope: &KeyEnvelope,
    code: &RecoveryCode,
) -> Result<AccountKeys, AccountError> {
    let urk = open_recovery_envelope(state, recovery_envelope, code)?;
    let ik = open_key_envelope(state, key_envelope, &urk)?;
    account_keys(state, urk, &ik)
}

/// The account's keys from the URK alone (an unlocked device): the anchored
/// key envelope.
///
/// # Errors
/// As [`open_key_envelope`].
pub fn unlock_identity(
    state: &ChainState,
    key_envelope: &KeyEnvelope,
    urk: Urk,
) -> Result<AccountKeys, AccountError> {
    let ik = open_key_envelope(state, key_envelope, &urk)?;
    account_keys(state, urk, &ik)
}

/// The kit of an account at the verified head.
///
/// # Errors
/// [`crate::LinkError::ServerUrl`] as [`AccountError::Link`].
pub fn emergency_kit(
    state: &ChainState,
    server_urls: Vec<String>,
    server_id: Hash32,
    ask: &AccountSecretKey,
) -> Result<EmergencyKit, AccountError> {
    crate::kit::check_server_urls(&server_urls)?;
    Ok(EmergencyKit {
        server_urls,
        server_id,
        account_id: *state.account_id(),
        genesis_hash: *state.genesis_hash(),
        ask: AccountSecretKey::from_bytes(ask.expose()),
    })
}
