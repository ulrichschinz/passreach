// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `Passkeys` on the real client (C-11): the authenticator of
//! `pr_vault::passkey` behind the ADR 0570 contract.
//!
//! - The vault must be unlocked; items in the trash are never used.
//! - UV is set only when the request carries a valid access proof (master
//!   password); the "confirm again" window never sets it. A request with
//!   `UserVerification::Required` and no proof fails with
//!   `RepromptRequired`, as does an item with `reprompt` without a proof.
//! - rpId: HTTPS only; the origin's host must equal the rpId or be below it,
//!   and the rpId must have at least two labels. The full Public Suffix List
//!   check is the browser bridge's (E-09).
//! - A registration never replaces a stored passkey unless the request names
//!   it (`replace`, SCR-17).
//! - The signed client data is [`pr_vault::passkey::client_data_json`] over
//!   the request's challenge and the origin; the bridge rebuilds the same
//!   bytes for the page.

use pr_format::{Field, ItemBody, KnownKind, Uri};
use pr_vault::passkey::{self, Confirmation};

use super::items::{get_body, random_field_id, summary};
use super::{RealClient, internal, now_secs};
use crate::model::would_replace;
use crate::*;

type PSecret = pr_format::SecretString;

fn check_rp(rp_id: &str, origin: &Origin) -> ClientResult<()> {
    let host = origin.host();
    let below = host
        .strip_suffix(rp_id)
        .is_some_and(|rest| rest.ends_with('.'));
    let ok = origin.is_https() && rp_id.contains('.') && (host == rp_id || below);
    if ok {
        Ok(())
    } else {
        Err(ClientError::invalid("rpId", InvalidReason::NotAllowed))
    }
}

fn pk_err(e: passkey::PasskeyError) -> ClientError {
    match e {
        passkey::PasskeyError::InvalidRpId | passkey::PasskeyError::RpMismatch => {
            ClientError::invalid("rpId", InvalidReason::NotAllowed)
        }
        passkey::PasskeyError::InvalidUser => {
            ClientError::invalid("userHandle", InvalidReason::OutOfRange)
        }
        passkey::PasskeyError::NoSupportedAlgorithm => {
            ClientError::invalid("algorithm", InvalidReason::NotAllowed)
        }
        passkey::PasskeyError::Excluded => ClientError::InvalidState {
            reason: "a passkey for this account already exists".to_owned(),
        },
        other => internal(other),
    }
}

fn is_trashed(b: &ItemBody) -> bool {
    b.trashed_at.flatten().is_some()
}

impl RealClient {
    /// Checks a proof carried by a ceremony; `Ok(true)` if the user is
    /// verified. Only the master password is accepted on this client so far.
    async fn passkey_uv(
        &self,
        proof: Option<AccessProof>,
        wish: UserVerification,
    ) -> ClientResult<bool> {
        let Some(proof) = proof else {
            if wish == UserVerification::Required {
                return Err(ClientError::RepromptRequired);
            }
            return Ok(false);
        };
        let AccessProof::Password(pw) = proof else {
            return Err(ClientError::invalid("proof", InvalidReason::NotAllowed));
        };
        let (salt, kdf) = self.with_account(|a| {
            pr_account::check_pw_envelope(&a.chain, &a.pw_envelope).map_err(internal)?;
            let kdf = pr_account::envelope_kdf(&a.pw_envelope).map_err(internal)?;
            Ok((a.pw_envelope.salt, kdf))
        })?;
        let pw = super::derive_password(self.platform(), &pw, salt, &kdf).await?;
        self.with_account(|a| {
            pr_account::open_pw_envelope(&a.chain, &a.pw_envelope, &pw, &a.ask)
                .map(|_| ())
                .map_err(|e| match e {
                    pr_account::AccountError::Decrypt => ClientError::WrongPassword { attempts: 1 },
                    other => internal(other),
                })
        })?;
        Ok(true)
    }

    pub(super) fn passkeys_list_impl(
        &self,
        rp_id: &str,
        origin: &Origin,
    ) -> ClientResult<Vec<PasskeyCandidate>> {
        check_rp(rp_id, origin)?;
        self.read_items(|r| {
            let mut out = Vec::new();
            for (id, b) in r.visible().filter(|(_, b)| !is_trashed(b)) {
                for p in passkey::matching(b.passkeys.as_deref().unwrap_or_default(), rp_id, &[]) {
                    out.push(PasskeyCandidate {
                        item: summary(id, b),
                        credential_id: passkey::base64url(p.credential_id.expose()),
                        user_name: p.user_name.expose().to_owned(),
                        user_handle: p.user_handle.expose().to_vec(),
                    });
                }
            }
            Ok(out)
        })
    }

    pub(super) async fn passkeys_create_impl(
        &self,
        request: PasskeyCreateRequest,
        origin: Origin,
    ) -> ClientResult<PasskeyCreated> {
        check_rp(&request.rp_id, &origin)?;
        if request.challenge.is_empty() {
            return Err(ClientError::invalid("challenge", InvalidReason::Empty));
        }
        if request.user_handle.is_empty() {
            return Err(ClientError::invalid("userHandle", InvalidReason::Empty));
        }
        // Fail early if locked, before asking for the KDF.
        self.read_items(|_| Ok(()))?;
        let uv = self
            .passkey_uv(request.proof.clone(), request.user_verification)
            .await?;
        let cdj = passkey::client_data_json(true, &request.challenge, &origin.to_url())
            .ok_or_else(|| ClientError::invalid("origin", InvalidReason::Malformed))?;
        let cdh = pr_crypto::webauthn::sha256(&cdj);
        let now = now_secs();
        let confirmation = if uv {
            Confirmation::verified()
        } else {
            Confirmation::presence()
        };
        let r = self.write_items(|r| {
            if let Some(id) = &request.item_id {
                let (_, b) = get_body(r, id)?;
                if is_trashed(&b) {
                    return Err(ClientError::InvalidState {
                        reason: "item is in the trash".to_owned(),
                    });
                }
                if b.reprompt.unwrap_or(false) && !uv {
                    return Err(ClientError::RepromptRequired);
                }
                // Checked in the same step as the write: a passkey that a
                // sync brought in after the user was asked is not replaced.
                let unconfirmed = b.passkeys.as_deref().unwrap_or_default().iter().any(|p| {
                    p.rp_id.expose() == request.rp_id
                        && p.user_handle.expose() == request.user_handle
                        && !request
                            .replace
                            .contains(&passkey::base64url(p.credential_id.expose()))
                });
                if unconfirmed {
                    return Err(would_replace());
                }
            }
            let req = passkey::CreateRequest {
                rp_id: &request.rp_id,
                user_handle: &request.user_handle,
                user_name: if request.user_name.is_empty() {
                    &request.rp_id
                } else {
                    &request.user_name
                },
                display_name: None,
                client_data_hash: &cdh,
                // The frozen request carries neither `pubKeyCredParams` nor
                // `excludeCredentials` (ADR 0570): ES256, which every RP
                // accepts, and no exclude list.
                algorithms: &[],
                exclude_credentials: &[],
            };
            let created = passkey::create(&req, &[], confirmation, now).map_err(pk_err)?;
            let item_id = match &request.item_id {
                Some(id) => {
                    let (_, mut b) = get_body(r, id)?;
                    passkey::store(&mut b, created.passkey);
                    b.modified_at = now;
                    r.edit(&id.to_bytes(), b).map_err(internal)?;
                    id.clone()
                }
                None => {
                    let name = if request.rp_name.trim().is_empty() {
                        request.rp_id.as_str()
                    } else {
                        request.rp_name.as_str()
                    };
                    let mut b = ItemBody::new("login".to_owned(), PSecret::from(name), now, now);
                    if !request.user_name.is_empty() {
                        b.fields = Some(vec![Field {
                            field_id: random_field_id()?,
                            kind: pr_format::FieldKind::Known(KnownKind::Username),
                            label: PSecret::from("Username"),
                            value: pr_format::FieldValue::Text(PSecret::from(
                                request.user_name.as_str(),
                            )),
                            sensitive: false,
                            section: None,
                            unknown: Default::default(),
                        }]);
                    }
                    b.uris = Some(vec![Uri {
                        uri: PSecret::from(origin.to_url().as_str()),
                        match_mode: None,
                        unknown: Default::default(),
                    }]);
                    passkey::store(&mut b, created.passkey);
                    ItemId::from_bytes(r.create(b).map_err(internal)?)
                }
            };
            Ok(PasskeyCreated {
                item_id,
                credential_id: passkey::base64url(&created.credential_id),
                public_key: created.public_key_cose,
                authenticator_data: created.authenticator_data,
            })
        });
        self.saved(r).await
    }

    pub(super) async fn passkeys_get_impl(
        &self,
        request: PasskeyGetRequest,
        origin: Origin,
    ) -> ClientResult<PasskeyAssertion> {
        check_rp(&request.rp_id, &origin)?;
        let cred = passkey::base64url_decode(&request.credential_id)
            .ok_or_else(|| ClientError::invalid("credentialId", InvalidReason::Malformed))?;
        let find = |r: &pr_vault::Replica| -> ClientResult<(bool, pr_format::Passkey)> {
            r.visible()
                .filter(|(_, b)| !is_trashed(b))
                .find_map(|(_, b)| {
                    let list = b.passkeys.as_deref().unwrap_or_default();
                    passkey::matching(list, &request.rp_id, &[&cred])
                        .first()
                        .map(|p| (b.reprompt.unwrap_or(false), (*p).clone()))
                })
                .ok_or(ClientError::not_found(NotFoundKind::Passkey))
        };
        // Not found and locked fail before the KDF runs.
        self.read_items(|r| find(r).map(|_| ()))?;
        let uv = self
            .passkey_uv(request.proof.clone(), request.user_verification)
            .await?;
        let (reprompt, pk) = self.read_items(|r| find(r))?;
        if reprompt && !uv {
            return Err(ClientError::RepromptRequired);
        }
        let cdj = passkey::client_data_json(false, &request.challenge, &origin.to_url())
            .ok_or_else(|| ClientError::invalid("origin", InvalidReason::Malformed))?;
        let cdh = pr_crypto::webauthn::sha256(&cdj);
        let confirmation = if uv {
            Confirmation::verified()
        } else {
            Confirmation::presence()
        };
        let a = passkey::get_assertion(&pk, &request.rp_id, &cdh, confirmation).map_err(pk_err)?;
        Ok(PasskeyAssertion {
            credential_id: passkey::base64url(&a.credential_id),
            user_handle: a.user_handle,
            authenticator_data: a.authenticator_data,
            signature: a.signature,
        })
    }
}
