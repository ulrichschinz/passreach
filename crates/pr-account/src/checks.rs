// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The rule parts `pr-format` hands off to C-03 (ADR 0521,
//! `tools/vectors/handed-off-rules.json`), as checks on one decoded
//! structure: hash links, envelope hashes and the signatures an entry
//! carries about itself. Where a page starts at genesis the whole history is
//! verified too ([`ChainState::verify_full`]).
//!
//! A client that holds a verified chain uses [`ChainState::verify_page`] and
//! the `apply_*` methods instead, which run these checks and the history
//! rules against its own state.

use pr_crypto::h;
use pr_format::{
    BootstrapResponse, ChainHead, ChainPayload, CreateAccountRequest, EnvelopeUpdateRequest,
    RecoveryUpdateRequest, RekeyRequest, RestoreUploadRequest, Rule, SignedChainEntry, Wire,
};

use crate::chain::ChainState;
use crate::error::{AccountError, ChainError, ChainRule};
use crate::sig::SignatureCheck;

/// `H(enc(value))`, the hash the chain stores for an envelope.
///
/// # Errors
/// [`AccountError::Encode`] if the value cannot be encoded.
pub fn hash_of<T: Wire>(value: &T) -> Result<[u8; 32], AccountError> {
    Ok(h(&value.encode()?))
}

/// The signatures an entry carries about itself (`chain-signature`): the
/// genesis entry by the `IK_sig_pub` and the first `DK_sig_pub` of its
/// payload, and the new-IK signature of `identity_rotate` by the
/// `IK_sig_pub` of its payload. The other signatures need the chain.
///
/// # Errors
/// [`ChainRule::Signature`].
pub fn check_signed_entry(
    se: &SignedChainEntry,
    sig: &impl SignatureCheck,
) -> Result<(), AccountError> {
    let e = se.entry();
    let by = |i: usize, key: &[u8]| {
        se.signatures
            .get(i)
            .is_some_and(|s| sig.verify(key, pr_crypto::labels::CHAIN, se.hash_input(), &s.0))
    };
    let ok = se.signatures.len() == e.payload.signature_count()
        && match &e.payload {
            ChainPayload::Genesis(g) => by(0, &g.ik_sig_pub) && by(1, &g.device.sig_pub),
            ChainPayload::IdentityRotate(p) => by(2, &p.ik_sig_pub),
            _ => true,
        };
    if ok {
        Ok(())
    } else {
        Err(ChainError::new(ChainRule::Signature, e.seq).into())
    }
}

/// A chain page on its own (`ChainListResponse`, `RestoreUploadRequest`
/// entries, `BootstrapResponse` chain): the self-signatures of every entry,
/// the `prev_hash` link between consecutive entries (`chain-page-linked`),
/// the head hash when the head is the last delivered entry
/// (`chain-head-hash`), and, if the page starts at genesis, the whole
/// history (signers, current IK, devices, rotation order).
///
/// # Errors
/// The first broken rule.
pub fn check_chain_page(
    entries: &[SignedChainEntry],
    head: Option<&ChainHead>,
    sig: &impl SignatureCheck,
) -> Result<(), AccountError> {
    for se in entries {
        check_signed_entry(se, sig)?;
    }
    for pair in entries.windows(2) {
        let [a, b] = pair else { continue };
        let (ea, eb) = (a.entry(), b.entry());
        if eb.account_id != ea.account_id {
            return Err(ChainError::new(ChainRule::AccountMismatch, eb.seq).into());
        }
        if Some(eb.seq) != ea.seq.checked_add(1) {
            return Err(ChainError::new(ChainRule::Gap, eb.seq).into());
        }
        if eb.prev_hash != h(a.hash_input()) {
            return Err(ChainError::new(ChainRule::PageLinked, eb.seq).into());
        }
    }
    if let Some(first) = entries.first()
        && first.entry().seq == 0
    {
        ChainState::verify_full(entries, &h(first.hash_input()), sig)?;
    }
    if let (Some(head), Some(last)) = (head, entries.last())
        && head.seq == last.entry().seq
        && head.entry_hash != h(last.hash_input())
    {
        return Err(ChainError::new(ChainRule::HeadHash, head.seq).into());
    }
    Ok(())
}

/// The chain page of a `BootstrapResponse` ([`check_chain_page`]; the
/// response names only the head `seq`).
///
/// # Errors
/// As [`check_chain_page`].
pub fn check_bootstrap(
    resp: &BootstrapResponse,
    sig: &impl SignatureCheck,
) -> Result<(), AccountError> {
    check_chain_page(&resp.chain, None, sig)
}

/// `envelope-update-entry`: the entry's `pw_envelope_hash` is
/// `H(enc(PwEnvelope))`.
///
/// # Errors
/// [`AccountError::Rule`] with [`Rule::EnvelopeUpdateEntry`].
pub fn check_envelope_update(
    req: &EnvelopeUpdateRequest,
    sig: &impl SignatureCheck,
) -> Result<(), AccountError> {
    check_signed_entry(&req.entry, sig)?;
    let e = req.entry.entry();
    match &e.payload {
        ChainPayload::PwEnvelopeHash(p)
            if p.pw_envelope_hash == hash_of(&req.pw_envelope)?
                && e.account_id == req.pw_envelope.account_id =>
        {
            Ok(())
        }
        _ => Err(AccountError::Rule(Rule::EnvelopeUpdateEntry)),
    }
}

/// `recovery-update-entry`: the entry's `recovery_envelope_hash` is
/// `H(enc(RecoveryEnvelope))`.
///
/// # Errors
/// [`AccountError::Rule`] with [`Rule::RecoveryUpdateEntry`].
pub fn check_recovery_update(
    req: &RecoveryUpdateRequest,
    sig: &impl SignatureCheck,
) -> Result<(), AccountError> {
    check_signed_entry(&req.entry, sig)?;
    let e = req.entry.entry();
    match &e.payload {
        ChainPayload::RecoverySet(p)
            if p.recovery_envelope_hash == hash_of(&req.recovery_envelope)?
                && e.account_id == req.recovery_envelope.account_id =>
        {
            Ok(())
        }
        _ => Err(AccountError::Rule(Rule::RecoveryUpdateEntry)),
    }
}

/// `rekey-atomic` (`prev_hash` of `identity_rotate` is `H(embedded bytes of
/// rotation_begin)`) and `rekey-entry` (the envelope hashes of
/// `identity_rotate`).
///
/// # Errors
/// [`AccountError::Rule`] with [`Rule::RekeyAtomic`] or [`Rule::RekeyEntry`].
pub fn check_rekey_request(
    req: &RekeyRequest,
    sig: &impl SignatureCheck,
) -> Result<(), AccountError> {
    check_signed_entry(&req.rotation_begin, sig)?;
    check_signed_entry(&req.identity_rotate, sig)?;
    let (rb, ir) = (req.rotation_begin.entry(), req.identity_rotate.entry());
    if ir.prev_hash != h(req.rotation_begin.hash_input()) || Some(ir.seq) != rb.seq.checked_add(1) {
        return Err(AccountError::Rule(Rule::RekeyAtomic));
    }
    let (ChainPayload::RotationBegin(_), ChainPayload::IdentityRotate(p)) =
        (&rb.payload, &ir.payload)
    else {
        return Err(AccountError::Rule(Rule::RekeyEntry));
    };
    if p.pw_envelope_hash != hash_of(&req.pw_envelope)?
        || p.key_envelope_hash != hash_of(&req.key_envelope)?
        || p.epoch != req.key_envelope.epoch
        || ir.account_id != req.pw_envelope.account_id
        || ir.account_id != req.key_envelope.account_id
    {
        return Err(AccountError::Rule(Rule::RekeyEntry));
    }
    Ok(())
}

/// A restore re-upload (ADR 0120): the entries as a page
/// ([`check_chain_page`]) and `restore-envelope`: every uploaded envelope is
/// H-equal to the one the latest uploaded entry names, and an envelope is
/// uploaded exactly when one is named.
///
/// # Errors
/// As [`check_chain_page`]; [`AccountError::Rule`] with
/// [`Rule::RestoreEnvelope`].
pub fn check_restore_upload(
    req: &RestoreUploadRequest,
    sig: &impl SignatureCheck,
) -> Result<(), AccountError> {
    check_chain_page(&req.entries, None, sig)?;
    let (mut pw, mut key, mut recovery) = (None, None, None);
    for se in &req.entries {
        match &se.entry().payload {
            ChainPayload::Genesis(g) => {
                pw = Some(g.pw_envelope_hash);
                key = Some(g.key_envelope_hash);
            }
            ChainPayload::PwEnvelopeHash(p) => pw = Some(p.pw_envelope_hash),
            ChainPayload::IdentityRotate(p) => {
                pw = Some(p.pw_envelope_hash);
                key = Some(p.key_envelope_hash);
                recovery = None;
            }
            ChainPayload::RecoverySet(p) => recovery = Some(p.recovery_envelope_hash),
            ChainPayload::RecoveryRevoke => recovery = None,
            _ => {}
        }
    }
    let same = |named: Option<[u8; 32]>, got: Option<[u8; 32]>| named == got;
    let got_pw = req.pw_envelope.as_ref().map(hash_of).transpose()?;
    let got_key = req.key_envelope.as_ref().map(hash_of).transpose()?;
    let got_recovery = req.recovery_envelope.as_ref().map(hash_of).transpose()?;
    if same(pw, got_pw) && same(key, got_key) && same(recovery, got_recovery) {
        Ok(())
    } else {
        Err(AccountError::Rule(Rule::RestoreEnvelope))
    }
}

/// `create-account-genesis`: the genesis entry's self-signatures and its
/// `pw_envelope_hash` and `key_envelope_hash` are `H(enc(envelope))` of the
/// uploaded envelopes. The vault genesis commits are `pr-vault`'s.
///
/// # Errors
/// [`ChainRule::Signature`]; [`AccountError::Rule`] with
/// [`Rule::CreateAccountGenesis`].
pub fn check_create_account(
    req: &CreateAccountRequest,
    sig: &impl SignatureCheck,
) -> Result<(), AccountError> {
    check_signed_entry(&req.genesis_entry, sig)?;
    let e = req.genesis_entry.entry();
    match &e.payload {
        ChainPayload::Genesis(g)
            if g.pw_envelope_hash == hash_of(&req.pw_envelope)?
                && g.key_envelope_hash == hash_of(&req.key_envelope)?
                && e.account_id == req.pw_envelope.account_id
                && e.account_id == req.key_envelope.account_id
                && req.key_envelope.epoch == 0 =>
        {
            Ok(())
        }
        _ => Err(AccountError::Rule(Rule::CreateAccountGenesis)),
    }
}
