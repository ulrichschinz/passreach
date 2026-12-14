// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Raw bytes as each structure pr-account checks: a chain page against
//! honest local states, a bootstrap response from the pinned genesis, one
//! signed entry, the request bodies with handed-off rules, envelopes and a
//! rotation grant against the verified chain, and the kit link and ASK
//! text.
//!
//! Oracles: nothing panics; anything accepted agrees with the honest chain
//! (every honest entry carries a placeholder signature only its content
//! yields, so an accepted state is an honest state); text that parses
//! prints back to the same text.

#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use pr_account::{
    AccountSecretKey, ChainState, EmergencyKit, RecoveryCode, accept_rekey_grant, apply_rekey,
    check_pw_envelope, checks, open_key_envelope, open_recovery_envelope,
};
use pr_account_fuzz::{SIG, fixture};
use pr_crypto::{KemPrivateKey, SymmetricKey};
use pr_format::{
    BootstrapResponse, ChainListResponse, CreateAccountRequest, EnvelopeUpdateRequest, KeyEnvelope,
    PwEnvelope, RecoveryEnvelope, RecoveryUpdateRequest, RekeyRequest, RestoreUploadRequest,
    SignedChainEntry, StoredGrant, Wire,
};

/// Honest local states the pages are tried against.
const LOCAL: [usize; 5] = [0, 3, 7, 8, 16];

fn kem() -> &'static KemPrivateKey {
    static K: OnceLock<KemPrivateKey> = OnceLock::new();
    K.get_or_init(|| KemPrivateKey::from_seed(&[1; 32]).unwrap())
}

/// An accepted state must be the honest state at its head.
fn honest(st: &ChainState) {
    let f = fixture();
    let i = usize::try_from(st.head_seq()).unwrap();
    assert_eq!(st, &f.states[i], "accepted a state off the honest chain");
}

fuzz_target!(|data: &[u8]| {
    let Some((&mode, bytes)) = data.split_first() else {
        return;
    };
    let f = fixture();
    let last = f.states.last().unwrap();
    match mode % 9 {
        0 => {
            if let Ok(page) = ChainListResponse::decode(bytes) {
                let _ = checks::check_chain_page(&page.entries, Some(&page.head), &SIG);
                for i in LOCAL {
                    if let Ok((st, _)) = f.states[i].verify_page(&page.entries, &page.head, &SIG) {
                        honest(&st);
                    }
                }
                if let Ok((st, _)) =
                    ChainState::verify_full_page(&page.entries, &page.head, &f.genesis, &SIG)
                {
                    honest(&st);
                }
                for i in LOCAL {
                    let _ = f.states[i].check_head(&page.head);
                    let _ = f.states[i].require_at_least(&page.head);
                }
            }
        }
        1 => {
            if let Ok(resp) = BootstrapResponse::decode(bytes) {
                let _ = checks::check_bootstrap(&resp, &SIG);
                if let Ok((st, _)) = ChainState::verify_bootstrap(&resp, &f.genesis, &SIG) {
                    honest(&st);
                    let _ = check_pw_envelope(&st, &resp.pw_envelope);
                    let _ = open_key_envelope(
                        &st,
                        &resp.key_envelope,
                        &SymmetricKey::from_bytes(&[2; 32]),
                    );
                }
            }
        }
        2 => {
            if let Ok(se) = SignedChainEntry::decode(bytes) {
                let _ = checks::check_signed_entry(&se, &SIG);
                for i in LOCAL {
                    if let Ok(st) = f.states[i].extend(std::slice::from_ref(&se), &SIG) {
                        honest(&st);
                    }
                }
            }
        }
        3 => {
            if let Ok(req) = RekeyRequest::decode(bytes) {
                let _ = checks::check_rekey_request(&req, &SIG);
                for i in LOCAL {
                    if let Ok(st) = apply_rekey(&f.states[i], &req, &SIG) {
                        honest(&st);
                    }
                }
            }
        }
        4 => {
            if let Ok(req) = RestoreUploadRequest::decode(bytes) {
                let _ = checks::check_restore_upload(&req, &SIG);
            }
        }
        5 => {
            if let Ok(req) = EnvelopeUpdateRequest::decode(bytes) {
                let _ = checks::check_envelope_update(&req, &SIG);
                if let Ok(st) = pr_account::apply_envelope_update(last, &req, &SIG) {
                    honest(&st);
                }
            }
            if let Ok(req) = RecoveryUpdateRequest::decode(bytes) {
                let _ = checks::check_recovery_update(&req, &SIG);
            }
            if let Ok(req) = CreateAccountRequest::decode(bytes) {
                let _ = checks::check_create_account(&req, &SIG);
            }
        }
        6 => {
            if let Ok(text) = std::str::from_utf8(bytes) {
                if let Ok(kit) = EmergencyKit::from_link(text) {
                    assert_eq!(kit.link().unwrap().as_str(), text);
                }
                if let Ok(k) = AccountSecretKey::from_text(text) {
                    assert_eq!(k.to_text().as_str(), text);
                }
                if let Ok(k) = AccountSecretKey::from_compact(text) {
                    assert_eq!(k.to_compact().as_str(), text);
                }
                let _ = AccountSecretKey::from_typed(text);
            }
        }
        7 => {
            if let Ok(env) = PwEnvelope::decode(bytes) {
                let _ = check_pw_envelope(last, &env);
                let _ = pr_account::envelope_kdf(&env);
            }
            if let Ok(env) = KeyEnvelope::decode(bytes) {
                let _ = open_key_envelope(last, &env, &SymmetricKey::from_bytes(&[2; 32]));
            }
            if let Ok(env) = RecoveryEnvelope::decode(bytes) {
                let _ = open_recovery_envelope(last, &env, &RecoveryCode::from_bytes(&[3; 32]));
            }
        }
        _ => {
            if let Ok(g) = StoredGrant::decode(bytes) {
                let ke = KeyEnvelope {
                    account_id: *last.account_id(),
                    epoch: last.epoch(),
                    sealed_identity: pr_format::Sealed {
                        commit: [0; 32],
                        nonce: [0; 24],
                        ct: vec![0; 182],
                    },
                };
                for own_epoch in [0, 1] {
                    let r = accept_rekey_grant(
                        last,
                        &pr_account_fuzz::device_id(1),
                        kem(),
                        own_epoch,
                        &g,
                        &ke,
                    );
                    assert!(r.is_err(), "a grant opened without its key envelope");
                }
            }
        }
    }
});
