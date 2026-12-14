// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Smoke test of the client path with real signatures (`Composite`): create
//! an account, build `CreateAccountRequest`, unlock with password and ASK,
//! add and revoke a device, verify the whole chain from the pinned genesis
//! hash, and log in with the emergency kit.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "a failed expectation is a test failure"
)]

mod common;

use std::collections::BTreeMap;

use pr_account::{
    AccountError, AccountSecretKey, ChainState, Composite, DeviceKeys, EmergencyKit,
    NewAccountInput, Password, device_add, device_revoke, emergency_kit, kit_login, new_account,
    password_unlock,
};
use pr_format::{VaultGenesis, VaultHead, VaultHeads, Wire};
use pr_vault::{Author, Changes, VaultState, build_commit};

use common::{T0, fast_kdf};

fn genesis(vault_id: [u8; 16], author: &Author<'_>) -> VaultGenesis {
    let built = build_commit(
        &VaultState::empty(vault_id),
        Changes {
            records: Vec::new(),
            purged: Vec::new(),
            epoch: 0,
            time: T0,
            author,
        },
    )
    .unwrap();
    VaultGenesis {
        commit: built.commit,
        records: built.records,
    }
}

#[test]
fn create_unlock_devices_kit() {
    let password = Password::from_nfkc("correct horse battery staple".into());
    let acc = new_account(NewAccountInput {
        device: DeviceKeys::generate().unwrap(),
        device_name: "Laptop".into(),
        platform: "macos".into(),
        password: &password,
        kdf: fast_kdf(),
        time: T0,
    })
    .unwrap();
    assert_eq!(acc.state.head_seq(), 0);

    // CreateAccountRequest with both vault genesis commits from pr-vault.
    let author = Author {
        account_id: acc.account_id,
        device_id: acc.device.device_id,
        chain_seq: 0,
        key: &acc.device.sig,
    };
    let personal_vault_id = pr_account::random_id().unwrap();
    let req = acc
        .create_request(
            [7; 32],
            genesis(acc.account_vault_id, &author),
            genesis(personal_vault_id, &author),
        )
        .unwrap();
    let bytes = req.encode().unwrap();
    assert!(pr_format::CreateAccountRequest::decode(&bytes).is_ok());
    // Vault genesis commits in the wrong slots are refused.
    assert!(
        acc.create_request(
            [7; 32],
            genesis(personal_vault_id, &author),
            genesis(acc.account_vault_id, &author),
        )
        .is_err()
    );

    // Everyday unlock: password + ASK from the secure slot.
    let ask_text = acc.ask.to_text();
    let ask = AccountSecretKey::from_typed(&ask_text).unwrap();
    let (keys, k_auth) = password_unlock(
        &acc.state,
        &acc.pw_envelope,
        &acc.key_envelope,
        &password,
        &ask,
    )
    .unwrap();
    assert_eq!(k_auth.as_bytes(), acc.k_auth.as_bytes());
    assert_eq!(
        keys.identity_sig.verifying_key().as_bytes(),
        acc.state.ik_sig_pub()
    );
    assert!(keys.ask.ct_eq(&acc.ask));
    let wrong = Password::from_nfkc("wrong".into());
    assert!(matches!(
        password_unlock(
            &acc.state,
            &acc.pw_envelope,
            &acc.key_envelope,
            &wrong,
            &ask
        ),
        Err(AccountError::Decrypt)
    ));

    // A second device is added and revoked by the first.
    let phone = DeviceKeys::generate().unwrap();
    let (add, st1) = device_add(
        &acc.state,
        acc.device.signer(),
        phone.cert("Phone", "ios").unwrap(),
        T0 + 1,
        &Composite,
    )
    .unwrap();
    assert!(st1.is_active(&phone.device_id));
    let heads = VaultHeads(BTreeMap::from([(
        acc.account_vault_id,
        VaultHead {
            counter: 0,
            commit_hash: pr_vault::commit_hash(&req.account_vault.commit),
        },
    )]));
    let (revoke, st2) = device_revoke(
        &st1,
        acc.device.signer(),
        phone.device_id,
        heads,
        T0 + 2,
        &Composite,
    )
    .unwrap();
    assert!(!st2.is_active(&phone.device_id));
    assert!(st2.is_active(&acc.device.device_id));

    // A fresh client verifies the whole chain from the pinned genesis hash.
    let chain = vec![acc.genesis.clone(), add, revoke];
    let pinned = *acc.state.genesis_hash();
    let fresh = ChainState::verify_full(&chain, &pinned, &Composite).unwrap();
    assert_eq!(fresh.head(), st2.head());
    // A chain with a dropped entry does not verify.
    assert!(
        ChainState::verify_full(&[chain[0].clone(), chain[2].clone()], &pinned, &Composite)
            .is_err()
    );

    // Emergency kit: link round trip, then the kit login.
    let kit = emergency_kit(
        &fresh,
        vec!["https://passreach.example".into()],
        [9; 32],
        &acc.ask,
    )
    .unwrap();
    let link = kit.link().unwrap();
    let kit2 = EmergencyKit::from_link(&link).unwrap();
    let (keys2, k_auth2) = kit_login(
        &kit2,
        &fresh,
        &acc.pw_envelope,
        &acc.key_envelope,
        &password,
    )
    .unwrap();
    assert_eq!(k_auth2.as_bytes(), acc.k_auth.as_bytes());
    assert_eq!(
        keys2.identity_kem.public_key().as_bytes(),
        fresh.ik_kem_pub()
    );
}
