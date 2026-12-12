// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! `POST /v1/accounts`.

use pr_mock_server::cbor::{Value, encode};

use crate::fixtures::{Account, b, zero_signed};
use crate::harness::{Cap, Env};
use crate::require;
use crate::sample::{Sample, vb, vv};

#[tokio::test]
async fn create_account_from_the_vector() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let s = Sample::create(&env).await;
    // Both vaults exist with their genesis heads.
    let acc = s.client.get("/v1/account").await.ok("AccountResponse");
    let vaults = acc.get(3).and_then(Value::as_array).unwrap();
    assert_eq!(vaults.len(), 2);
    assert_eq!(vaults[0].get(2).and_then(Value::as_text), Some("account"));
    assert_eq!(vaults[1].get(2).and_then(Value::as_text), Some("personal"));
    // The chain head is the genesis entry.
    let head = acc.get(2).unwrap();
    assert_eq!(head.at(0).and_then(Value::as_uint), Some(0));
}

#[tokio::test]
async fn invite_is_single_use() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    Sample::create(&env).await;
    let r = env
        .client()
        .post("/v1/accounts", &vb("CreateAccountRequest", "basic"))
        .await;
    r.err("InviteUsed");
}

#[tokio::test]
async fn unknown_invite_is_invalid() {
    let env = Env::start().await;
    require!(env, Cap::PlaceholderSigs);
    let acc = Account::build();
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&[9; 32]))
        .await
        .err("InviteInvalid");
}

#[tokio::test]
async fn zero_signature_on_genesis_is_bad_signature() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let acc = Account::build();
    let invite = env.invite(None).await;
    let mut req = acc.create_request(&invite);
    if let Value::Map(entries) = &mut req {
        entries[1].1 = zero_signed(&acc.chain[0]);
    }
    env.client()
        .post_v("/v1/accounts", &req)
        .await
        .err("BadSignature");
    // The invite was not consumed.
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&invite))
        .await
        .ok("CreateAccountResponse");
}

#[tokio::test]
async fn rule_violations_are_rejected() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let req = vv("CreateAccountRequest", "basic");
    let invite: [u8; 32] = req
        .get(1)
        .and_then(Value::as_bytes)
        .unwrap()
        .try_into()
        .unwrap();
    env.invite(Some(invite)).await;
    // A device_add instead of a genesis entry.
    env.client()
        .post(
            "/v1/accounts",
            &vb("CreateAccountRequest", "not-a-genesis-entry"),
        )
        .await
        .err("BadRequest");
    // Envelope hashes must match the genesis payload.
    let acc = Account::build();
    let invite2 = env.invite(None).await;
    let mut bad = acc.create_request(&invite2);
    if let Value::Map(entries) = &mut bad {
        entries[2].1 = crate::fixtures::pw_env(&acc.id, 2);
    }
    env.client()
        .post_v("/v1/accounts", &bad)
        .await
        .err("BadRequest");
    // A vault genesis with a counter other than 0.
    let mut bad = acc.create_request(&invite2);
    if let Value::Map(entries) = &mut bad {
        entries[6].1 = vv("VaultGenesis", "not-genesis");
    }
    env.client()
        .post_v("/v1/accounts", &bad)
        .await
        .err("BadRequest");
    // A vault genesis whose state_root is wrong.
    let rec = crate::fixtures::record(&acc.personal.id, &[3; 16], 1, None, 0, 1);
    let g = crate::fixtures::VaultModel::genesis(
        acc.personal.id,
        acc.id,
        acc.device,
        vec![rec.clone()],
    );
    let mut fields = crate::fixtures::content(&g.commits[0])
        .as_array()
        .unwrap()
        .to_vec();
    fields[11] = b(&[0x11; 32]);
    let c = crate::fixtures::signed_commit(Value::Array(fields));
    let mut bad = acc.create_request(&invite2);
    if let Value::Map(entries) = &mut bad {
        entries[6].1 = Value::map([(1, c), (2, Value::Array(vec![rec]))]);
    }
    env.client()
        .post_v("/v1/accounts", &bad)
        .await
        .err("StateRootMismatch");
    // Still unused: the valid request succeeds.
    env.client()
        .post_v("/v1/accounts", &acc.create_request(&invite2))
        .await
        .ok("CreateAccountResponse");
}

#[tokio::test]
async fn vault_genesis_over_the_record_limit_is_too_large() {
    let env = Env::start().await;
    require!(env, Cap::Control, Cap::PlaceholderSigs);
    let acc = Account::build();
    let invite = env.invite(None).await;
    let n = env.limit(2) as usize + 1;
    let mut ids = crate::fixtures::Ids::new();
    let recs: Vec<Value> = (0..n)
        .map(|_| crate::fixtures::record(&acc.personal.id, &ids.id(), 1, None, 0, 1))
        .collect();
    let mut req = acc.create_request(&invite);
    if let Value::Map(entries) = &mut req {
        entries[6].1 = Value::map([
            (1, acc.personal.commits[0].clone()),
            (2, Value::Array(recs)),
        ]);
    }
    let r = env.client().post("/v1/accounts", &encode(&req)).await;
    r.err("TooLarge");
}
