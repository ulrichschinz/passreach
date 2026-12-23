// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The sample account of the spec vectors (`spec/tools/gen_vectors.py`),
//! replayed through the API so that request bodies are the vectors
//! themselves and responses can be compared with response vectors byte for
//! byte.

use pr_api_contract::vectors;
use pr_mock_server::cbor::{Value, decode};

use crate::fixtures::{Id, VaultModel, content_hash, login};
use crate::harness::{Client, Env};

/// Bytes of a vector.
pub fn vb(structure: &str, id: &str) -> Vec<u8> {
    vectors::bytes(structure, id).unwrap_or_else(|e| panic!("{e}"))
}

/// Decoded vector.
pub fn vv(structure: &str, id: &str) -> Value {
    decode(&vb(structure, id)).unwrap_or_else(|e| panic!("{structure}/{id}: {e}"))
}

pub fn id16(v: &Value) -> Id {
    v.as_bytes().expect("bytes").try_into().expect("16 bytes")
}

/// Ids and entries of the sample account.
pub struct Sample {
    pub aid: Id,
    pub did: Id,
    pub did2: Id,
    pub vid: Id,
    pub avid: Id,
    /// The whole sample chain (seq 0–10), signed, from
    /// `ChainListResponse/full-chain`.
    pub full: Vec<Value>,
    /// Client with a session of device 1.
    pub client: Client,
}

impl Sample {
    /// Creates the sample account from `CreateAccountRequest/basic` and logs
    /// in device 1.
    pub async fn create(env: &Env) -> Sample {
        let req = vv("CreateAccountRequest", "basic");
        let invite: [u8; 32] = req
            .get(1)
            .and_then(Value::as_bytes)
            .expect("invite")
            .try_into()
            .expect("32");
        env.invite(Some(invite)).await;
        let r = env
            .client()
            .post("/v1/accounts", &vb("CreateAccountRequest", "basic"))
            .await;
        r.ok("CreateAccountResponse");
        assert_eq!(
            r.body,
            vb("CreateAccountResponse", "basic"),
            "CreateAccountResponse/basic"
        );
        let did = id16(vv("AuthChallengeRequest", "basic").get(1).expect("device"));
        let full = vv("ChainListResponse", "full-chain")
            .get(1)
            .and_then(Value::as_array)
            .expect("entries")
            .to_vec();
        let entry = |i: usize| crate::fixtures::content(&full[i]).clone();
        let did2 = id16(entry(1).at(6).and_then(|p| p.get(1)).expect("device 2"));
        let aid = id16(entry(0).at(2).expect("account"));
        let avid = id16(
            entry(0)
                .at(6)
                .and_then(|p| p.get(6))
                .expect("account vault"),
        );
        let pvg = req.get(7).and_then(|g| g.get(1)).expect("personal genesis");
        let vid = id16(crate::fixtures::content(pvg).at(2).expect("vault id"));
        let token = login(env, &did).await;
        Sample {
            aid,
            did,
            did2,
            vid,
            avid,
            full,
            client: env.client().with_token(&token),
        }
    }

    /// Appends `ChainAppendRequest/device-add` (seq 1).
    pub async fn add_device_2(&self) {
        let r = self
            .client
            .post("/v1/account/chain", &vb("ChainAppendRequest", "device-add"))
            .await;
        r.ok("ChainAppendResponse");
        assert_eq!(r.body, vb("ChainAppendResponse", "basic"));
    }

    /// Brings the server chain to seq 4 (device 2 revoked) with the restore
    /// vectors `password-change` and `no-envelopes` and entry 4.
    pub async fn to_seq_4(&self, env: &Env) {
        self.add_device_2().await;
        env.client()
            .post(
                "/v1/account/restore",
                &vb("RestoreUploadRequest", "password-change"),
            )
            .await
            .ok("ChainAppendResponse");
        env.client()
            .post(
                "/v1/account/restore",
                &vb("RestoreUploadRequest", "no-envelopes"),
            )
            .await
            .ok("ChainAppendResponse");
        self.reach_heads(env).await;
        let body = Value::map([(1, Value::Array(vec![self.full[4].clone()]))]);
        let v = env
            .client()
            .post_v("/v1/account/restore", &body)
            .await
            .ok("ChainAppendResponse");
        assert_eq!(v.get(1).and_then(Value::as_uint), Some(4));
    }

    /// Takes both vaults past the heads entries 4 and 5 name (personal 3,
    /// account 1), which are no real commits, and drops the commits there:
    /// what is past retention the server cannot compare (ADR 0797).
    pub async fn reach_heads(&self, env: &Env) {
        let req = vv("CreateAccountRequest", "basic");
        for (field, vault, up_to) in [(6, self.avid, 2), (7, self.vid, 4)] {
            let genesis = req.get(field).and_then(|g| g.get(1)).expect("genesis");
            let mut m = VaultModel::genesis(vault, self.aid, self.did, Vec::new());
            m.hash = content_hash(genesis);
            m.state.clear();
            for op in crate::fixtures::content(genesis)
                .at(9)
                .and_then(Value::as_array)
                .expect("ops")
            {
                let rev = op.at(1).and_then(Value::as_uint).expect("revision");
                let hash = op.at(2).and_then(Value::as_bytes).expect("hash");
                let hash = hash.try_into().expect("32");
                m.state.insert(id16(op.at(0).expect("item")), (rev, hash));
            }
            for n in 0..up_to {
                m.push_new_items(&self.client, 1, n).await;
            }
            env.prune(&vault, u64::from(up_to)).await;
        }
    }
}
