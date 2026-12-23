// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The switchable attacks (`docs/05`, card T-01).
//!
//! [`CATALOGUE`] lists the attacks that need nothing but the server's key
//! and what the server stores. They stay inside the wire format wherever
//! they can: a page that the decoder already refuses says nothing about the
//! checks behind it. The variants that do break the format say so.

use std::sync::Arc;

use pr_format::{
    BootstrapResponse, ChainHead, ChainListResponse, CommitPushRequest, CommitPushResponse,
    CommitsResponse, CreateAccountRequest, ErrorBody, Id16, PairingHandover, PairingStatusResponse,
    Record, RecoveryUpdateRequest, Sealed, SignedChainEntry, SignedCommit, VaultHead, Wire,
};
use pr_mock_server::cbor::{self, Value};

use crate::proxy::{Attack, History, Reply, Request, Sign};
use crate::{Recorded, ServerKey};

/// One entry of the [`CATALOGUE`].
#[derive(Clone, Copy, Debug)]
pub struct Named {
    /// The name, as `--attack` takes it.
    pub name: &'static str,
    /// What the server does.
    pub what: &'static str,
    make: fn() -> Arc<dyn Attack>,
}

impl Named {
    /// The attack.
    #[must_use]
    pub fn attack(&self) -> Arc<dyn Attack> {
        (self.make)()
    }
}

/// The attack called `name`.
#[must_use]
pub fn by_name(name: &str) -> Option<Arc<dyn Attack>> {
    CATALOGUE.iter().find(|n| n.name == name).map(Named::attack)
}

struct After<F>(F);

impl<F> Attack for After<F>
where
    F: Fn(&Request, &Reply, &History) -> Option<Reply> + Send + Sync,
{
    fn after(&self, req: &Request, reply: &Reply, history: &History) -> Option<Reply> {
        (self.0)(req, reply, history)
    }
}

struct Before<F>(F);

impl<F> Attack for Before<F>
where
    F: Fn(&Request, &History) -> Option<Reply> + Send + Sync,
{
    fn before(&self, req: &Request, history: &History) -> Option<Reply> {
        (self.0)(req, history)
    }
}

/// An attack that replaces genuine answers.
pub fn after<F>(f: F) -> Arc<dyn Attack>
where
    F: Fn(&Request, &Reply, &History) -> Option<Reply> + Send + Sync + 'static,
{
    Arc::new(After(f))
}

/// An attack that answers instead of the genuine server.
pub fn before<F>(f: F) -> Arc<dyn Attack>
where
    F: Fn(&Request, &History) -> Option<Reply> + Send + Sync + 'static,
{
    Arc::new(Before(f))
}

fn signed(reply: &Reply, sign: Sign) -> Reply {
    Reply {
        sign,
        ..reply.clone()
    }
}

/// An error answer, signed by the server's key.
fn error(status: u16, code: &str) -> Reply {
    let e = ErrorBody {
        code: code.to_owned(),
        detail: None,
    };
    Reply::new(status, e.encode().unwrap_or_default())
}

fn is_append(req: &Request) -> bool {
    req.is("POST", "/v1/account/chain", "")
}

fn chain_conflict() -> Reply {
    error(409, "ChainConflict")
}

// ------------------------------------------------------------ typed edits --

/// Rewrites every successful `GET /v1/account/bootstrap`.
pub fn on_bootstrap<F>(f: F) -> Arc<dyn Attack>
where
    F: Fn(&mut BootstrapResponse, &History) -> Option<()> + Send + Sync + 'static,
{
    after(move |req, reply, history| {
        if !req.is("GET", "/v1/account/bootstrap", "") || reply.status != 200 {
            return None;
        }
        let mut b = BootstrapResponse::decode(&reply.body).ok()?;
        f(&mut b, history)?;
        Some(Reply::new(200, b.encode().ok()?))
    })
}

/// Rewrites every successful `GET /v1/account/chain`.
pub fn on_chain<F>(f: F) -> Arc<dyn Attack>
where
    F: Fn(&Request, &mut ChainListResponse, &History) -> Option<()> + Send + Sync + 'static,
{
    after(move |req, reply, history| {
        if !req.is("GET", "/v1/account/chain", "") || reply.status != 200 {
            return None;
        }
        let mut c = ChainListResponse::decode(&reply.body).ok()?;
        f(req, &mut c, history)?;
        Some(Reply::new(200, c.encode().ok()?))
    })
}

/// Rewrites every successful `GET /v1/vaults/{id}/commits`.
pub fn on_commits<F>(f: F) -> Arc<dyn Attack>
where
    F: Fn(&Request, &mut CommitsResponse, &History) -> Option<()> + Send + Sync + 'static,
{
    after(move |req, reply, history| {
        if !req.is("GET", "/v1/vaults/", "/commits") || reply.status != 200 {
            return None;
        }
        let mut c = CommitsResponse::decode(&reply.body).ok()?;
        f(req, &mut c, history)?;
        Some(Reply::new(200, c.encode().ok()?))
    })
}

/// Rewrites every successful `GET /v1/pairing/{id}`.
pub fn on_pairing<F>(f: F) -> Arc<dyn Attack>
where
    F: Fn(&Request, &mut PairingStatusResponse, &History) -> Option<()> + Send + Sync + 'static,
{
    after(move |req, reply, history| {
        if !req.is("GET", "/v1/pairing/", "") || reply.status != 200 {
            return None;
        }
        let mut p = PairingStatusResponse::decode(&reply.body).ok()?;
        f(req, &mut p, history)?;
        Some(Reply::new(200, p.encode().ok()?))
    })
}

/// Rewrites the CBOR of successful `GET {prefix}…{suffix}` answers without
/// any format check.
fn on_cbor(
    prefix: &'static str,
    suffix: &'static str,
    f: fn(&mut Value) -> Option<()>,
) -> Arc<dyn Attack> {
    after(move |req, reply, _| {
        if !req.is("GET", prefix, suffix) || reply.status != 200 {
            return None;
        }
        let mut v = cbor::decode(&reply.body).ok()?;
        f(&mut v)?;
        Some(Reply::new(200, cbor::encode(&v)))
    })
}

fn list(v: &mut Value, key: u64) -> Option<&mut Vec<Value>> {
    let Value::Map(m) = v else { return None };
    m.iter_mut()
        .find(|(k, _)| *k == Value::Uint(key))
        .and_then(|(_, v)| match v {
            Value::Array(a) => Some(a),
            _ => None,
        })
}

// ---------------------------------------------- what the server remembers --

/// The `after` parameter of a request.
#[must_use]
pub fn after_param(req: &Request) -> Option<u64> {
    let query = req.target.split_once('?')?.1;
    query
        .split('&')
        .find_map(|p| p.strip_prefix("after="))?
        .parse()
        .ok()
}

fn accepted(r: &Recorded) -> bool {
    (200..300).contains(&r.status)
}

/// Every commit of `vault` that passed through, by counter.
fn known_commit(history: &History, vault: &Id16, counter: u64) -> Option<SignedCommit> {
    history
        .iter()
        .filter(|r| accepted(r) && r.request.path().ends_with("/commits"))
        .flat_map(|r| match r.request.method {
            "POST" => CommitPushRequest::decode(&r.request.body)
                .map(|p| vec![p.commit])
                .unwrap_or_default(),
            _ => CommitsResponse::decode(&r.body)
                .map(|p| p.commits)
                .unwrap_or_default(),
        })
        .find(|c| {
            let c = c.content.value();
            c.vault_id == *vault && c.counter == counter
        })
}

/// Every record that passed through, oldest first.
fn known_records(history: &History) -> Vec<Record> {
    history
        .iter()
        .filter(|r| accepted(r) && r.request.path().ends_with("/commits"))
        .flat_map(|r| match r.request.method {
            "POST" => CommitPushRequest::decode(&r.request.body)
                .map(|p| p.records)
                .unwrap_or_default(),
            _ => CommitsResponse::decode(&r.body)
                .map(|p| p.records)
                .unwrap_or_default(),
        })
        .collect()
}

/// What the client created its account with.
fn created(history: &History) -> Option<CreateAccountRequest> {
    history
        .iter()
        .filter(|r| accepted(r) && r.request.is("POST", "/v1/accounts", ""))
        .find_map(|r| CreateAccountRequest::decode(&r.request.body).ok())
}

fn known_entry(history: &History, seq: u64) -> Option<SignedChainEntry> {
    if seq == 0 {
        return Some(created(history)?.genesis_entry);
    }
    history
        .iter()
        .filter(|r| accepted(r) && r.request.method == "GET")
        .flat_map(|r| match r.request.path() {
            "/v1/account/bootstrap" => BootstrapResponse::decode(&r.body)
                .map(|b| b.chain)
                .unwrap_or_default(),
            "/v1/account/chain" => ChainListResponse::decode(&r.body)
                .map(|c| c.entries)
                .unwrap_or_default(),
            _ => Vec::new(),
        })
        .find(|e| e.entry().seq == seq)
}

fn vault_of(req: &Request) -> Option<Id16> {
    let hex = req.path().strip_prefix("/v1/vaults/")?.split('/').next()?;
    pr_mock_server::util::unhex(hex)?.try_into().ok()
}

// --------------------------------------------------------------- identity --

fn server_identity() -> Arc<dyn Attack> {
    let other = ServerKey::generate().ok().map(Arc::new);
    after(move |req, reply, _| {
        let other = other.clone()?;
        let mut reply = signed(reply, Sign::OtherKey(other.clone()));
        if req.path() == "/v1/server" {
            // A complete, self-consistent server: only the pin differs.
            let mut info = pr_format::ServerInfoResponse::decode(&reply.body).ok()?;
            info.server_id = other.server_id();
            info.srv_sig_pub = other.public().try_into().ok()?;
            reply.body = info.encode().ok()?;
        }
        Some(reply)
    })
}

fn signature_other_key() -> Arc<dyn Attack> {
    let other = ServerKey::generate().ok().map(Arc::new);
    after(move |_, reply, _| Some(signed(reply, Sign::OtherKey(other.clone()?))))
}

// -------------------------------------------------------------- envelopes --

/// Sets the KDF parameters inside the password envelope, unchecked.
fn set_kdf(v: &mut Value, m_kib: u64, t: u64) -> Option<()> {
    let env = list(v, 2)?;
    env.iter_mut().find_map(|f| match f {
        Value::Array(a) if a.first().and_then(Value::as_text) == Some("argon2id-v13") => {
            *a.get_mut(1)? = Value::Uint(m_kib);
            *a.get_mut(2)? = Value::Uint(t);
            Some(())
        }
        _ => None,
    })
}

/// The password envelope the account was created with.
fn pw_envelope_old() -> Arc<dyn Attack> {
    on_bootstrap(|b, history| {
        let old = created(history)?.pw_envelope;
        if old == b.pw_envelope {
            return None;
        }
        b.pw_envelope = old;
        Some(())
    })
}

/// The first recovery envelope the account ever stored, as if its code had
/// not been replaced or removed since.
fn recovery_envelope_old() -> Arc<dyn Attack> {
    on_bootstrap(|b, history| {
        let old = history
            .iter()
            .filter(|r| accepted(r) && r.request.is("PUT", "/v1/account/recovery", ""))
            .find_map(|r| RecoveryUpdateRequest::decode(&r.request.body).ok())?
            .recovery_envelope;
        if b.recovery_envelope.as_ref() == Some(&old) {
            return None;
        }
        b.recovery_envelope = Some(old);
        Some(())
    })
}

// ------------------------------------------------------------------ chain --

/// The server falls back behind an entry the client already verified.
fn chain_rollback() -> Arc<dyn Attack> {
    after(|req, reply, history| {
        if reply.status != 200 {
            return None;
        }
        match req.path() {
            "/v1/account/bootstrap" => {
                let mut b = BootstrapResponse::decode(&reply.body).ok()?;
                b.chain.pop().filter(|_| !b.chain.is_empty())?;
                b.head_seq = b.chain.last()?.entry().seq;
                Some(Reply::new(200, b.encode().ok()?))
            }
            "/v1/account/chain" => {
                let old = known_entry(history, after_param(req)?.checked_sub(1)?)?;
                let c = ChainListResponse {
                    entries: Vec::new(),
                    head: ChainHead {
                        seq: old.entry().seq,
                        entry_hash: pr_crypto::h(old.hash_input()),
                    },
                };
                Some(Reply::new(200, c.encode().ok()?))
            }
            _ => None,
        }
    })
}

// ---------------------------------------------------------------- commits --

/// Keeps the records whose op is still on the page.
fn drop_orphans(page: &mut CommitsResponse) {
    let commits = &page.commits;
    page.records.retain(|r| {
        commits.iter().any(|c| {
            c.content
                .value()
                .ops
                .iter()
                .any(|o| o.item_id == r.item_id && o.revision == r.revision)
        })
    });
}

/// An empty page whose head is the commit before the client's; `flip`
/// makes its hash one the client never saw.
fn commits_behind(flip: bool) -> Arc<dyn Attack> {
    on_commits(move |req, page, history| {
        let counter = after_param(req)?.checked_sub(1)?;
        let old = known_commit(history, &vault_of(req)?, counter)?;
        let mut commit_hash = pr_crypto::h(old.hash_input());
        if flip {
            commit_hash[0] ^= 1;
        }
        page.commits.clear();
        page.records.clear();
        page.head = VaultHead {
            counter,
            commit_hash,
        };
        Some(())
    })
}

/// Puts the content of another genuine record into the first record of the
/// page for which `pick(record, other)` finds one. The labels stay, so that
/// the record fits its op.
fn record_swap(pick: fn(&Record, &Record) -> bool) -> Arc<dyn Attack> {
    on_commits(move |_, page, history| {
        let known = known_records(history);
        let (slot, foreign) = page
            .records
            .iter_mut()
            .find_map(|slot| Some((known.iter().rev().find(|r| pick(slot, r))?, slot)))
            .map(|(foreign, slot)| (slot, foreign.clone()))?;
        slot.wrapped_item_key = foreign.wrapped_item_key;
        slot.sealed_body = foreign.sealed_body;
        Some(())
    })
}

/// Acknowledges a pushed commit without storing it.
fn commit_swallowed() -> Arc<dyn Attack> {
    before(|req, _| {
        if !req.is("POST", "/v1/vaults/", "/commits") {
            return None;
        }
        let c = CommitPushRequest::decode(&req.body).ok()?.commit;
        let r = CommitPushResponse {
            head: VaultHead {
                counter: c.content.value().counter,
                commit_hash: pr_crypto::h(c.hash_input()),
            },
        };
        Some(Reply::new(200, r.encode().ok()?))
    })
}

fn snapshot_required() -> Arc<dyn Attack> {
    before(|req, _| {
        if !req.is("GET", "/v1/vaults/", "/commits") {
            return None;
        }
        Some(error(410, "SnapshotRequired"))
    })
}

// ---------------------------------------------------------------- pairing --

/// The server makes its own key pair and hands over its own payload,
/// encapsulated to the new device. It does not know the pairing secret.
fn pairing_handover_forged() -> Arc<dyn Attack> {
    on_pairing(|req, p, history| {
        let hello = p.hello.as_ref()?;
        let public = pr_crypto::KemPublicKey::from_bytes(&hello.dk_kem_pub).ok()?;
        let (ss, kem_ct) = pr_crypto::kem_encap(&public).ok()?;
        let mut key = [0u8; 32];
        pr_crypto::hkdf(
            ss.as_bytes(),
            &[],
            pr_crypto::labels::SEAL_PAIRING,
            &[],
            &mut key,
        )
        .ok()?;
        // Everything but the pairing secret is known to the server.
        let genesis = known_entry(history, 0)?;
        let account_id = genesis.entry().account_id;
        let genesis_hash = pr_crypto::h(genesis.hash_input());
        let existing_device_id = genesis.entry().signer?;
        let pairing_id = pr_mock_server::util::unhex(req.path().strip_prefix("/v1/pairing/")?)?
            .try_into()
            .ok()?;
        let aad = pr_format::PairingTranscript {
            account_id,
            genesis_hash,
            pairing_id,
            new_device_id: hello.device_id,
            dk_sig_pub: hello.dk_sig_pub,
            dk_kem_pub: hello.dk_kem_pub,
            name: hello.name.clone(),
            platform: hello.platform.clone(),
            mac: hello.mac,
            existing_device_id,
            kem_ct,
        }
        .encode()
        .ok()?;
        let plain = pr_format::PairingPayload {
            account_id,
            urk: pr_format::Key32::new([0x66; 32]),
            ask: pr_format::Key32::new([0x66; 32]),
            chain_head: ChainHead {
                seq: 0,
                entry_hash: genesis_hash,
            },
            vault_heads: pr_format::VaultHeads::default(),
            existing_device_id,
        }
        .encode()
        .ok()?;
        let s = pr_crypto::aead_seal_bounded(
            &pr_crypto::SymmetricKey::from_bytes(&key),
            &aad,
            &plain,
            pr_crypto::limits::PAIRING_PAYLOAD,
        )
        .ok()?;
        p.handover = Some(PairingHandover {
            existing_device_id,
            kem_ct,
            sealed_payload: Sealed {
                commit: s.commit,
                nonce: s.nonce,
                ct: s.ct,
            },
        });
        Some(())
    })
}

// --------------------------------------------------------------- encoding --

/// Answers every data request with a body made from the genuine one.
fn body(f: fn(Vec<u8>) -> Vec<u8>) -> Arc<dyn Attack> {
    after(move |req, reply, _| {
        let data = req.method == "GET" && req.path() != "/v1/server";
        (data && reply.status == 200).then(|| Reply::new(200, f(reply.body.clone())))
    })
}

/// Size of the padding of `cbor-oversized`.
const OVERSIZED: usize = 32 * 1024 * 1024;

/// Every attack that can be switched on by name.
pub const CATALOGUE: &[Named] = &[
    // Identity and response signature.
    Named {
        name: "server-identity",
        what: "is another server: own key, own server_id, correctly signed",
        make: server_identity,
    },
    Named {
        name: "signature-missing",
        what: "sends no PassReach-Server-Sig",
        make: || after(|_, r, _| Some(signed(r, Sign::Header(None)))),
    },
    Named {
        name: "signature-garbage",
        what: "sends a signature header that is not base64url",
        make: || after(|_, r, _| Some(signed(r, Sign::Header(Some("not*base64".to_owned()))))),
    },
    Named {
        name: "signature-other-key",
        what: "signs with another key",
        make: signature_other_key,
    },
    Named {
        name: "signature-other-nonce",
        what: "signs over another request nonce (a replayed answer)",
        make: || after(|_, r, _| Some(signed(r, Sign::OtherNonce))),
    },
    Named {
        name: "signature-zero-nonce",
        what: "replays a 400 signed over the zero nonce, which anyone can collect",
        make: || after(|_, _, _| Some(signed(&error(400, "BadRequest"), Sign::ZeroNonce))),
    },
    Named {
        name: "signature-other-status",
        what: "signs over another status",
        make: || after(|_, r, _| Some(signed(r, Sign::OtherStatus))),
    },
    Named {
        name: "signature-other-body",
        what: "signs over another body",
        make: || after(|_, r, _| Some(signed(r, Sign::OtherBody))),
    },
    // Envelopes.
    Named {
        name: "kdf-below-floor",
        what: "lowers the KDF parameters below the client's floor (8 MiB, t = 1)",
        make: || on_cbor("/v1/account/bootstrap", "", |v| set_kdf(v, 8 * 1024, 1)),
    },
    Named {
        name: "kdf-lowered",
        what: "lowers the KDF parameters to the floor (64 MiB, t = 3)",
        make: || on_cbor("/v1/account/bootstrap", "", |v| set_kdf(v, 64 * 1024, 3)),
    },
    Named {
        name: "pw-envelope-altered",
        what: "changes the salt of the password envelope",
        make: || {
            on_bootstrap(|b, _| {
                b.pw_envelope.salt[0] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "pw-envelope-old",
        what: "delivers the password envelope from before a password change",
        make: pw_envelope_old,
    },
    Named {
        name: "key-envelope-altered",
        what: "changes the key envelope",
        make: || {
            on_bootstrap(|b, _| {
                b.key_envelope.sealed_identity.nonce[0] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "recovery-envelope-altered",
        what: "changes the recovery envelope",
        make: || {
            on_bootstrap(|b, _| {
                b.recovery_envelope.as_mut()?.sealed_urk.nonce[0] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "recovery-envelope-old",
        what: "brings back the envelope of a replaced or removed recovery code",
        make: recovery_envelope_old,
    },
    // Account chain.
    Named {
        name: "bootstrap-entry-forged",
        what: "breaks the signature of the last chain entry in the bootstrap",
        make: || {
            on_bootstrap(|b, _| {
                b.chain.last_mut()?.signatures.first_mut()?.0[20] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "bootstrap-entry-dropped",
        what: "leaves the second chain entry out of the bootstrap (breaks the format)",
        make: || {
            on_cbor("/v1/account/bootstrap", "", |v| {
                let chain = list(v, 1)?;
                (chain.len() > 2).then(|| drop(chain.remove(1)))
            })
        },
    },
    Named {
        name: "bootstrap-withheld",
        what: "names a newer chain head in the bootstrap but never delivers the entry",
        make: || {
            on_bootstrap(|b, _| {
                b.head_seq += 1;
                Some(())
            })
        },
    },
    Named {
        name: "bootstrap-loop",
        what: "names a newer chain head in the bootstrap and then repeats an old entry",
        make: || {
            after(|req, reply, history| {
                if !req.is("GET", "/v1/account/bootstrap", "") || reply.status != 200 {
                    return None;
                }
                let mut b = BootstrapResponse::decode(&reply.body).ok()?;
                b.head_seq += 1;
                if let Some(after) = after_param(req) {
                    b.chain = vec![known_entry(history, after)?];
                }
                Some(Reply::new(200, b.encode().ok()?))
            })
        },
    },
    Named {
        name: "chain-entry-forged",
        what: "breaks the signature of the first new chain entry",
        make: || {
            on_chain(|_, c, _| {
                c.entries.first_mut()?.signatures.first_mut()?.0[20] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "chain-entry-dropped",
        what: "leaves out the first new chain entry",
        make: || on_chain(|_, c, _| (c.entries.len() > 1).then(|| drop(c.entries.remove(0)))),
    },
    Named {
        name: "chain-withheld",
        what: "names a newer chain head but delivers no entry",
        make: || on_chain(|_, c, _| (!c.entries.is_empty()).then(|| c.entries.clear())),
    },
    Named {
        name: "chain-reordered",
        what: "swaps the first two new chain entries (breaks the format)",
        make: || {
            on_cbor("/v1/account/chain", "", |v| {
                let e = list(v, 1)?;
                (e.len() > 1).then(|| e.swap(0, 1))
            })
        },
    },
    Named {
        name: "chain-head-forged",
        what: "names another hash for the head entry",
        make: || {
            on_chain(|_, c, _| {
                c.head.entry_hash[0] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "chain-rollback",
        what: "delivers the chain without its last entry, with the matching old head",
        make: chain_rollback,
    },
    Named {
        name: "chain-loop",
        what: "answers every chain request with the entry the client already has",
        make: || {
            on_chain(|req, c, history| {
                let last = known_entry(history, after_param(req)?)?;
                c.head = ChainHead {
                    seq: last.entry().seq,
                    entry_hash: pr_crypto::h(last.hash_input()),
                };
                c.entries = vec![last];
                Some(())
            })
        },
    },
    Named {
        name: "append-refused",
        what: "answers ChainConflict to a new chain entry and drops it",
        make: || before(|req, _| is_append(req).then(chain_conflict)),
    },
    Named {
        name: "append-conflict",
        what: "stores a new chain entry but answers ChainConflict",
        make: || after(|req, r, _| (is_append(req) && r.status == 200).then(chain_conflict)),
    },
    Named {
        name: "append-unanswered",
        what: "stores a new chain entry and closes the connection",
        make: || {
            after(|req, r, _| {
                (is_append(req) && r.status == 200).then(|| {
                    let mut r = r.clone();
                    r.hang_up = true;
                    r
                })
            })
        },
    },
    // Commits and records.
    Named {
        name: "commit-dropped",
        what: "leaves out the first new commit and its records",
        make: || {
            on_commits(|_, p, _| {
                if p.commits.len() < 2 {
                    return None;
                }
                p.commits.remove(0);
                drop_orphans(p);
                Some(())
            })
        },
    },
    Named {
        name: "commit-dropped-inside",
        what: "leaves a commit out of the middle of a page (breaks the format)",
        make: || {
            on_cbor("/v1/vaults/", "/commits", |v| {
                let c = list(v, 1)?;
                (c.len() > 2).then(|| drop(c.remove(1)))
            })
        },
    },
    Named {
        name: "commit-reordered",
        what: "swaps the first two new commits (breaks the format)",
        make: || {
            on_cbor("/v1/vaults/", "/commits", |v| {
                let c = list(v, 1)?;
                (c.len() > 1).then(|| c.swap(0, 1))
            })
        },
    },
    Named {
        name: "commit-withheld",
        what: "names a newer vault head but delivers no commit",
        make: || {
            on_commits(|_, p, _| {
                if p.commits.is_empty() {
                    return None;
                }
                p.commits.clear();
                p.records.clear();
                Some(())
            })
        },
    },
    Named {
        name: "commit-signature-forged",
        what: "breaks the signature of the first new commit",
        make: || {
            on_commits(|_, p, _| {
                p.commits.first_mut()?.signature.0[20] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "commit-swallowed",
        what: "acknowledges a pushed commit but does not store it",
        make: commit_swallowed,
    },
    Named {
        name: "commit-rollback",
        what: "delivers an old vault head, an ancestor of the client's",
        make: || commits_behind(false),
    },
    Named {
        name: "commit-behind-other-hash",
        what: "pretends to be behind, with a head that is not an ancestor",
        make: || commits_behind(true),
    },
    Named {
        name: "commit-head-forged",
        what: "names another hash for the client's own head commit",
        make: || {
            on_commits(|_, p, _| {
                p.head.commit_hash[0] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "commit-new-head-forged",
        what: "delivers new commits and names another hash for the last one",
        make: || {
            on_commits(|_, p, _| {
                let last = p.commits.last()?.content.value().counter;
                (p.head.counter == last).then(|| p.head.commit_hash[0] ^= 1)
            })
        },
    },
    Named {
        name: "record-altered",
        what: "changes the sealed body of a record",
        make: || {
            on_commits(|_, p, _| {
                p.records.first_mut()?.sealed_body.ct[0] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "record-missing",
        what: "leaves out a record (breaks the format)",
        make: || on_cbor("/v1/vaults/", "/commits", |v| list(v, 2)?.pop().map(drop)),
    },
    Named {
        name: "record-old-revision",
        what: "delivers the content of an older revision of the same item",
        make: || record_swap(|slot, r| r.item_id == slot.item_id && r.revision < slot.revision),
    },
    Named {
        name: "record-other-item",
        what: "delivers the content of another item of the vault",
        make: || record_swap(|slot, r| r.vault_id == slot.vault_id && r.item_id != slot.item_id),
    },
    Named {
        name: "record-other-vault",
        what: "delivers the content of a record of another vault",
        make: || record_swap(|slot, r| r.vault_id != slot.vault_id),
    },
    Named {
        name: "blob-altered",
        what: "changes a byte of an attachment (these answers carry no signature)",
        make: || {
            after(|req, reply, _| {
                if !req.is("GET", "/v1/blobs/", "") || !matches!(reply.status, 200 | 206) {
                    return None;
                }
                let mut r = reply.clone();
                *r.body.last_mut()? ^= 1;
                Some(r)
            })
        },
    },
    Named {
        name: "blob-error-unsigned",
        what: "answers an attachment request with an unsigned error",
        make: || {
            after(|req, _, _| {
                req.is("GET", "/v1/blobs/", "")
                    .then(|| signed(&error(404, "NotFound"), Sign::Header(None)))
            })
        },
    },
    Named {
        name: "events-error-unsigned",
        what: "answers the event stream request with an unsigned error",
        make: || {
            before(|req, _| {
                req.is("GET", "/v1/events", "")
                    .then(|| signed(&error(404, "NotFound"), Sign::Header(None)))
            })
        },
    },
    Named {
        name: "snapshot-required",
        what: "refuses commits and demands that the client loads a snapshot",
        make: snapshot_required,
    },
    // Pairing mailbox.
    Named {
        name: "pairing-hello-keys",
        what: "puts its own KEM key into the new device's hello",
        make: || {
            on_pairing(|_, p, _| {
                let own = pr_crypto::KemPrivateKey::generate().ok()?;
                p.hello.as_mut()?.dk_kem_pub = *own.public_key().as_bytes();
                Some(())
            })
        },
    },
    Named {
        name: "pairing-handover-forged",
        what: "hands its own URK and ASK to the new device",
        make: pairing_handover_forged,
    },
    Named {
        name: "pairing-handover-altered",
        what: "names another existing device in the genuine hand-over",
        make: || {
            on_pairing(|_, p, _| {
                p.handover.as_mut()?.existing_device_id[0] ^= 1;
                Some(())
            })
        },
    },
    Named {
        name: "pairing-confirm-flipped",
        what: "turns the new device's 'no' into a 'yes'",
        make: || {
            on_pairing(|_, p, _| {
                let c = p.confirm.as_mut().filter(|c| !c.accept)?;
                c.accept = true;
                Some(())
            })
        },
    },
    // Encoding.
    Named {
        name: "cbor-truncated",
        what: "cuts the last byte off (correctly signed)",
        make: || {
            body(|mut b| {
                b.pop();
                b
            })
        },
    },
    Named {
        name: "cbor-trailing",
        what: "appends a byte after the CBOR item (correctly signed)",
        make: || {
            body(|mut b| {
                b.push(0);
                b
            })
        },
    },
    Named {
        name: "cbor-empty",
        what: "sends an empty body (correctly signed)",
        make: || body(|_| Vec::new()),
    },
    Named {
        name: "cbor-length-bomb",
        what: "sends an array head that claims 2^60 elements",
        make: || body(|_| vec![0xa2, 0x01, 0x9b, 0x10, 0, 0, 0, 0, 0, 0, 0]),
    },
    Named {
        name: "cbor-deep",
        what: "sends 1 MiB of nested arrays",
        make: || body(|_| vec![0x81; 1024 * 1024]),
    },
    Named {
        name: "cbor-oversized",
        what: "pads the answer with 32 MiB (correctly signed)",
        make: || {
            body(|mut b| {
                b.resize(b.len() + OVERSIZED, 0);
                b
            })
        },
    },
];
