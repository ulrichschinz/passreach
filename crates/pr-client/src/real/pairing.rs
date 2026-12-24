// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Device pairing (`spec/protocol.md` §9.1, ADR 0124, ADR 0126; `08` §7.1).
//!
//! The existing, unlocked device opens a mailbox and shows the pairing link
//! (it carries the 20-byte pairing secret `ps`, never sent to the server).
//! The new device deposits its MAC'd hello, both show the safety number,
//! the new device deposits its MAC'd decision (`PairingConfirm`), and the
//! existing device hands over URK, ASK and the heads only after its own
//! approval with the master password **and** an accepting decision whose
//! MAC verifies. Then it appends `device_add`; the new device waits until
//! it finds itself in the chain from the pinned Genesis hash.

use std::sync::Arc;

use pr_account::{AccountSecretKey, ChainState, Composite, DeviceKeys, base32_decode};
use pr_crypto::labels::{PAIRING_ID, PAIRING_MAC, SEAL_PAIRING};
use pr_crypto::{KemPublicKey, SymmetricKey};
use pr_format::{
    ChainHead, DeviceCert, Id16, Key32, PairingConfirm, PairingConfirmMacInput, PairingHandover,
    PairingHello, PairingMacInput, PairingPayload, PairingTranscript, SasInput, Sealed, Secret,
    VaultHead, VaultHeads, Wire,
};
use pr_sync::{Api, SyncError};
use zeroize::Zeroizing;

use super::enrol::append;
use super::{
    AccountState, RealClient, base32_encode, internal, join_urls, now_secs, parse_link, parse_urls,
    platform_name, sync_err,
};
use crate::*;

/// Lifetime of a mailbox (`spec/api.md` §2.3).
const PAIRING_SECS: u64 = 600;

/// A pairing started on this (existing) device.
pub(super) struct Started {
    ps: Zeroizing<[u8; 20]>,
    expires: u64,
    hello: Option<PairingHello>,
}

/// A pairing this (new) device answered.
pub(super) struct Joining {
    ps: Zeroizing<[u8; 20]>,
    pairing_id: Id16,
    urls: Vec<String>,
    server_id: [u8; 32],
    account_id: Id16,
    genesis_hash: [u8; 32],
    api: Arc<Api>,
    device: Arc<DeviceKeys>,
    hello: PairingHello,
    deadline: u64,
}

fn pairing_id_of(ps: &[u8; 20]) -> Id16 {
    let h = pr_crypto::labelled_hash(PAIRING_ID, ps);
    let mut id = [0u8; 16];
    id.copy_from_slice(&h[..16]);
    id
}

fn mac_key(ps: &[u8; 20]) -> ClientResult<Zeroizing<[u8; 64]>> {
    let mut k = Zeroizing::new([0u8; 64]);
    pr_crypto::hkdf(ps, &[], PAIRING_MAC, &[], &mut k[..]).map_err(internal)?;
    Ok(k)
}

fn hello_mac(ps: &[u8; 20], h: &PairingHello) -> ClientResult<[u8; 64]> {
    let input = PairingMacInput {
        device_id: h.device_id,
        dk_sig_pub: h.dk_sig_pub,
        dk_kem_pub: h.dk_kem_pub,
        name: h.name.clone(),
        platform: h.platform.clone(),
    }
    .encode()
    .map_err(internal)?;
    Ok(*pr_crypto::hmac_sha512(&mac_key(ps)?[..], &input))
}

fn confirm_mac(
    ps: &[u8; 20],
    pairing_id: &Id16,
    hello_mac: &[u8; 64],
    accept: bool,
) -> ClientResult<[u8; 64]> {
    let input = PairingConfirmMacInput {
        pairing_id: *pairing_id,
        hello_mac: *hello_mac,
        accept,
    }
    .encode()
    .map_err(internal)?;
    Ok(*pr_crypto::hmac_sha512(&mac_key(ps)?[..], &input))
}

/// Constant-time comparison of two MACs.
fn ct_eq(a: &[u8; 64], b: &[u8; 64]) -> bool {
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

/// The safety number of this pairing (six words, SCR-16).
fn safety_number(
    ps: &[u8; 20],
    h: &PairingHello,
    genesis_hash: &[u8; 32],
    account_id: &Id16,
) -> ClientResult<String> {
    pr_account::safety_number(&SasInput {
        ps: Secret::new(*ps),
        dk_sig_pub: h.dk_sig_pub,
        dk_kem_pub: h.dk_kem_pub,
        genesis_hash: *genesis_hash,
        account_id: *account_id,
    })
    .map_err(internal)
}

fn platform_of(name: &str) -> DevicePlatform {
    match name {
        "chromium" => DevicePlatform::Chromium,
        "firefox" => DevicePlatform::Firefox,
        "android" => DevicePlatform::Android,
        _ => DevicePlatform::Cli,
    }
}

/// `passreach:pair?u=…&f=…&a=…&g=…&s=…` (`spec/protocol.md` §9.3).
fn pair_link(
    urls: &[String],
    server_id: &[u8; 32],
    account_id: &Id16,
    genesis_hash: &[u8; 32],
    ps: &[u8; 20],
) -> String {
    format!(
        "passreach:pair?u={}&f={}&a={}&g={}&s={}",
        join_urls(urls),
        base32_encode(server_id),
        base32_encode(account_id),
        base32_encode(genesis_hash),
        base32_encode(ps)
    )
}

struct PairLink {
    urls: Vec<String>,
    server_id: [u8; 32],
    account_id: Id16,
    genesis_hash: [u8; 32],
    ps: Zeroizing<[u8; 20]>,
}

fn parse_pair_link(link: &str) -> ClientResult<PairLink> {
    let bad = || ClientError::invalid("link", InvalidReason::Malformed);
    let v = parse_link(link.trim(), "pair", &["u", "f", "a", "g", "s"]).ok_or_else(bad)?;
    Ok(PairLink {
        urls: parse_urls(v[0]).ok_or_else(bad)?,
        server_id: base32_decode::<32>(v[1]).map_err(|_| bad())?,
        account_id: base32_decode::<16>(v[2]).map_err(|_| bad())?,
        genesis_hash: base32_decode::<32>(v[3]).map_err(|_| bad())?,
        ps: Zeroizing::new(base32_decode::<20>(v[4]).map_err(|_| bad())?),
    })
}

/// Mailbox errors of the server as client errors.
fn mailbox_err(e: SyncError) -> ClientError {
    match &e {
        SyncError::Api { code, .. } => match code.as_str() {
            "NotFound" | "Expired" => ClientError::PairingExpired,
            "AlreadySet" => ClientError::PairingAlreadyAnswered,
            _ => sync_err(e),
        },
        _ => sync_err(e),
    }
}

fn not_found() -> ClientError {
    ClientError::NotFound {
        what: NotFoundKind::Pairing,
    }
}

/// Waits a moment between two mailbox polls. The browser has no blocking
/// sleep; there each poll's round trip paces the loop (alpha).
async fn pause() {
    pause_ms(2000).await;
}

#[allow(clippy::unused_async, reason = "no timer in the browser build yet")]
pub(super) async fn pause_ms(ms: u64) {
    #[cfg(not(target_arch = "wasm32"))]
    std::thread::sleep(std::time::Duration::from_millis(ms));
    #[cfg(target_arch = "wasm32")]
    let _ = ms;
}

fn rate_limited(e: &SyncError) -> bool {
    matches!(e, SyncError::Api { code, .. } if code == "RateLimited")
}

/// One mailbox poll: `None` after a rate-limit answer (the unauthenticated
/// class allows 30 requests a minute per source, `spec/api.md` §1.6), after
/// waiting long enough for the window to move.
async fn poll_get(
    api: &Api,
    pid: &Id16,
) -> Result<Option<pr_format::PairingStatusResponse>, SyncError> {
    match api.pairing_get(pid).await {
        Ok(r) => Ok(Some(r)),
        Err(e) if rate_limited(&e) => {
            pause_ms(10_000).await;
            Ok(None)
        }
        Err(e) => Err(e),
    }
}

/// The hand-over key `HKDF(ikm = ss ‖ ps, info = "passreach/v1/seal/pairing", L = 32)`.
fn handover_key(ss: &[u8], ps: &[u8; 20]) -> ClientResult<SymmetricKey> {
    let mut ikm = Zeroizing::new(Vec::with_capacity(ss.len() + 20));
    ikm.extend_from_slice(ss);
    ikm.extend_from_slice(ps);
    let mut k = Zeroizing::new([0u8; 32]);
    pr_crypto::hkdf(&ikm, &[], SEAL_PAIRING, &[], &mut k[..]).map_err(internal)?;
    Ok(SymmetricKey::from_zeroizing(k))
}

#[allow(clippy::too_many_arguments, reason = "the transcript's fields")]
fn transcript(
    account_id: &Id16,
    genesis_hash: &[u8; 32],
    pairing_id: &Id16,
    h: &PairingHello,
    existing: &Id16,
    kem_ct: &pr_format::KemCt,
) -> ClientResult<Vec<u8>> {
    PairingTranscript {
        account_id: *account_id,
        genesis_hash: *genesis_hash,
        pairing_id: *pairing_id,
        new_device_id: h.device_id,
        dk_sig_pub: h.dk_sig_pub,
        dk_kem_pub: h.dk_kem_pub,
        name: h.name.clone(),
        platform: h.platform.clone(),
        mac: h.mac,
        existing_device_id: *existing,
        kem_ct: *kem_ct,
    }
    .encode()
    .map_err(internal)
}

impl RealClient {
    pub(super) async fn ensure_session(&self) -> ClientResult<Arc<Api>> {
        self.login().await?;
        self.with_account(|a| Ok(a.api.clone()))
    }

    // ------------------------------------------------- existing device --

    pub(super) async fn start_pairing_impl(&self) -> ClientResult<PairingOffer> {
        let (urls, server_id, account_id, genesis_hash) = self.with_account(|a| {
            if a.vaults.is_none() {
                return Err(ClientError::Locked);
            }
            Ok((
                a.urls.clone(),
                a.server_id,
                *a.chain.account_id(),
                *a.chain.genesis_hash(),
            ))
        })?;
        let api = self.ensure_session().await?;
        {
            // Not after the user has compared the numbers.
            let _pass = self.sync_gate.enter().await;
            self.require_current_keys().await?;
        }
        let mut ps = Zeroizing::new([0u8; 20]);
        pr_crypto::random_bytes(&mut ps[..]).map_err(internal)?;
        let pid = pairing_id_of(&ps);
        api.pairing_create(&pid).await.map_err(sync_err)?;
        let expires = now_secs() + PAIRING_SECS;
        let link = pair_link(&urls, &server_id, &account_id, &genesis_hash, &ps);
        self.lock_inner().pairings.insert(
            pid,
            Started {
                ps,
                expires,
                hello: None,
            },
        );
        Ok(PairingOffer {
            id: PairingId::from_bytes(pid),
            link: SecretString::from(link),
            expires_at: expires,
        })
    }

    fn started(
        &self,
        pid: &Id16,
    ) -> ClientResult<(Zeroizing<[u8; 20]>, u64, Option<PairingHello>)> {
        let g = self.lock_inner();
        let s = g.pairings.get(pid).ok_or_else(not_found)?;
        Ok((s.ps.clone(), s.expires, s.hello.clone()))
    }

    fn drop_started(&self, pid: &Id16) {
        self.lock_inner().pairings.remove(pid);
    }

    /// Fails (and forgets the pairing) once it has expired.
    fn check_expiry(&self, pid: &Id16, expires: u64) -> ClientResult<()> {
        if now_secs() > expires {
            self.drop_started(pid);
            return Err(ClientError::PairingExpired);
        }
        Ok(())
    }

    pub(super) async fn pairing_status_impl(&self, id: PairingId) -> ClientResult<PairingStatus> {
        let pid = id.to_bytes();
        let (ps, expires, known) = self.started(&pid)?;
        self.check_expiry(&pid, expires)?;
        let (api, account_id, genesis_hash) = self.with_account(|a| {
            Ok((
                a.api.clone(),
                *a.chain.account_id(),
                *a.chain.genesis_hash(),
            ))
        })?;
        let hello = match known {
            Some(h) => Some(h),
            None => {
                let resp = api.pairing_get(&pid).await.map_err(|e| {
                    let e = mailbox_err(e);
                    if e == ClientError::PairingExpired {
                        self.drop_started(&pid);
                    }
                    e
                })?;
                match resp.hello {
                    Some(h) => {
                        // Constant-time MAC check (§9.1 step 3); a hello
                        // without a valid MAC aborts the pairing.
                        if !ct_eq(&hello_mac(&ps, &h)?, &h.mac) {
                            self.drop_started(&pid);
                            return Err(ClientError::PairingMismatch);
                        }
                        if let Some(s) = self.lock_inner().pairings.get_mut(&pid) {
                            s.hello = Some(h.clone());
                        }
                        Some(h)
                    }
                    None => None,
                }
            }
        };
        let peer = match hello {
            Some(h) => Some(PairingPeer {
                safety_number: safety_number(&ps, &h, &genesis_hash, &account_id)?,
                name: h.name.clone(),
                platform: platform_of(&h.platform),
            }),
            None => None,
        };
        Ok(PairingStatus {
            id,
            expires_at: expires,
            peer,
        })
    }

    pub(super) async fn confirm_pairing_existing(
        &self,
        id: PairingId,
        matches: bool,
        proof: AccessProof,
    ) -> ClientResult<Device> {
        let pid = id.to_bytes();
        let (ps, expires, _) = self.started(&pid)?;
        if !matches {
            self.drop_started(&pid);
            return Err(ClientError::PairingMismatch);
        }
        self.check_expiry(&pid, expires)?;
        let status = self.pairing_status_impl(id.clone()).await?;
        if status.peer.is_none() {
            return Err(ClientError::InvalidState {
                reason: "the new device has not answered yet".to_owned(),
            });
        }
        let hello = self
            .started(&pid)?
            .2
            .ok_or_else(|| internal("hello missing"))?;
        // ADR 0126: approving needs the master password, checked here.
        drop(self.prove(proof, false).await?);
        let api = self.ensure_session().await?;
        // Wait for the new device's decision (ADR 0124).
        let decision = loop {
            self.check_expiry(&pid, expires)?;
            let resp = poll_get(&api, &pid).await.map_err(|e| {
                let e = mailbox_err(e);
                if e == ClientError::PairingExpired {
                    self.drop_started(&pid);
                }
                e
            })?;
            if let Some(c) = resp.and_then(|r| r.confirm) {
                break c;
            }
            pause().await;
        };
        let expected = confirm_mac(&ps, &pid, &hello.mac, decision.accept)?;
        if !decision.accept || !ct_eq(&expected, &decision.mac) {
            self.drop_started(&pid);
            return Err(ClientError::PairingMismatch);
        }
        // Hand-over (§9.1 step 4). No sync in between: `device_add` below
        // continues the chain read here.
        let (_pass, api) = self.begin_own().await?;
        // A rotation may have begun since the start: the URK handed over is
        // the one of the chain's epoch.
        self.refresh_account_chain().await?;
        self.require_current_keys().await?;
        let (account_id, genesis_hash, chain, existing, device, urk, ask, heads) = self
            .with_vaults(|v, a| {
                let mut heads = std::collections::BTreeMap::new();
                for (vid, r) in [
                    (*a.chain.account_vault_id(), &v.account),
                    (*a.chain.personal_vault_id(), &v.personal),
                ] {
                    if let Some(h) = r.state().head() {
                        heads.insert(
                            vid,
                            VaultHead {
                                counter: h.counter,
                                commit_hash: h.commit_hash,
                            },
                        );
                    }
                }
                Ok((
                    *a.chain.account_id(),
                    *a.chain.genesis_hash(),
                    a.chain.clone(),
                    a.device_id,
                    a.device.clone().ok_or(ClientError::Locked)?,
                    Key32::new(*v.urk.as_bytes()),
                    Key32::new(*a.ask.expose()),
                    heads,
                ))
            })?;
        let payload = PairingPayload {
            account_id,
            urk,
            ask,
            chain_head: chain.head(),
            vault_heads: VaultHeads(heads),
            existing_device_id: existing,
        };
        let handover = seal_handover(&ps, &pid, &hello, &genesis_hash, &payload)?;
        api.pairing_payload(&pid, &handover)
            .await
            .map_err(mailbox_err)?;
        // §9.1 step 5: `device_add`.
        let cert = DeviceCert {
            device_id: hello.device_id,
            sig_pub: hello.dk_sig_pub,
            kem_pub: hello.dk_kem_pub,
            name: hello.name.clone(),
            platform: hello.platform.clone(),
        };
        let (entry, next) =
            pr_account::device_add(&chain, device.signer(), cert, now_secs(), &Composite)
                .map_err(internal)?;
        let pages = self.own_pages(&next, vec![entry.clone()], |_| {}).await?;
        append(&api, &chain, entry).await.map_err(sync_err)?;
        self.take_own(next, None, &pages).await?;
        self.drop_started(&pid);
        Ok(Device {
            id: DeviceId::from_bytes(hello.device_id),
            name: hello.name.clone(),
            platform: platform_of(&hello.platform),
            last_seen: None,
            this_device: false,
            revoked: false,
        })
    }

    // ------------------------------------------------------ new device --

    pub(super) async fn pair_as_new_device_impl(
        &self,
        link: SecretString,
        device: DeviceInfo,
    ) -> ClientResult<PairingSession> {
        self.require_unused().await?;
        device.check()?;
        let l = parse_pair_link(link.expose())?;
        let api = Arc::new(Api::new(&l.urls[0], self.http.clone(), l.server_id));
        Self::check_server(&api, &l.server_id).await?;
        let dk = DeviceKeys::generate().map_err(internal)?;
        let cert = dk
            .cert(device.name.trim(), platform_name(device.platform))
            .map_err(|_| ClientError::invalid("device", InvalidReason::OutOfRange))?;
        let mut hello = PairingHello {
            device_id: cert.device_id,
            dk_sig_pub: cert.sig_pub,
            dk_kem_pub: cert.kem_pub,
            name: cert.name,
            platform: cert.platform,
            mac: [0; 64],
        };
        hello.mac = hello_mac(&l.ps, &hello)?;
        let pid = pairing_id_of(&l.ps);
        api.pairing_hello(&pid, &hello).await.map_err(mailbox_err)?;
        let words = safety_number(&l.ps, &hello, &l.genesis_hash, &l.account_id)?;
        self.lock_inner().joining = Some(Joining {
            ps: l.ps,
            pairing_id: pid,
            urls: l.urls,
            server_id: l.server_id,
            account_id: l.account_id,
            genesis_hash: l.genesis_hash,
            api,
            device: Arc::new(dk),
            hello,
            deadline: now_secs() + PAIRING_SECS,
        });
        Ok(PairingSession {
            id: PairingId::from_bytes(pid),
            safety_number: words,
        })
    }

    pub(super) async fn confirm_pairing_new(
        &self,
        id: PairingId,
        matches: bool,
    ) -> ClientResult<Status> {
        let generation = self.cut.generation();
        let pid = id.to_bytes();
        let j = {
            let mut g = self.lock_inner();
            match &g.joining {
                Some(j) if j.pairing_id == pid => {}
                _ => return Err(not_found()),
            }
            g.joining.take().ok_or_else(not_found)?
        };
        let confirm = PairingConfirm {
            accept: matches,
            mac: confirm_mac(&j.ps, &pid, &j.hello.mac, matches)?,
        };
        j.api
            .pairing_confirm(&pid, &confirm)
            .await
            .map_err(mailbox_err)?;
        if !matches {
            return Err(ClientError::PairingMismatch);
        }
        // Wait for the hand-over.
        let handover = loop {
            if now_secs() > j.deadline {
                return Err(ClientError::PairingExpired);
            }
            let resp = poll_get(&j.api, &pid).await.map_err(mailbox_err)?;
            if let Some(h) = resp.and_then(|r| r.handover) {
                break h;
            }
            pause().await;
        };
        let ss = pr_crypto::kem_decap(&j.device.kem, &handover.kem_ct).map_err(internal)?;
        let key = handover_key(ss.as_bytes(), &j.ps)?;
        let aad = transcript(
            &j.account_id,
            &j.genesis_hash,
            &pid,
            &j.hello,
            &handover.existing_device_id,
            &handover.kem_ct,
        )?;
        let s = &handover.sealed_payload;
        let plain = pr_crypto::aead_open_bounded(
            &key,
            &aad,
            &s.commit,
            &s.nonce,
            &s.ct,
            pr_crypto::limits::PAIRING_PAYLOAD,
        )
        .map_err(|_| ClientError::PairingMismatch)?;
        let payload = PairingPayload::decode(plain.expose()).map_err(internal)?;
        if payload.account_id != j.account_id
            || payload.existing_device_id != handover.existing_device_id
        {
            return Err(ClientError::PairingMismatch);
        }
        // Wait for `device_add` in the chain from the pinned Genesis hash.
        let mut tries = 0;
        let (chain, pw_env, key_env, boot) = loop {
            match Self::bootstrap_chain(&j.api, &j.account_id, &j.genesis_hash).await {
                Ok((chain, pw, key, pages)) if chain.is_active(&j.hello.device_id) => {
                    // This device opens itself with them from now on (ADR 0816).
                    if super::chainstate::anchored(&chain, &pw, &key) {
                        break (chain, pw, key, pages);
                    }
                    // The chain may have grown between two pages.
                    tries += 1;
                    if tries == 3 {
                        return Err(super::chainstate::untrusted(
                            UntrustedReason::EnvelopeNotAnchored,
                        ));
                    }
                }
                Ok(_) => {}
                Err(ClientError::Server { code }) if code == "RateLimited" => {
                    pause_ms(8_000).await;
                }
                Err(e) => return Err(e),
            }
            if now_secs() > j.deadline {
                return Err(ClientError::PairingExpired);
            }
            pause().await;
        };
        Self::require_heads(&chain, &payload.chain_head, &payload.existing_device_id)?;
        j.api
            .login_device(&j.server_id, &j.device)
            .await
            .map_err(sync_err)?;
        let (urk, ask) =
            Self::keys_handed_over(&j.api, &j.device, &chain, &key_env, &payload).await?;
        // Nothing is stored before the heads are checked (ADR 0742): on a
        // refusal this device knows nothing of the account.
        let stage = self.staging();
        let sealed_device = stage
            .persist_new(&chain, &j.device, j.server_id, &j.urls, &urk, &ask, &boot)
            .await?;
        stage.lock_inner().account = Some(AccountState {
            api: j.api.clone(),
            urls: j.urls.clone(),
            server_id: j.server_id,
            device_id: j.device.device_id,
            device: Some(j.device.clone()),
            sealed_device,
            chain,
            ask,
            pw_envelope: pw_env,
            key_envelope: key_env,
            vaults: None,
            last_sync: None,
            branch: None,
        });
        stage.open_joined(&urk).await?;
        stage.check_vault_heads(&payload.vault_heads)?;
        self.take_stage(&stage, generation).await?;
        Ok(self.status_now())
    }

    /// The keys of `chain`'s epoch for a device that has just joined. The URK
    /// of a hand-over belongs to the epoch the chain had at the head it
    /// names, and must give the root that epoch committed to. If the keys
    /// were rotated since, the new device has a grant like every other
    /// (`spec/protocol.md` §9.1 step 5).
    async fn keys_handed_over(
        api: &Api,
        device: &DeviceKeys,
        chain: &ChainState,
        envelope: &pr_format::KeyEnvelope,
        payload: &PairingPayload,
    ) -> ClientResult<(SymmetricKey, AccountSecretKey)> {
        let urk = SymmetricKey::from_bytes(payload.urk.expose());
        let epoch = chain.epoch_at(payload.chain_head.seq);
        let root = pr_account::vault_root(chain.account_id(), epoch, &urk).map_err(internal)?;
        let fits = pr_account::VaultRoots::default()
            .add(chain, epoch, &root)
            .map_err(internal)?;
        if !fits {
            return Err(ClientError::PairingMismatch);
        }
        if epoch == chain.epoch() {
            return Ok((urk, AccountSecretKey::from_bytes(payload.ask.expose())));
        }
        let grant = api.grants().await.map_err(sync_err)?.grant;
        let grant = grant.ok_or(ClientError::GrantRejected)?;
        let (id, kem) = (&device.device_id, &device.kem);
        pr_account::accept_rekey_grant(chain, id, kem, epoch, &grant, envelope)
            .map(|g| (g.urk, g.ask))
            .map_err(|_| ClientError::GrantRejected)
    }

    /// Opens the vaults of a device that has just joined.
    async fn open_joined(&self, urk: &SymmetricKey) -> ClientResult<()> {
        let mut tries = 0;
        while let Err(e) = self
            .open_vaults(SymmetricKey::from_bytes(urk.as_bytes()))
            .await
        {
            // The chain lists this device already: a short network failure
            // must not cost a new pairing.
            tries += 1;
            let refused = matches!(
                e,
                ClientError::ServerUntrusted { .. }
                    | ClientError::ServerIdentityMismatch { .. }
                    | ClientError::DeviceRevoked
                    | ClientError::Locked
            );
            if refused || tries >= 5 {
                return Err(e);
            }
            pause().await;
        }
        Ok(())
    }

    /// The vaults are at least where the existing device had seen them
    /// (`spec/protocol.md` §9.1 step 5).
    fn check_vault_heads(&self, heads: &VaultHeads) -> ClientResult<()> {
        self.with_vaults(|v, a| {
            let mine = [
                (*a.chain.account_vault_id(), &v.account),
                (*a.chain.personal_vault_id(), &v.personal),
            ];
            for (vid, head) in &heads.0 {
                let refuse = |reason| Err(ClientError::ServerUntrusted { reason });
                let Some((_, r)) = mine.iter().find(|(id, _)| id == vid) else {
                    return refuse(UntrustedReason::Rollback);
                };
                if r.state().head().is_none_or(|h| h.counter < head.counter) {
                    return refuse(UntrustedReason::Rollback);
                }
                // `None`: below a snapshot, whose head is a later commit.
                if r.commit_hash_at(head.counter)
                    .is_some_and(|h| h != head.commit_hash)
                {
                    return refuse(UntrustedReason::CommitFork);
                }
            }
            Ok(())
        })
    }

    fn require_heads(chain: &ChainState, head: &ChainHead, existing: &Id16) -> ClientResult<()> {
        chain
            .require_at_least(head)
            .map_err(|_| ClientError::ServerUntrusted {
                reason: UntrustedReason::Rollback,
            })?;
        if !chain.is_active(existing) {
            return Err(ClientError::PairingMismatch);
        }
        Ok(())
    }
}

/// Seals the hand-over to the new device (`spec/protocol.md` §9.1 step 4).
fn seal_handover(
    ps: &[u8; 20],
    pid: &Id16,
    hello: &PairingHello,
    genesis_hash: &[u8; 32],
    payload: &PairingPayload,
) -> ClientResult<PairingHandover> {
    let existing = payload.existing_device_id;
    let kem_pub = KemPublicKey::from_bytes(&hello.dk_kem_pub).map_err(internal)?;
    let (ss, kem_ct) = pr_crypto::kem_encap(&kem_pub).map_err(internal)?;
    let key = handover_key(ss.as_bytes(), ps)?;
    let aad = transcript(
        &payload.account_id,
        genesis_hash,
        pid,
        hello,
        &existing,
        &kem_ct,
    )?;
    let plain = Zeroizing::new(payload.encode().map_err(internal)?);
    let s = pr_crypto::aead_seal_bounded(&key, &aad, &plain, pr_crypto::limits::PAIRING_PAYLOAD)
        .map_err(internal)?;
    Ok(PairingHandover {
        existing_device_id: existing,
        kem_ct,
        sealed_payload: Sealed {
            commit: s.commit,
            nonce: s.nonce,
            ct: s.ct,
        },
    })
}

#[cfg(test)]
#[path = "pairing_tests.rs"]
mod handover_tests;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_round_trips() {
        let urls = vec!["https://pr.example:8443".to_owned()];
        let ps = [9u8; 20];
        let link = pair_link(&urls, &[1; 32], &[2; 16], &[3; 32], &ps);
        assert!(link.starts_with("passreach:pair?u="));
        let l = parse_pair_link(&link).unwrap_or_else(|_| panic!("parses"));
        assert_eq!(l.urls, urls);
        assert_eq!(*l.ps, ps);
        assert_eq!(l.account_id, [2; 16]);
        assert!(parse_pair_link("passreach:kit?u=x").is_err());
    }

    #[test]
    fn macs_bind_the_secret_and_the_decision() {
        let mut h = PairingHello {
            device_id: [4; 16],
            dk_sig_pub: core::array::from_fn(|_| 5),
            dk_kem_pub: core::array::from_fn(|_| 6),
            name: "phone".to_owned(),
            platform: "cli".to_owned(),
            mac: [0; 64],
        };
        let ps = [7u8; 20];
        h.mac = hello_mac(&ps, &h).unwrap_or([0; 64]);
        assert!(ct_eq(&hello_mac(&ps, &h).unwrap_or([1; 64]), &h.mac));
        assert!(!ct_eq(&hello_mac(&[8; 20], &h).unwrap_or([0; 64]), &h.mac));
        let pid = pairing_id_of(&ps);
        let yes = confirm_mac(&ps, &pid, &h.mac, true).unwrap_or([0; 64]);
        let no = confirm_mac(&ps, &pid, &h.mac, false).unwrap_or([0; 64]);
        assert!(!ct_eq(&yes, &no));
        let a = safety_number(&ps, &h, &[1; 32], &[2; 16]).unwrap_or_default();
        let b = safety_number(&[8; 20], &h, &[1; 32], &[2; 16]).unwrap_or_default();
        assert_eq!(a.split(' ').count(), 6);
        assert_ne!(a, b);
    }

    /// §9.1 step 5: the chain must contain the handed-over head, and the
    /// device that handed it over must still be active.
    #[test]
    fn the_handed_over_chain_head_is_required() -> Result<(), pr_account::AccountError> {
        let a = pr_account::new_account(pr_account::NewAccountInput {
            device: DeviceKeys::generate()?,
            device_name: "laptop".to_owned(),
            platform: "cli".to_owned(),
            password: &pr_account::Password::new("password"),
            kdf: pr_crypto::KdfParams::new(
                pr_crypto::KdfParams::MIN_M_KIB,
                pr_crypto::KdfParams::MIN_T,
                pr_crypto::KdfParams::P,
            )?,
            time: 1,
        })?;
        let own = a.device.device_id;
        let head = a.state.head();
        let check = |head: &ChainHead, id: &Id16| RealClient::require_heads(&a.state, head, id);
        assert!(check(&head, &own).is_ok());
        let newer = ChainHead {
            seq: head.seq + 1,
            ..head
        };
        let other = ChainHead {
            entry_hash: [1; 32],
            ..head
        };
        for bad in [newer, other] {
            assert_eq!(
                check(&bad, &own),
                Err(ClientError::ServerUntrusted {
                    reason: UntrustedReason::Rollback
                })
            );
        }
        assert_eq!(check(&head, &[9; 16]), Err(ClientError::PairingMismatch));
        Ok(())
    }

    /// §9.1 step 5: the URK of a hand-over must give the root the chain has
    /// committed to; otherwise the new device would write what nobody reads.
    #[tokio::test]
    async fn a_urk_that_is_not_the_one_of_the_chain_is_refused() {
        let kdf = pr_crypto::KdfParams::DEFAULT;
        let key = SymmetricKey::generate().unwrap();
        let a = pr_account::new_account(pr_account::NewAccountInput {
            device: DeviceKeys::generate().unwrap(),
            device_name: "laptop".to_owned(),
            platform: "cli".to_owned(),
            password: &pr_account::DerivedPassword::new([1; 32], &kdf, key),
            kdf,
            time: 1,
        })
        .unwrap();
        let http = Arc::new(pr_sync::native::HyperHttp::new());
        // Nobody listens there: this is decided without the server.
        let api = Api::new("http://127.0.0.1:9", http, [0; 32]);
        let new = DeviceKeys::generate().unwrap();
        let handed = async |urk: &[u8; 32]| {
            let payload = PairingPayload {
                account_id: *a.state.account_id(),
                urk: pr_format::Secret::new(*urk),
                ask: pr_format::Secret::new(*a.ask.expose()),
                chain_head: a.state.head(),
                vault_heads: pr_format::VaultHeads::default(),
                existing_device_id: a.device.device_id,
            };
            let envelope = &a.key_envelope;
            RealClient::keys_handed_over(&api, &new, &a.state, envelope, &payload).await
        };
        let (urk, _) = handed(a.urk.as_bytes()).await.unwrap();
        assert_eq!(urk.as_bytes(), a.urk.as_bytes());
        let r = handed(&[7; 32]).await;
        assert_eq!(r.err(), Some(ClientError::PairingMismatch));
    }

    /// The client's check of a device name and the format's rule agree.
    #[test]
    fn device_name_characters_match_the_format() {
        for c in '\0'..=char::MAX {
            assert_eq!(
                DeviceInfo::name_char_ok(c),
                pr_format::is_device_name_char(c),
                "U+{:04X}",
                u32::from(c)
            );
        }
    }
}
