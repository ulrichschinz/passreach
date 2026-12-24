// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device of the account that works for the attacker: it holds all keys
//! and signs what the client library never would. It talks to the genuine
//! server directly.

use std::sync::Arc;

use pr_account::{
    AccountKeys, AccountSecretKey, ChainState, Composite, DeviceKeys, EmergencyKit, Password,
    PreparedRekey, RekeyInput, VaultRoots, base32_decode,
};
use pr_crypto::SymmetricKey;
use pr_format::{
    BootstrapResponse, CommitPushRequest, Id16, ItemBody, RekeyRequest, SecretString,
    SignedChainEntry, VaultHead, VaultHeads,
};
use pr_sync::Api;
use pr_sync::native::HyperHttp;
use pr_vault::{Author, BuiltCommit, Changes, Keyring, Replica, build_commit};

use crate::world::{PW, World};

pub const NOW: u64 = 1_700_000_000;

pub struct Rogue {
    pub api: Api,
    pub device: DeviceKeys,
    pub chain: ChainState,
    pub personal: Replica,
    pub keys: Keyring,
    pub account: Replica,
    pub account_keys: Keyring,
    /// The account's keys at the epoch it has seen last.
    pub secrets: AccountKeys,
    /// Content for records that say nothing.
    sample: ItemBody,
    /// The next version of a password envelope it makes.
    version: u64,
}

fn keyring(epoch: u32, key: &SymmetricKey) -> Keyring {
    let mut k = Keyring::new();
    k.insert(epoch, SymmetricKey::from_bytes(key.as_bytes()));
    k
}

/// The keys of `vault` that `roots` give.
fn ring(roots: &VaultRoots, vault: &Id16) -> Keyring {
    let mut k = Keyring::new();
    for (epoch, root) in roots.iter() {
        k.insert(epoch, pr_account::vault_key(root, vault).unwrap());
    }
    k
}

impl World {
    /// The rogue joins with the kit; the victim has seen it join.
    pub async fn rogue(&self) -> Rogue {
        let r = Rogue::join(self).await;
        self.victim.sync().await.expect("honest sync");
        r
    }

    /// The verified chain at the genuine server.
    pub async fn chain(&self) -> ChainState {
        let kit = parse_kit(self.kit.expose());
        self.bootstrap(&kit).await.0
    }

    pub async fn bootstrap(&self, kit: &EmergencyKit) -> (ChainState, BootstrapResponse) {
        let api = self.genuine_api().await;
        let boot = api.bootstrap(&kit.account_id, None).await.unwrap();
        let (chain, _) =
            ChainState::verify_bootstrap(&boot, &kit.genesis_hash, &Composite).unwrap();
        (chain, boot)
    }

    pub async fn genuine_api(&self) -> Api {
        let http = Arc::new(HyperHttp::new());
        let api = Api::new(self.genuine_url(), http, self.evil.server_id());
        api.server_info().await.unwrap();
        api
    }
}

pub fn parse_kit(link: &str) -> EmergencyKit {
    let (_, query) = link.split_once('?').unwrap();
    let get = |key: &str| {
        query
            .split('&')
            .find_map(|p| p.strip_prefix(key)?.strip_prefix('='))
            .unwrap()
    };
    EmergencyKit {
        server_urls: Vec::new(),
        server_id: base32_decode(get("f")).unwrap(),
        account_id: base32_decode(get("a")).unwrap(),
        genesis_hash: base32_decode(get("g")).unwrap(),
        ask: AccountSecretKey::from_compact(get("k")).unwrap(),
    }
}

impl Rogue {
    async fn join(w: &World) -> Self {
        let kit = parse_kit(w.kit.expose());
        let (chain, boot) = w.bootstrap(&kit).await;
        let password = Password::new(PW);
        let (secrets, k_auth): (AccountKeys, _) = pr_account::kit_login(
            &kit,
            &chain,
            &boot.pw_envelope,
            &boot.key_envelope,
            &password,
        )
        .unwrap();
        let api = w.genuine_api().await;
        api.login_emergency_kit(&kit.account_id, k_auth.as_bytes())
            .await
            .unwrap();
        let device = DeviceKeys::generate().unwrap();
        let (entry, chain) = pr_account::device_add_recovery(
            &chain,
            &secrets.identity_sig,
            device.cert("rogue", "cli").unwrap(),
            NOW,
            &Composite,
        )
        .unwrap();
        api.chain_append(entry).await.unwrap();
        api.clear_token();
        api.login_device(&kit.server_id, &device).await.unwrap();

        let personal_id = *chain.personal_vault_id();
        let account_id = *chain.account_vault_id();
        let account_keys = ring(&secrets.roots, &account_id);
        let mut account = Replica::account_vault(device.device_id, account_id);
        pull(&api, &chain, &mut account, &account_keys).await;
        let keys = ring(&secrets.roots, &personal_id);
        let mut personal = Replica::new(device.device_id, personal_id);
        pull(&api, &chain, &mut personal, &keys).await;
        let sample = personal.visible().next().unwrap().1.clone();
        Self {
            api,
            device,
            chain,
            personal,
            keys,
            account,
            account_keys,
            secrets,
            sample,
            version: 100,
        }
    }

    pub fn vault_id(&self) -> Id16 {
        *self.personal.state().vault_id()
    }

    pub fn author(&self) -> Author<'_> {
        Author {
            account_id: *self.chain.account_id(),
            device_id: self.device.device_id,
            chain_seq: self.chain.head_seq(),
            key: &self.device.sig,
        }
    }

    pub async fn pull(&mut self) {
        self.chain = pr_sync::refresh_chain(&self.api, &self.chain)
            .await
            .unwrap();
        pull(&self.api, &self.chain, &mut self.personal, &self.keys).await;
    }

    /// The item called `name`.
    pub fn find(&self, name: &str) -> (Id16, ItemBody) {
        self.personal
            .visible()
            .find(|(_, b)| b.name.expose() == name)
            .map(|(id, b)| (*id, b.clone()))
            .unwrap()
    }

    /// Commits a new revision of `name` (called `new` afterwards).
    pub async fn edit(&mut self, name: &str, new: &str) {
        let (id, mut body) = self.find(name);
        body.name = SecretString::from(new);
        self.personal.edit(&id, body).unwrap();
        self.commit().await;
    }

    /// Commits a copy of `name` as a new item called `new`.
    pub async fn copy(&mut self, name: &str, new: &str) {
        let (_, mut body) = self.find(name);
        body.name = SecretString::from(new);
        self.personal.create(body).unwrap();
        self.commit().await;
    }

    async fn commit(&mut self) {
        let built = self
            .personal
            .prepare_commit(&self.author(), &self.keys, 0, NOW)
            .unwrap()
            .unwrap();
        self.push(&built).await;
        self.personal.commit_accepted(&built, &self.keys).unwrap();
    }

    pub async fn push(&self, built: &BuiltCommit) {
        let req = CommitPushRequest {
            commit: built.commit.clone(),
            records: built.records.clone(),
        };
        self.api.push(&self.vault_id(), &req).await.unwrap();
    }

    /// A commit on the current head that is only built, not sent.
    pub fn build(&self, records: Vec<pr_format::Record>) -> BuiltCommit {
        self.build_on(self.personal.state(), records, NOW)
    }

    /// A commit on `state`, made at `time`.
    pub fn build_on(
        &self,
        state: &pr_vault::VaultState,
        records: Vec<pr_format::Record>,
        time: u64,
    ) -> BuiltCommit {
        build_commit(
            state,
            Changes {
                records,
                purged: Vec::new(),
                epoch: 0,
                time,
                author: &self.author(),
            },
        )
        .unwrap()
    }

    /// A record of a new item with the content of `name`, sealed under
    /// `key` (the vault key if `None`).
    pub fn record(
        &self,
        item_id: Id16,
        revision: u64,
        name: &str,
        key: Option<&SymmetricKey>,
    ) -> pr_format::Record {
        use pr_vault::VaultKeys;
        let (_, body) = self.find(name);
        pr_vault::seal_record(
            key.unwrap_or_else(|| self.keys.key(0).unwrap()),
            &pr_vault::RecordMeta {
                vault_id: self.vault_id(),
                item_id,
                revision,
                base_revision: revision.checked_sub(1).filter(|b| *b > 0),
                epoch: 0,
            },
            &pr_vault::RecordContent::Item(Box::new(body)),
        )
        .unwrap()
    }

    /// Writes a record nobody can open over (or as) the item `id`, whose
    /// newest revision is `revision - 1`.
    pub async fn damage(&self, id: Id16, revision: u64) {
        let wrong = SymmetricKey::generate().unwrap();
        self.push(&self.build(vec![self.record(id, revision, "Bank", Some(&wrong))]))
            .await;
    }

    /// An item called `name` that is not in the vault.
    pub fn sample(&self, name: &str) -> ItemBody {
        let mut body = self.sample.clone();
        body.name = SecretString::from(name);
        body
    }

    /// The account's epoch.
    pub fn epoch(&self) -> u32 {
        self.chain.epoch()
    }

    /// Takes the account's present keys with the kit, and pulls both vaults.
    pub async fn catch_up(&mut self, w: &World) {
        let kit = parse_kit(w.kit.expose());
        let (chain, boot) = w.bootstrap(&kit).await;
        let password = Password::new(PW);
        let keys = pr_account::kit_login(
            &kit,
            &chain,
            &boot.pw_envelope,
            &boot.key_envelope,
            &password,
        );
        self.chain = chain;
        self.secrets = keys.unwrap().0;
        self.account_keys = ring(&self.secrets.roots, self.chain.account_vault_id());
        self.keys = ring(&self.secrets.roots, self.chain.personal_vault_id());
        self.account.reopen(&self.account_keys).unwrap();
        self.personal.reopen(&self.keys).unwrap();
        self.pull_account().await;
        self.pull().await;
    }

    /// Takes the keys of the newest rotation from its grant, like an honest
    /// device.
    pub async fn take_the_grant(&mut self) {
        let boot = self.api.bootstrap(self.chain.account_id(), None).await;
        let boot = boot.unwrap();
        let genesis = self.chain.genesis_hash();
        let (chain, _) = ChainState::verify_bootstrap(&boot, genesis, &Composite).unwrap();
        let grant = self.api.grants().await.unwrap().grant.unwrap();
        let (id, kem) = (&self.device.device_id, &self.device.kem);
        let key_env = &boot.key_envelope;
        let g =
            pr_account::accept_rekey_grant(&chain, id, kem, self.epoch(), &grant, key_env).unwrap();
        self.secrets = pr_account::unlock_identity(&chain, key_env, g.urk).unwrap();
        self.chain = chain;
    }

    /// The request for new keys that every device stays in, with an envelope
    /// that hands no earlier root on; it says so with zero bytes.
    pub fn rotation(&self) -> RekeyRequest {
        self.prepared(PW, &VaultRoots::default()).request
    }

    /// The whole rotation, with a password and earlier roots of its choice.
    pub fn prepared(&self, password: &str, roots: &VaultRoots) -> PreparedRekey {
        let head = |r: &Replica| {
            let h = r.state().head().unwrap();
            let head = VaultHead {
                counter: h.counter,
                commit_hash: h.commit_hash,
            };
            (*r.state().vault_id(), head)
        };
        let heads = [&self.account, &self.personal].map(head);
        let input = RekeyInput {
            state: &self.chain,
            signer: self.device.signer(),
            current_ik: &self.secrets.identity_sig,
            old_ask: &self.secrets.ask,
            roots,
            remaining: self.chain.active_devices(),
            vault_heads: VaultHeads(heads.into()),
            password: &Password::new(password),
            kdf: pr_crypto::KdfParams::DEFAULT,
            envelope_version: 50,
            time: NOW,
        };
        pr_account::prepare_rekey(input, &Composite).unwrap()
    }

    pub async fn pull_account(&mut self) {
        self.chain = pr_sync::refresh_chain(&self.api, &self.chain)
            .await
            .unwrap();
        let keys = &self.account_keys;
        pull(&self.api, &self.chain, &mut self.account, keys).await;
    }

    /// Writes `content` as the next revision of `id` in one of the vaults,
    /// marked with `epoch`, sealed under `key` or that vault's newest key.
    pub async fn write(
        &mut self,
        account: bool,
        id: Id16,
        epoch: u32,
        key: Option<&SymmetricKey>,
        content: &pr_vault::RecordContent,
    ) {
        let record = self.sealed(account, id, epoch, key, content);
        self.send(account, vec![record], Vec::new(), NOW).await;
    }

    pub fn sealed(
        &self,
        account: bool,
        id: Id16,
        epoch: u32,
        key: Option<&SymmetricKey>,
        content: &pr_vault::RecordContent,
    ) -> pr_format::Record {
        let r = if account {
            &self.account
        } else {
            &self.personal
        };
        let old = r.item(&id).map(|i| i.record().revision);
        let meta = pr_vault::RecordMeta {
            vault_id: *r.state().vault_id(),
            item_id: id,
            revision: old.unwrap_or(0) + 1,
            base_revision: old,
            epoch,
        };
        self.seal(account, &meta, key, content)
    }

    /// A record with exactly `meta`.
    pub fn seal(
        &self,
        account: bool,
        meta: &pr_vault::RecordMeta,
        key: Option<&SymmetricKey>,
        content: &pr_vault::RecordContent,
    ) -> pr_format::Record {
        use pr_vault::VaultKeys;
        let ring = if account {
            &self.account_keys
        } else {
            &self.keys
        };
        let newest = ring.key(ring.current_epoch().unwrap()).unwrap();
        pr_vault::seal_record(key.unwrap_or(newest), meta, content).unwrap()
    }

    /// Commits `records` and `purged` on the head this device knows.
    pub async fn send(
        &mut self,
        account: bool,
        records: Vec<pr_format::Record>,
        purged: Vec<Id16>,
        time: u64,
    ) {
        self.post(account, records, purged, time).await;
        if account {
            self.pull_account().await;
        } else {
            self.pull().await;
        }
    }

    /// [`Self::send`] without the pull. Returns the commit and its vault.
    async fn post(
        &self,
        account: bool,
        records: Vec<pr_format::Record>,
        purged: Vec<Id16>,
        time: u64,
    ) -> (BuiltCommit, Id16) {
        let r = if account {
            &self.account
        } else {
            &self.personal
        };
        let changes = Changes {
            records,
            purged,
            epoch: 0,
            time,
            author: &self.author(),
        };
        let built = build_commit(r.state(), changes).unwrap();
        let req = CommitPushRequest {
            commit: built.commit.clone(),
            records: built.records.clone(),
        };
        let vault = *r.state().vault_id();
        self.api.push(&vault, &req).await.unwrap();
        (built, vault)
    }

    /// So many commits to the account vault that a new device does not get
    /// what an item held before them (a client fetches only the last 200
    /// with every record).
    pub async fn bury(&mut self) {
        let content = pr_vault::RecordContent::Item(Box::new(self.sample("Nothing")));
        self.write_often(true, &content).await;
    }

    /// The same in the personal vault, with an item that is deleted.
    pub async fn bury_items(&mut self) {
        self.write_often(false, &pr_vault::RecordContent::Tombstone)
            .await;
    }

    async fn write_often(&mut self, account: bool, content: &pr_vault::RecordContent) {
        use pr_vault::VaultKeys;
        let epoch = self.epoch();
        let ring = if account {
            &self.account_keys
        } else {
            &self.keys
        };
        let key = SymmetricKey::from_bytes(ring.key(epoch).unwrap().as_bytes());
        let ring = &keyring(epoch, &key);
        for _ in 0..201 {
            let record = self.sealed(account, [6; 16], epoch, Some(&key), content);
            let (built, vault) = self.post(account, vec![record], Vec::new(), NOW).await;
            let r = if vault == self.vault_id() {
                &mut self.personal
            } else {
                &mut self.account
            };
            r.commit_accepted(&built, ring).unwrap();
        }
    }

    /// Writes `content` over `id` with the highest revision there is.
    pub async fn write_last(&mut self, account: bool, id: Id16, content: &pr_vault::RecordContent) {
        use pr_vault::VaultKeys;
        let (r, ring) = if account {
            (&self.account, &self.account_keys)
        } else {
            (&self.personal, &self.keys)
        };
        let epoch = self.epoch();
        let meta = pr_vault::RecordMeta {
            vault_id: *r.state().vault_id(),
            item_id: id,
            revision: u64::MAX,
            base_revision: r.item(&id).map(|i| i.record().revision),
            epoch,
        };
        let record = pr_vault::seal_record(ring.key(epoch).unwrap(), &meta, content).unwrap();
        self.send(account, vec![record], Vec::new(), NOW).await;
    }

    /// Anchors a password envelope with the account's right keys under a
    /// password only this device knows.
    pub async fn exchange_password(&mut self) {
        let urk = SymmetricKey::from_bytes(self.secrets.urk.as_bytes());
        self.anchor("nobody else knows this", &urk).await;
    }

    /// Anchors a password envelope under `password` that holds `urk`.
    pub async fn anchor(&mut self, password: &str, urk: &SymmetricKey) {
        self.chain = pr_sync::refresh_chain(&self.api, &self.chain)
            .await
            .unwrap();
        let version = self.version;
        self.version += 1;
        let (req, chain) = pr_account::change_password(
            &self.chain,
            self.device.signer(),
            urk,
            &self.secrets.ask,
            &Password::new(password),
            pr_crypto::KdfParams::DEFAULT,
            version,
            NOW,
            &Composite,
        )
        .unwrap();
        self.api.put_envelope(&req).await.unwrap();
        self.chain = chain;
    }

    /// New keys for every device, with good grants and every earlier root, but
    /// a password envelope that only this device opens.
    pub async fn rotate_under_its_own_password(&mut self) {
        let p = self.prepared("nobody else knows this", &self.secrets.roots);
        self.api.rekey(&p.request).await.unwrap();
        let keys = pr_account::unlock_identity(&p.state, &p.request.key_envelope, p.urk);
        (self.chain, self.secrets) = (p.state, keys.unwrap());
        self.account_keys = ring(&self.secrets.roots, self.chain.account_vault_id());
        self.keys = ring(&self.secrets.roots, self.chain.personal_vault_id());
    }

    /// Signs in again after the server was restored.
    pub async fn sign_in_again(&mut self, w: &World) {
        self.api.clear_token();
        let server = w.evil.server_id();
        self.api.login_device(&server, &self.device).await.unwrap();
        self.pull_account().await;
        self.pull().await;
    }

    /// A record under a random key, marked with `epoch`.
    pub async fn garbage(&mut self, account: bool, id: Id16, epoch: u32) {
        let wrong = SymmetricKey::generate().unwrap();
        let content = pr_vault::RecordContent::Item(Box::new(self.sample.clone()));
        self.write(account, id, epoch, Some(&wrong), &content).await;
    }

    /// A signed `device_add` of a new helper device on `chain`.
    pub fn helper(&self, chain: &ChainState, name: &str) -> (SignedChainEntry, ChainState) {
        let helper = DeviceKeys::generate().unwrap();
        pr_account::device_add(
            chain,
            self.device.signer(),
            helper.cert(name, "cli").unwrap(),
            NOW,
            &Composite,
        )
        .unwrap()
    }

    /// Adds a helper device at the genuine server.
    pub async fn add_helper(&mut self, name: &str) {
        let (entry, chain) = self.helper(&self.chain, name);
        self.api.chain_append(entry).await.unwrap();
        self.chain = chain;
    }

    /// Something of everything for the victim's next sync: two chain
    /// entries and three commits.
    pub async fn be_busy(&mut self) {
        self.add_helper("tablet").await;
        self.add_helper("phone").await;
        self.edit("Mail", "Mail 2").await;
        self.copy("Bank", "Shop").await;
        self.copy("Bank", "Forum").await;
    }
}

async fn pull(api: &Api, chain: &ChainState, r: &mut Replica, keys: &Keyring) {
    let id = *r.state().vault_id();
    loop {
        let page = api.commits(&id, pr_sync::pull_after(r)).await.unwrap();
        let authors = pr_sync::authors(chain, &[id]);
        if pr_sync::apply_commits(r, &page, &authors, keys).unwrap().0 {
            return;
        }
    }
}
