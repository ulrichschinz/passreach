// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! A device of the account that works for the attacker: it holds all keys
//! and signs what the client library never would. It talks to the genuine
//! server directly.

use std::sync::Arc;

use pr_account::{
    AccountKeys, AccountSecretKey, ChainState, Composite, DeviceKeys, EmergencyKit, Password,
    base32_decode,
};
use pr_crypto::SymmetricKey;
use pr_format::{
    BootstrapResponse, CommitPushRequest, Id16, ItemBody, SecretString, SignedChainEntry,
    VaultKeysBody, VaultKind, Wire,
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
    account_keys: Keyring,
    /// Content for records that say nothing.
    sample: ItemBody,
}

fn keyring(epoch: u32, key: &SymmetricKey) -> Keyring {
    let mut k = Keyring::new();
    k.insert(epoch, SymmetricKey::from_bytes(key.as_bytes()));
    k
}

/// `VK_account` of the epoch `urk` belongs to.
fn account_key(urk: &SymmetricKey) -> SymmetricKey {
    let mut vk = [0u8; 32];
    let label = pr_crypto::labels::ACCOUNT_VAULT;
    pr_crypto::hkdf(urk.as_bytes(), &[], label, &[], &mut vk).unwrap();
    SymmetricKey::from_bytes(&vk)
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
        let (keys, k_auth): (AccountKeys, _) = pr_account::kit_login(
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
            &keys.identity_sig,
            device.cert("rogue", "cli").unwrap(),
            NOW,
            &Composite,
        )
        .unwrap();
        api.chain_append(entry).await.unwrap();
        api.clear_token();
        api.login_device(&kit.server_id, &device).await.unwrap();

        let personal_id = api
            .account()
            .await
            .unwrap()
            .vaults
            .iter()
            .find(|v| v.kind == VaultKind::Personal)
            .unwrap()
            .vault_id;
        let mut account_keys = Keyring::new();
        account_keys.insert(chain.epoch(), account_key(&keys.urk));
        let account_id = *chain.account_vault_id();
        let mut account = Replica::account_vault(device.device_id, account_id);
        pull(&api, &chain, &mut account, &account_keys).await;
        let vault_keys = account
            .visible()
            .filter(|(_, b)| b.item_type == "vault-keys")
            .map(|(_, b)| VaultKeysBody::decode(&b.encode().unwrap()).unwrap())
            .find(|k| k.vault_id == personal_id)
            .unwrap();
        let mut keys = Keyring::new();
        for (e, k) in &vault_keys.keys {
            let e = u32::try_from(*e).unwrap();
            keys.insert(e, SymmetricKey::from_bytes(k.expose()));
        }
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
            sample,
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

    /// The account vault's item with the personal vault key.
    pub fn vault_keys_id(&self) -> Id16 {
        let mut items = self.account.visible();
        *items.find(|(_, b)| b.item_type == "vault-keys").unwrap().0
    }

    /// Overwrites the record with the personal vault key: with one nobody
    /// can open, or with its deletion.
    pub async fn ruin_vault_keys(&self, delete: bool) {
        let id = self.vault_keys_id();
        let r = &self.account;
        let wrong = SymmetricKey::generate().unwrap();
        let revision = r.item(&id).unwrap().record().revision;
        let meta = pr_vault::RecordMeta {
            vault_id: *r.state().vault_id(),
            item_id: id,
            revision: revision + 1,
            base_revision: Some(revision),
            epoch: 0,
        };
        let (key, content) = if delete {
            (self.account_key(), &pr_vault::RecordContent::Tombstone)
        } else {
            (&wrong, r.current(&id).unwrap())
        };
        let record = pr_vault::seal_record(key, &meta, content).unwrap();
        let built = self.build_on(r.state(), vec![record], NOW);
        let req = CommitPushRequest {
            commit: built.commit,
            records: built.records,
        };
        self.api.push(r.state().vault_id(), &req).await.unwrap();
    }

    fn account_key(&self) -> &SymmetricKey {
        use pr_vault::VaultKeys;
        let epoch = self.account_keys.current_epoch().unwrap();
        self.account_keys.key(epoch).unwrap()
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
        if let Ok((keys, _)) = keys {
            self.account_keys
                .insert(chain.epoch(), account_key(&keys.urk));
        }
        self.chain = chain;
        self.pull_account().await;
        for (e, k) in self.vault_keys().keys {
            let e = u32::try_from(e).unwrap();
            if self.keys.epochs().all(|known| known != e) {
                self.keys.insert(e, SymmetricKey::from_bytes(k.expose()));
            }
        }
        self.pull().await;
    }

    pub async fn pull_account(&mut self) {
        self.chain = pr_sync::refresh_chain(&self.api, &self.chain)
            .await
            .unwrap();
        let keys = &self.account_keys;
        pull(&self.api, &self.chain, &mut self.account, keys).await;
    }

    /// The `vault-keys` item of the personal vault as the server has it.
    pub fn vault_keys(&self) -> VaultKeysBody {
        let mut items = self.account.visible();
        let (_, b) = items.find(|(_, b)| b.item_type == "vault-keys").unwrap();
        VaultKeysBody::decode(&b.encode().unwrap()).unwrap()
    }

    /// Writes `content` as the next revision of `id` in one of the vaults,
    /// marked with `epoch`, sealed under `key` or the account's present key.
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
        pr_vault::seal_record(key.unwrap_or_else(|| self.account_key()), &meta, content).unwrap()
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
