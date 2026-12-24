// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! An independent look at what a device has on disk. The audit opens the
//! device's store file with the master password, verifies every stored
//! commit again from the first one and decrypts the items, using the same
//! verification code as the client but none of the client's own state.
//! It sees what the client API does not show yet: `state_root`, conflict
//! entries and every revision ever committed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;

use pr_account::{
    AccountSecretKey, ChainState, Composite, DerivedPassword, Password, PasswordKey, VaultRoots,
};
use pr_format::{CommitsResponse, Id16, ItemBody, KeyEnvelope, PwEnvelope, RecordKind, Wire};
use pr_store::{SqliteStore, Store, Table};
use pr_sync::Api;
use pr_sync::native::HyperHttp;
use pr_vault::{Keyring, RecordContent, Replica};

use crate::token::tokens_in;
use crate::worker::{DB, PASSWORD};

/// One item as it is on the device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AuditItem {
    /// The item is deleted for good.
    pub deleted: bool,
    /// Tokens in the visible fields, with the field.
    pub fields: BTreeSet<(String, String)>,
    /// Tokens anywhere in the current body: fields, password history,
    /// conflict entries. Empty for a deleted item.
    pub body: BTreeSet<String>,
    /// Number of conflict entries.
    pub conflicts: usize,
    /// The password history: token and time of replacement.
    pub history: Vec<(String, u64)>,
    /// In the trash.
    pub trashed: bool,
    /// In the archive.
    pub archived: bool,
    /// A favourite.
    pub favorite: bool,
}

/// One committed revision of an item.
#[derive(Clone, Debug, Default)]
pub struct Rev {
    /// Name of the device that wrote it.
    pub author: String,
    /// Its content (`deleted` for a tombstone), if this device received it.
    pub item: Option<AuditItem>,
}

/// Revisions of an item a device received. Devices differ here without
/// anything being wrong: a page with several commits names all of them, but
/// carries only the newest record of each item (`spec/protocol.md` §6.4).
/// Whoever wrote the next revision had the one before, so all devices
/// together hold every record.
#[derive(Clone, Debug, Default)]
pub struct Past {
    /// Every revision.
    pub revs: BTreeMap<u64, Rev>,
    /// Tokens in the conflict entries and the password history of the item
    /// when it was deleted for good, also if a change made elsewhere at the
    /// same time brought the item back.
    pub deleted: BTreeSet<String>,
}

/// What a device has on disk.
#[derive(Clone, Debug, Default)]
pub struct Audit {
    /// Counter and `state_root` of the personal vault.
    pub personal: (u64, String),
    /// Counter and `state_root` of the account vault.
    pub account: (u64, String),
    /// Commits in the stored outbox (both vaults).
    pub outbox: usize,
    /// The items of the personal vault, deleted ones included.
    pub items: BTreeMap<String, AuditItem>,
    /// Their older revisions.
    pub past: BTreeMap<String, Past>,
}

/// Audits devices of one account.
pub struct Auditor {
    rt: tokio::runtime::Runtime,
    api: Api,
    account_id: Id16,
    genesis: [u8; 32],
    /// Argon2id once per envelope.
    derived: Option<([u8; 32], DerivedPassword)>,
}

fn err(what: &str) -> impl Fn(&dyn core::fmt::Debug) -> String + '_ {
    move |e| format!("audit: {what}: {e:?}")
}

fn link_part<'a>(link: &'a str, key: &str) -> Result<&'a str, String> {
    link.split(['?', '&'])
        .find_map(|p| p.strip_prefix(key)?.strip_prefix('='))
        .ok_or_else(|| format!("audit: the kit link has no {key}"))
}

impl Auditor {
    /// An auditor for the account of the emergency kit `kit`, whose chain
    /// it reads from the server at `url` (checked against the kit).
    pub fn new(url: &str, kit: &str) -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(|e| format!("runtime: {e}"))?;
        let _in = rt.enter();
        let id = |k: &str| {
            pr_account::base32_decode::<32>(link_part(kit, k)?).map_err(|e| err("kit")(&e))
        };
        let api = Api::new(url, Arc::new(HyperHttp::new()), id("f")?);
        let account_id =
            pr_account::base32_decode::<16>(link_part(kit, "a")?).map_err(|e| err("kit")(&e))?;
        let genesis = id("g")?;
        drop(_in);
        Ok(Self {
            rt,
            api,
            account_id,
            genesis,
            derived: None,
        })
    }

    fn chain(&self) -> Result<(ChainState, PwEnvelope, KeyEnvelope), String> {
        self.rt.block_on(async {
            // The client pins the server key at its first signed answer.
            self.api
                .server_info()
                .await
                .map_err(|e| err("server")(&e))?;
            let boot = self
                .api
                .bootstrap(&self.account_id, None)
                .await
                .map_err(|e| err("bootstrap")(&e))?;
            let (mut chain, _) = ChainState::verify_bootstrap(&boot, &self.genesis, &Composite)
                .map_err(|e| err("chain")(&e))?;
            let mut env = boot.pw_envelope;
            let mut key_env = boot.key_envelope;
            while chain.head_seq() < boot.head_seq {
                let next = self
                    .api
                    .bootstrap(&self.account_id, Some(chain.head_seq()))
                    .await
                    .map_err(|e| err("bootstrap")(&e))?;
                chain = chain
                    .extend(&next.chain, &Composite)
                    .map_err(|e| err("chain")(&e))?;
                env = next.pw_envelope;
                key_env = next.key_envelope;
            }
            Ok((chain, env, key_env))
        })
    }

    fn password(&mut self, env: &PwEnvelope) -> Result<&DerivedPassword, String> {
        if self.derived.as_ref().is_none_or(|(s, _)| *s != env.salt) {
            let kdf = pr_account::envelope_kdf(env).map_err(|e| err("kdf")(&e))?;
            let key = Password::new(PASSWORD)
                .argon2id(&env.salt, &kdf)
                .map_err(|e| err("kdf")(&e))?;
            self.derived = Some((env.salt, DerivedPassword::new(env.salt, &kdf, key)));
        }
        match &self.derived {
            Some((_, d)) => Ok(d),
            None => Err("audit: no key".to_owned()),
        }
    }

    /// Audits the device whose data directory is `dir` (a worker's or the
    /// CLI's).
    pub fn device(&mut self, dir: &Path) -> Result<Audit, String> {
        let (chain, env, key_env) = self.chain()?;
        let store = SqliteStore::open(&dir.join(DB)).map_err(|e| err("store")(&e))?;
        let slot = format!("passreach-ask-{}", pr_sync::hex(&self.account_id));
        let ask = std::fs::read(dir.join("slots").join(slot)).map_err(|e| err("slot")(&e))?;
        let ask: [u8; 32] = ask.as_slice().try_into().map_err(|e| err("slot")(&e))?;
        let ask = AccountSecretKey::from_bytes(&ask);
        let urk = pr_account::open_pw_envelope(&chain, &env, &key_env, self.password(&env)?, &ask)
            .map_err(|e| err("password envelope")(&e))?
            .urk;
        let identity = pr_account::open_key_envelope(&chain, &key_env, &urk)
            .map_err(|e| err("key envelope")(&e))?;
        let (roots, _) = VaultRoots::from_envelope(&chain, &urk, &identity)
            .map_err(|e| err("vault roots")(&e))?;
        let ring = |vault: &Id16| -> Result<Keyring, String> {
            let mut keys = Keyring::new();
            for (epoch, root) in roots.iter() {
                let key = pr_account::vault_key(root, vault).map_err(|e| err("vault key")(&e))?;
                keys.insert(epoch, key);
            }
            Ok(keys)
        };

        let scan = |table, id: &Id16| -> Result<Vec<Vec<u8>>, String> {
            let rows = self
                .rt
                .block_on(store.scan(table, id))
                .map_err(|e| err("scan")(&e))?;
            Ok(rows.into_iter().map(|(_, v)| v).collect())
        };
        let account_vault = *chain.account_vault_id();
        let mut account = Replica::account_vault([0; 16], account_vault);
        replay(
            &mut account,
            &chain,
            &ring(&account_vault)?,
            &scan(Table::Commits, &account_vault)?,
        )?;
        let personal_id = *chain.personal_vault_id();
        let pages = scan(Table::Commits, &personal_id)?;
        let mut personal = Replica::new([0; 16], personal_id);
        personal.set_history_limit(usize::MAX);
        let mut past = replay(&mut personal, &chain, &ring(&personal_id)?, &pages)?;
        let mut items = BTreeMap::new();
        for (id, item) in personal.items() {
            let current = personal.current(id);
            if current.is_none() {
                return Err(format!(
                    "audit: item {} does not open: {:?}",
                    pr_sync::hex(id),
                    item.status()
                ));
            }
            let body = current.and_then(RecordContent::body);
            items.insert(pr_sync::hex(id), audit_item(body)?);
            let p = past.entry(pr_sync::hex(id)).or_default();
            for (rev, body) in item.history() {
                p.revs.entry(rev).or_default().item = Some(audit_item(Some(body))?);
            }
        }
        let outbox = scan(Table::Outbox, &account_vault)?.len();
        Ok(Audit {
            personal: root(&personal)?,
            account: root(&account)?,
            outbox: outbox + scan(Table::Outbox, &personal_id)?.len(),
            items,
            past,
        })
    }
}

fn root(r: &Replica) -> Result<(u64, String), String> {
    let root = r.state().state_root().map_err(|e| err("state root")(&e))?;
    let head = r.state().head().map_or(0, |h| h.counter);
    Ok((head, pr_sync::hex(&root)))
}

fn encoded(b: &ItemBody) -> Result<BTreeSet<String>, String> {
    b.encode()
        .map(|bytes| tokens_in(&bytes))
        .map_err(|e| err("item")(&e))
}

fn audit_item(body: Option<&ItemBody>) -> Result<AuditItem, String> {
    let mut a = AuditItem {
        deleted: body.is_none(),
        ..AuditItem::default()
    };
    let Some(b) = body else {
        return Ok(a);
    };
    a.body = encoded(b)?;
    a.conflicts = b.conflicts.as_ref().map_or(0, Vec::len);
    for h in b.password_history.iter().flatten() {
        let token = tokens_in(h.value.expose().as_bytes()).into_iter().next();
        a.history.push((token.unwrap_or_default(), h.replaced_at));
    }
    a.trashed = b.trashed_at.flatten().is_some();
    a.archived = b.archived.unwrap_or_default();
    a.favorite = b.favorite.unwrap_or_default();
    let mut add = |field: &str, text: &str| {
        for t in tokens_in(text.as_bytes()) {
            a.fields.insert((field.to_owned(), t));
        }
    };
    add("name", b.name.expose());
    if let Some(n) = &b.notes {
        add("notes", n.expose());
    }
    for u in b.uris.as_deref().unwrap_or_default() {
        add("uri", u.uri.expose());
    }
    for t in b.tags.as_deref().unwrap_or_default() {
        add("tag", t.expose());
    }
    for f in b.fields.as_deref().unwrap_or_default() {
        if let pr_format::FieldValue::Text(t) = &f.value {
            add(
                if f.sensitive { "password" } else { "username" },
                t.expose(),
            );
        }
    }
    Ok(a)
}

/// Replays the stored pages; returns what deletions for good took along.
fn replay(
    r: &mut Replica,
    chain: &ChainState,
    keys: &Keyring,
    pages: &[Vec<u8>],
) -> Result<BTreeMap<String, Past>, String> {
    let mut past: BTreeMap<String, Past> = BTreeMap::new();
    let authors = pr_sync::authors(chain, &[*r.state().vault_id()]);
    let names: BTreeMap<Id16, &str> = chain
        .devices()
        .map(|d| (d.cert.device_id, d.cert.name.as_str()))
        .collect();
    for bytes in pages {
        let page = CommitsResponse::decode(bytes).map_err(|e| err("stored page")(&e))?;
        pr_sync::apply_commits(r, &page, &authors, keys).map_err(|e| err("stored page")(&e))?;
        for commit in page.commits.iter().map(|c| c.content.value()) {
            let author = names.get(&commit.author_device_id).copied();
            for op in &commit.ops {
                let p = past.entry(pr_sync::hex(&op.item_id)).or_default();
                p.revs.entry(op.revision).or_default().author =
                    author.unwrap_or_default().to_owned();
            }
        }
        for record in page
            .records
            .iter()
            .filter(|r| r.kind == RecordKind::Tombstone)
        {
            let p = past.entry(pr_sync::hex(&record.item_id)).or_default();
            p.revs.entry(record.revision).or_default().item = Some(audit_item(None)?);
            let before = r.item(&record.item_id).and_then(|i| i.history().last());
            if let Some((_, body)) = before {
                // The fields themselves are left out: the model knows from the
                // deleting device whether it saw them.
                let i = audit_item(Some(body))?;
                let shown: BTreeSet<_> = i.fields.into_iter().map(|(_, t)| t).collect();
                p.deleted.extend(i.body.difference(&shown).cloned());
            }
        }
    }
    Ok(past)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kit_links_are_taken_apart() {
        let link = "passreach:kit?u=x&f=SERVER&a=ACC&g=GEN&k=KEY";
        assert_eq!(link_part(link, "f"), Ok("SERVER"));
        assert_eq!(link_part(link, "k"), Ok("KEY"));
        assert!(link_part(link, "z").is_err());
    }
}
