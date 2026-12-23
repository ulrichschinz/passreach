// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Attacks on the commit chains and the records of the vaults.

use pr_client::{AccessProof, Client, ClientResult, DeviceId, StayChoice, TrustState, WasUnlocked};
use pr_evil_server::attacks;
use pr_format::{CommitsResponse, Embedded, Signature, Signed, VaultHead};
use pr_vault::{BuiltCommit, Untrusted, VerifyError};

use crate::rogue::{NOW, Rogue};
use crate::vault_keys::settings;
use crate::world::{PW, Refusal, World, cases, login};

async fn refused_at_sync(name: &str, want: Refusal) {
    let w = World::new().await;
    let mut r = w.rogue().await;
    if name == "record-other-vault" {
        // The proxy learns a record of the account vault from the victim's
        // pull.
        settings(&w, &mut r).await;
    }
    r.be_busy().await;
    w.attack(name);
    w.sync_is_refused(want).await;
    // Nothing of the genuine changes is missing afterwards.
    let names: Vec<String> = w.victim.items().await.into_iter().map(|i| i.0).collect();
    for n in ["Bank", "Forum", "Mail 2", "Shop", "Written under attack"] {
        assert!(names.iter().any(|x| x == n), "{n} is missing: {names:?}");
    }
}

cases! { refused_at_sync;
    commit_dropped: "commit-dropped" => Refusal::Untrusted;
    commit_dropped_inside_a_page: "commit-dropped-inside" => Refusal::Malformed;
    commits_reordered: "commit-reordered" => Refusal::Malformed;
    commits_withheld: "commit-withheld" => Refusal::Untrusted;
    commit_signature_forged: "commit-signature-forged" => Refusal::Untrusted;
    old_head: "commit-rollback" => Refusal::Behind;
    behind_with_another_hash: "commit-behind-other-hash" => Refusal::Untrusted;
    head_forged: "commit-head-forged" => Refusal::Untrusted;
    new_head_forged: "commit-new-head-forged" => Refusal::Untrusted;
    record_altered: "record-altered" => Refusal::Untrusted;
    record_missing: "record-missing" => Refusal::Malformed;
    record_of_an_older_revision: "record-old-revision" => Refusal::Untrusted;
    record_of_another_item: "record-other-item" => Refusal::Untrusted;
    record_of_another_vault: "record-other-vault" => Refusal::Untrusted;
}

// `old_head` above: `spec/protocol.md` §6.9 calls an ancestor head
// `ServerBehind` and has the client upload the missing commits again
// (ADR 0725). `behind_with_another_hash` is no ancestor.

/// The server says "stored" and forgets the commit: the next sync notices and
/// sends it again.
#[tokio::test(flavor = "multi_thread")]
async fn commit_swallowed_after_the_push() {
    let w = World::new().await;
    w.attack("commit-swallowed");
    let vault = w.victim.client.vault();
    vault.create(login("Lost")).await.unwrap();
    w.victim.sync().await.expect("the server claims success");
    assert!(w.evil.fired() > 0);
    w.evil.honest();
    let before = w.victim.items().await;
    w.victim.sync().await.expect("sends the lost commit again");
    assert_eq!(w.victim.items().await, before);
    // It is on the server now.
    let (new, r) = w.kit_login().await;
    r.unwrap();
    assert_eq!(new.items().await, before);
}

/// Serves `built` as the new commits of their vault. So that the refusal has
/// the right reason and not just any, the same check runs here on the state the victim has (the rogue's): it must refuse
/// the page for the reason `want`.
async fn serve(w: &World, r: &Rogue, built: &[&BuiltCommit], want: Untrusted) {
    let vault = r.vault_id();
    let page = CommitsResponse {
        commits: built.iter().map(|b| b.commit.clone()).collect(),
        records: built.iter().flat_map(|b| b.records.clone()).collect(),
        head: built.last().unwrap().head(),
    };
    let authors = pr_sync::authors(&w.chain().await, &[vault]);
    let refused = pr_vault::verify_page(r.personal.state(), &page, &authors).map(drop);
    assert_eq!(refused, Err(VerifyError::Untrusted(want)));
    let vault = pr_sync::hex(&vault);
    w.evil.attack(attacks::on_commits(move |req, p, _| {
        req.path().contains(&vault).then(|| p.clone_from(&page))
    }));
}

/// The victim revokes the rogue ("revoke only").
pub async fn revoke(w: &World, r: &Rogue) {
    throw_out(w, r, WasUnlocked::No).await.unwrap();
}

/// The victim removes the rogue, with new keys unless it was locked.
pub async fn throw_out(w: &World, r: &Rogue, was: WasUnlocked) -> ClientResult<()> {
    remove(w, DeviceId::from_bytes(r.device.device_id), was).await
}

/// The victim removes the device `id`.
pub async fn remove(w: &World, id: DeviceId, was: WasUnlocked) -> ClientResult<()> {
    let devices = w.victim.client.devices();
    let preview = devices.stay_preview(Some(id.clone())).await?;
    let stay = StayChoice {
        head_seq: preview.head_seq,
        remaining: preview.devices.into_iter().map(|d| d.device.id).collect(),
    };
    let proof = AccessProof::Password(PW.into());
    devices.revoke(id, was, stay, proof).await.map(drop)
}

/// Two commits with the same counter, both validly signed by a colluding
/// device: the victim has the first, the server goes on with the second.
#[tokio::test(flavor = "multi_thread")]
async fn fork_of_the_commit_chain() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    let other = r.build(vec![r.record([1; 16], 1, "Bank", None)]);
    r.copy("Bank", "Seen by the victim").await;
    w.victim.sync().await.unwrap();
    refuse_the_branch(&w, &r, &other).await;
}

/// The same with two branches that hold the same records and differ only in
/// the time of the commit: every `state_root` is right, so that only the
/// `parent_hash` shows the fork.
#[tokio::test(flavor = "multi_thread")]
async fn fork_with_the_same_state() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    let records = vec![r.record([1; 16], 1, "Bank", None)];
    let seen = r.build(records.clone());
    let other = r.build_on(r.personal.state(), records, NOW + 1);
    let root = |b: &BuiltCommit| b.commit.content.value().state_root;
    assert_eq!(root(&seen), root(&other));
    assert_ne!(seen.head(), other.head());
    r.push(&seen).await;
    r.pull().await;
    w.victim.sync().await.unwrap();
    refuse_the_branch(&w, &r, &other).await;
}

/// The fork inside one page: a commit, then the successor of its twin that
/// differs only in time. Both commits are new to the victim, so that only
/// the comparison of the two shows the fork.
#[tokio::test(flavor = "multi_thread")]
async fn fork_inside_a_page() {
    let w = World::new().await;
    let r = w.rogue().await;
    let records = vec![r.record([1; 16], 1, "Bank", None)];
    let first = r.build(records.clone());
    let twin = r.build_on(r.personal.state(), records, NOW + 1);
    let next = vec![r.record([2; 16], 1, "Bank", None)];
    let next = r.build_on(&twin.state, next, NOW);
    serve(&w, &r, &[&first, &next], Untrusted::CommitFork).await;
    w.sync_is_refused(Refusal::Untrusted).await;
}

/// The victim and the rogue are at the counter of `other`, on another branch.
async fn refuse_the_branch(w: &World, r: &Rogue, other: &BuiltCommit) {
    // The other branch at the victim's counter, as a page and as a head.
    serve(w, r, &[other], Untrusted::CommitGap).await;
    w.refuse_sync(Refusal::Untrusted).await;
    let head = other.head();
    let vault = pr_sync::hex(&r.vault_id());
    w.evil.attack(attacks::on_commits(move |req, p, _| {
        req.path().contains(&vault).then(|| {
            p.commits.clear();
            p.records.clear();
            p.head = head.clone();
        })
    }));
    w.refuse_sync(Refusal::Untrusted).await;

    // The other branch grown past the victim's head.
    let records = vec![r.record([2; 16], 1, "Bank", None)];
    let next = r.build_on(&other.state, records, NOW);
    serve(w, r, &[&next], Untrusted::CommitFork).await;
    w.sync_is_refused(Refusal::Untrusted).await;
}

/// A colluding device signs a commit whose `state_root` is wrong.
#[tokio::test(flavor = "multi_thread")]
async fn wrong_state_root() {
    let w = World::new().await;
    let r = w.rogue().await;
    let mut built = r.build(vec![r.record([1; 16], 1, "Bank", None)]);
    let mut c = built.commit.content.value().clone();
    c.state_root[0] ^= 1;
    let content = Embedded::new(c).unwrap();
    let label = pr_crypto::labels::COMMIT;
    let signature = pr_crypto::sign(&r.device.sig, label, content.raw()).unwrap();
    built.commit = Signed {
        content,
        signature: Signature(signature),
    };
    serve(&w, &r, &[&built], Untrusted::StateRootMismatch).await;
    w.sync_is_refused(Refusal::Untrusted).await;
}

/// A revoked device goes on writing: with its real chain position (after
/// the revocation) and pretending it wrote before it.
#[tokio::test(flavor = "multi_thread")]
async fn commit_of_a_revoked_device() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    let before = r.chain.clone();
    revoke(&w, &r).await;
    r.chain = w.chain().await;
    assert!(!r.chain.is_active(&r.device.device_id));
    for chain in [r.chain.clone(), before] {
        r.chain = chain;
        let built = r.build(vec![r.record([1; 16], 1, "Bank", None)]);
        serve(&w, &r, &[&built], Untrusted::CommitAfterRevoke).await;
        Refusal::Untrusted.check(w.victim.sync().await);
        assert!(w.evil.fired() > 0);
        assert_eq!(w.victim.items().await.len(), 2);
    }
    w.evil.honest();
    w.victim.sync().await.unwrap();
}

/// A device that is not in the chain signs a commit.
#[tokio::test(flavor = "multi_thread")]
async fn commit_of_a_foreign_device() {
    let w = World::new().await;
    let mut r = w.rogue().await;
    r.device = pr_account::DeviceKeys::generate().unwrap();
    let built = r.build(vec![r.record([1; 16], 1, "Bank", None)]);
    serve(&w, &r, &[&built], Untrusted::CommitAuthor).await;
    w.sync_is_refused(Refusal::Untrusted).await;
}

/// The commits of one vault delivered for the other.
#[tokio::test(flavor = "multi_thread")]
async fn commits_of_another_vault() {
    let w = World::new().await;
    let r = w.rogue().await;
    let vault = r.vault_id();
    // A page of the personal vault that continues the account vault's
    // counter (0): its commit 1.
    let page = r.api.commits(&vault, Some(0)).await.unwrap();
    let first = page.commits[0].clone();
    let revision = first.content.value().ops.clone();
    let mut records = page.records;
    records.retain(|x| revision.iter().any(|o| o.item_id == x.item_id));
    let head = VaultHead {
        counter: 1,
        commit_hash: pr_crypto::h(first.hash_input()),
    };
    let own = pr_sync::hex(&vault);
    w.evil.attack(attacks::on_commits(move |req, p, _| {
        if req.path().contains(&own) {
            return None;
        }
        p.commits = vec![first.clone()];
        p.records.clone_from(&records);
        p.head = head.clone();
        Some(())
    }));
    w.sync_is_refused(Refusal::Untrusted).await;
}

/// Not a server attack but an author's: a validly signed commit whose
/// record does not open. The client must not lock itself out: the item is
/// damaged, everything else goes on (`spec/protocol.md` §6.4).
#[tokio::test(flavor = "multi_thread")]
async fn unreadable_record_is_an_author_error() {
    let mut w = World::new().await;
    let mut r = w.rogue().await;
    let wrong_key = pr_crypto::SymmetricKey::generate().unwrap();
    let built = r.build(vec![r.record([1; 16], 1, "Bank", Some(&wrong_key))]);
    r.push(&built).await;
    r.pull().await;
    r.copy("Bank", "After it").await;

    w.victim.sync().await.expect("not a reason to stop");
    assert_eq!(w.victim.client.status().trust, TrustState::Ok);
    let names: Vec<String> = w.victim.items().await.into_iter().map(|i| i.0).collect();
    // No device has ever read it, so it has no name. It is there.
    assert_eq!(names, ["", "After it", "Bank", "Mail"]);
    // The vault stays writable, and a restart gets through it too.
    let vault = w.victim.client.vault();
    vault.create(login("Later")).await.unwrap();
    w.victim.sync().await.unwrap();
    w.victim.restart();
    w.victim.load().await.unwrap();
    w.victim.unlock().await.unwrap();
    assert_eq!(w.victim.items().await.len(), 5);
    // Nothing can be done with it but to delete it.
    let vault = w.victim.client.vault();
    let unread = pr_client::ItemId::from_bytes([1; 16]);
    let r = vault.set_favorite(unread.clone(), true).await;
    assert!(
        matches!(r, Err(pr_client::ClientError::InvalidState { .. })),
        "{r:?}"
    );
    vault.delete_forever(unread).await.unwrap();
    w.victim.sync().await.unwrap();
    assert_eq!(w.victim.items().await.len(), 4);
}

/// `spec/protocol.md` §6.4, `spec/errors.md` §2 `Damaged`: an unreadable
/// new revision marks the item with the device that wrote it, and its
/// previous revision stays usable, also as the start of an edit.
#[tokio::test(flavor = "multi_thread")]
async fn a_damaged_item_stays_visible() {
    let w = World::new().await;
    let r = w.rogue().await;
    let wrong_key = pr_crypto::SymmetricKey::generate().unwrap();
    let (mail, _) = r.find("Mail");
    r.push(&r.build(vec![r.record(mail, 2, "Mail", Some(&wrong_key))]))
        .await;
    w.victim.sync().await.unwrap();
    let writer = Some(DeviceId::from_bytes(r.device.device_id));
    let shown = |list: Vec<pr_client::ItemSummary>| {
        let mut out: Vec<_> = list.into_iter().map(|i| (i.name, i.damaged_by)).collect();
        out.sort_by(|a, b| a.0.cmp(&b.0));
        out
    };
    let all = pr_client::ListFilter::default;
    let vault = w.victim.client.vault();
    let list = vault.list(all()).await.unwrap();
    let id = list.iter().find(|i| i.name == "Mail").unwrap().id.clone();
    let bank = ("Bank".to_owned(), None);
    let expected = [bank.clone(), ("Mail".to_owned(), writer.clone())];
    assert_eq!(shown(list), expected);
    assert_eq!(shown(vault.search("mail").await.unwrap()), expected[1..]);
    let view = vault.get(id.clone()).await.unwrap();
    assert_eq!(view.summary.damaged_by, writer);

    let (new, login) = w.kit_login().await;
    login.unwrap();
    let list = new.client.vault().list(all()).await.unwrap();
    assert_eq!(shown(list), expected);

    // The user writes it back; that repairs it everywhere.
    vault.set_favorite(id, true).await.unwrap();
    w.victim.sync().await.unwrap();
    new.sync().await.unwrap();
    for d in [&w.victim, &new] {
        let list = d.client.vault().list(all()).await.unwrap();
        assert_eq!(shown(list), [bank.clone(), ("Mail".to_owned(), None)]);
    }
}

/// A restarted device remembers its vault heads: with an older vault on the
/// server it opens its own copy and says that the server is behind.
#[tokio::test(flavor = "multi_thread")]
async fn old_head_at_unlock() {
    let mut w = World::new().await;
    w.victim.restart();
    w.victim.load().await.unwrap();
    w.attack("commit-rollback");
    w.victim.unlock().await.expect("opens its own copy");
    assert!(w.evil.fired() > 0);
    assert_eq!(w.victim.client.status().trust, TrustState::Restoring);
    assert_eq!(w.victim.items().await.len(), 2);
    w.evil.honest();
    w.victim.sync().await.unwrap();
    assert_eq!(w.victim.client.status().trust, TrustState::Ok);
    assert_eq!(w.victim.items().await.len(), 2);
}

/// Attachments come without a response signature; the hash in the item is
/// what protects them (`spec/api.md` §1.3).
#[tokio::test(flavor = "multi_thread")]
async fn attachment_altered() {
    let w = World::new().await;
    let vault = w.victim.client.vault();
    let list = vault.list(pr_client::ListFilter::default()).await.unwrap();
    let item = list[0].id.clone();
    let file = pr_client::SecretBytes::from(b"scan of a passport".to_vec());
    let added = vault.add_attachment(item.clone(), "scan.txt", file).await;
    let id = added.unwrap().id;
    w.attack("blob-altered");
    let r = vault.attachment(item.clone(), id.clone()).await;
    assert!(w.evil.fired() > 0);
    assert!(
        matches!(r, Err(pr_client::ClientError::AttachmentDamaged)),
        "{r:?}"
    );
    w.evil.honest();
    let genuine = vault.attachment(item.clone(), id.clone()).await.unwrap();
    assert_eq!(genuine.expose(), b"scan of a passport");

    // Only the content may come unsigned: an error must be signed.
    w.attack("blob-error-unsigned");
    Refusal::Identity.check(vault.attachment(item, id).await);
    assert!(w.evil.fired() > 0);
}

/// The stored content of an attachment comes without a signature, so its
/// length has a limit of its own.
#[tokio::test(flavor = "multi_thread")]
async fn endless_attachment() {
    const FLOOD: u64 = 256 * 1024 * 1024;
    let w = World::new().await;
    let vault = w.victim.client.vault();
    let list = vault.list(pr_client::ListFilter::default()).await.unwrap();
    let item = list[0].id.clone();
    let file = pr_client::SecretBytes::from(b"scan of a passport".to_vec());
    let added = vault.add_attachment(item.clone(), "scan.txt", file).await;
    let id = added.unwrap().id;
    w.evil.attack(attacks::after(|req, r, _| {
        let mut r = r.clone();
        r.flood = FLOOD;
        req.is("GET", "/v1/blobs/", "").then_some(r)
    }));
    let r = vault.attachment(item.clone(), id.clone()).await;
    assert!(w.evil.fired() > 0);
    assert!(r.is_err());
    let taken = w.evil.flooded();
    assert!(taken < FLOOD / 4, "the client took {taken} bytes");
    w.evil.honest();
    let genuine = vault.attachment(item, id).await.unwrap();
    assert_eq!(genuine.expose(), b"scan of a passport");
}
