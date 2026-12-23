// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The server took a request and the answer is lost or denied
//! (`spec/api.md` §1.9): the client says what is true, and sends nothing
//! twice.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering::SeqCst};

use pr_client::{Client, ClientError, ClientResult, SecretString, WasUnlocked};
use pr_evil_server::{Attack, History, Reply, Request, Sign, attacks};
use pr_format::{BootstrapResponse, ErrorBody, Wire};

use crate::commits::throw_out;
use crate::world::{Device, PW, Refusal, World, login};

const NEW: &str = "another long enough password";

/// An answer of the server's own, or (`signed` = false) of the proxy in
/// front of it.
fn error(status: u16, code: &str, signed: bool) -> Reply {
    if !signed {
        return Reply {
            sign: Sign::Header(None),
            ..Reply::new(status, Vec::new())
        };
    }
    let body = ErrorBody {
        code: code.to_owned(),
        detail: None,
    };
    Reply::new(status, body.encode().unwrap())
}

fn hang_up() -> Reply {
    Reply {
        hang_up: true,
        ..Reply::new(200, Vec::new())
    }
}

fn is_append(req: &Request) -> bool {
    req.is("POST", "/v1/account/chain", "")
}

fn is_envelope(req: &Request) -> bool {
    req.is("PUT", "/v1/account/envelope", "")
}

/// What may come instead of the answer to a stored password change.
fn denials() -> [Reply; 7] {
    [
        error(504, "", false),
        error(502, "", false),
        error(500, "Internal", true),
        error(409, "ChainConflict", true),
        // No server says this after it stored the entry, unless it is broken
        // or lies.
        error(403, "Forbidden", true),
        error(301, "Moved", true),
        hang_up(),
    ]
}

fn stored_but(answer: Reply) -> Arc<dyn Attack> {
    attacks::after(move |req, r, _| (is_envelope(req) && r.status == 200).then(|| answer.clone()))
}

async fn unlock(d: &Device, password: &str) -> ClientResult<()> {
    d.client.lock().await.unwrap();
    d.client
        .unlock_with_password(password.into())
        .await
        .map(drop)
}

async fn change_password(w: &World, new: &str) -> ClientResult<()> {
    let account = w.victim.client.account();
    account
        .change_password(SecretString::from(PW), new.into())
        .await
        .map(drop)
}

/// The new password is in force: the client says so, and opens with it.
#[tokio::test(flavor = "multi_thread")]
async fn password_change_stored_but_denied() {
    for answer in denials() {
        let w = World::new().await;
        let what = format!("{} {}", answer.status, answer.hang_up);
        w.evil.attack(stored_but(answer));
        change_password(&w, NEW).await.expect(&what);
        assert!(w.evil.fired() > 0);
        w.evil.honest();
        w.victim.sync().await.unwrap();
        let old = unlock(&w.victim, PW).await;
        assert!(
            matches!(old, Err(ClientError::WrongPassword { .. })),
            "{old:?}"
        );
        unlock(&w.victim, NEW).await.expect(&what);
    }
}

/// The same at a login with the recovery code, which sets a new password.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_stored_but_denied() {
    for answer in denials() {
        let w = World::new().await;
        let code = w.recovery_code().await;
        let what = format!("{} {}", answer.status, answer.hang_up);
        w.evil.attack(stored_but(answer));
        let (d, r) = w.recovery_login(code).await;
        r.expect(&what);
        assert!(w.evil.fired() > 0);
        assert_eq!(d.items().await.len(), 2);
        assert_eq!(w.chain().await.devices().count(), 2);
        w.evil.honest();
        d.sync().await.unwrap();
        unlock(&d, NEW).await.expect(&what);
    }
}

/// The server did not take the change. If it says so itself, that is the
/// answer; behind the error of a proxy the request may still be under way,
/// so the client says that it does not know.
#[tokio::test(flavor = "multi_thread")]
async fn password_change_not_stored() {
    for (answer, known) in [
        (error(409, "ChainConflict", true), true),
        (error(403, "Forbidden", true), true),
        (error(504, "", false), false),
        (hang_up(), false),
    ] {
        let w = World::new().await;
        w.evil.attack(attacks::before(move |req, _| {
            is_envelope(req).then(|| answer.clone())
        }));
        let r = change_password(&w, NEW).await;
        assert!(w.evil.fired() > 0);
        let unknown = matches!(&r, Err(ClientError::InvalidState { reason })
            if reason.contains("may have taken effect"));
        assert!(r.is_err() && unknown != known, "{r:?}");
        w.evil.honest();
        unlock(&w.victim, PW)
            .await
            .expect("the old one still opens");
        change_password(&w, NEW).await.expect("a second try works");
    }
}

/// `device_revoke` and the end of a rotation look for their entry too.
#[tokio::test(flavor = "multi_thread")]
async fn revocation_and_end_of_a_rotation() {
    for name in ["append-conflict", "append-unanswered"] {
        let w = World::new().await;
        let (locked, open) = (w.rogue().await, w.rogue().await);
        w.attack(name);
        let from = w.evil.history().len();
        throw_out(&w, &locked, WasUnlocked::No).await.expect(name);
        assert!(w.evil.fired() > 0);
        let chain = w.chain().await;
        assert!(!chain.is_active(&locked.device.device_id));
        throw_out(&w, &open, WasUnlocked::Yes).await.expect(name);
        let account = w.victim.client.account();
        w.attack(name);
        account.confirm_rotation_kit().await.expect(name);
        assert!(w.evil.fired() > 0);
        assert!(w.chain().await.rotation().is_none());
        assert!(account.rotation_state().await.unwrap().is_none());
        let sent = w.seen_since(from);
        let appends = sent.iter().filter(|s| *s == "POST /v1/account/chain");
        assert_eq!(appends.count(), 2, "sent twice: {sent:?}");
        w.evil.honest();
        w.victim.sync().await.unwrap();
    }
}

/// Drops the enrolment and changes `change` in what the new device reads
/// when it looks for its entry.
struct AtTheLookup {
    refused: AtomicBool,
    append: Reply,
    change: Box<dyn Fn(&mut BootstrapResponse) + Send + Sync>,
}

fn at_the_lookup(
    append: Reply,
    change: impl Fn(&mut BootstrapResponse) + Send + Sync + 'static,
) -> Arc<dyn Attack> {
    Arc::new(AtTheLookup {
        refused: AtomicBool::new(false),
        append,
        change: Box::new(change),
    })
}

impl Attack for AtTheLookup {
    fn before(&self, req: &Request, _: &History) -> Option<Reply> {
        (is_append(req) && !self.refused.swap(true, SeqCst)).then(|| self.append.clone())
    }

    fn after(&self, req: &Request, r: &Reply, _: &History) -> Option<Reply> {
        let lookup = req.is("GET", "/v1/account/bootstrap", "") && self.refused.load(SeqCst);
        if !lookup {
            return None;
        }
        let mut b = BootstrapResponse::decode(&r.body).ok()?;
        (self.change)(&mut b);
        Some(Reply::new(200, b.encode().ok()?))
    }
}

/// While the new device looks for its entry the server shows it another
/// envelope: refused like one at the beginning.
#[tokio::test(flavor = "multi_thread")]
async fn enrolment_with_an_exchanged_envelope() {
    let w = World::new().await;
    let code = w.recovery_code().await;
    let change = |b: &mut BootstrapResponse| b.pw_envelope.envelope_version += 1;
    let refused = || error(409, "ChainConflict", true);
    w.evil.attack(at_the_lookup(refused(), change));
    let (d, r) = w.kit_login().await;
    Refusal::Untrusted.check(r);
    assert!(!d.is_unlocked());
    w.evil.attack(at_the_lookup(refused(), change));
    let (d, r) = w.recovery_login(code).await;
    Refusal::Untrusted.check(r);
    assert!(!d.is_unlocked());
    assert_eq!(w.chain().await.devices().count(), 1);
}

/// The enrolment token is spent, but the entry is not there: the device
/// logs in again and enrols once.
#[tokio::test(flavor = "multi_thread")]
async fn enrolment_with_a_spent_token() {
    let w = World::new().await;
    let code = w.recovery_code().await;
    let spent = || at_the_lookup(error(401, "SessionExpired", true), |_| ());
    let logins = |from: usize, path: &str| {
        let seen = w.seen_since(from);
        seen.iter().filter(|s| s.ends_with(path)).count()
    };
    w.evil.attack(spent());
    let from = w.evil.history().len();
    let (d, r) = w.kit_login().await;
    r.expect("enrolled with a new token");
    assert_eq!(logins(from, "/v1/auth/emergency-kit"), 2);
    assert_eq!(d.items().await.len(), 2);
    w.evil.attack(spent());
    let from = w.evil.history().len();
    let (d, r) = w.recovery_login(code).await;
    r.expect("enrolled with a new token");
    assert_eq!(logins(from, "/v1/auth/identity"), 2);
    assert_eq!(d.items().await.len(), 2);
    assert_eq!(w.chain().await.devices().count(), 3);
}

/// The keys are rotated while a new device enrols. What it holds are the
/// old keys: it stops, and the new kit works.
#[tokio::test(flavor = "multi_thread")]
async fn rotation_during_an_enrolment() {
    let mut w = World::new().await;
    let r = w.rogue().await;
    let (_, joined) = w.kit_login().await;
    joined.unwrap();
    let recorded = |path: &str| {
        let all = w.evil.history();
        let last = all.iter().rev().find(|x| x.request.path() == path);
        Reply::new(200, last.unwrap().body.clone())
    };
    let boot = recorded("/v1/account/bootstrap");
    let session = recorded("/v1/auth/emergency-kit");
    throw_out(&w, &r, WasUnlocked::Yes).await.unwrap();
    w.victim
        .client
        .vault()
        .create(login("After"))
        .await
        .unwrap();
    w.victim.sync().await.unwrap();
    let devices = w.chain().await.devices().count();

    // The login began before the rotation; its enrolment comes too late.
    let late = Arc::new(AtomicBool::new(false));
    w.evil
        .attack(attacks::before(move |req, _| match req.path() {
            "/v1/account/bootstrap" if !late.load(SeqCst) => Some(boot.clone()),
            "/v1/auth/emergency-kit" => Some(session.clone()),
            _ if is_append(req) => {
                late.store(true, SeqCst);
                Some(error(409, "ChainConflict", true))
            }
            _ => None,
        }));
    let (d, r) = w.kit_login().await;
    assert!(w.evil.fired() >= 3);
    assert!(
        matches!(&r, Err(ClientError::Server { code }) if code == "ChainConflict"),
        "{r:?}"
    );
    assert!(!d.is_unlocked());
    assert_eq!(w.chain().await.devices().count(), devices);

    w.evil.honest();
    let account = w.victim.client.account();
    let proof = pr_client::AccessProof::Password(PW.into());
    w.kit = account.emergency_kit(proof).await.unwrap().link;
    let (d, r) = w.kit_login().await;
    r.expect("the new kit works");
    assert_eq!(d.items().await.len(), 3);
}
