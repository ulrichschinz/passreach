// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Exchanged and weakened envelopes, forged bootstrap data.

use std::sync::{Arc, Mutex};

use pr_client::{AccessProof, Client, ClientError, SecretString};
use pr_evil_server::{Reply, attacks};
use pr_mock_server::cbor::{self, Value};

use crate::world::{PW, Refusal, World, cases};

/// No login attempt left the device: nothing derived from the password
/// reached the server.
fn nothing_was_sent(w: &World, from: usize) {
    let seen = w.seen_since(from);
    assert!(!seen.iter().any(|s| s.starts_with("POST")), "{seen:?}");
}

/// A new device with the kit, and the unlock of an enrolled device after a
/// restart.
async fn refused_at_login_and_unlock(name: &str, want: Refusal) {
    let mut w = World::new().await;
    w.attack(name);
    let seen = w.evil.history().len();
    let (new, r) = w.kit_login().await;
    want.check(r);
    assert!(w.evil.fired() > 0);
    assert!(!new.is_unlocked());
    nothing_was_sent(&w, seen);

    // An enrolled device unlocks with its own envelope. Of its password only
    // the kit-login verifier could ever travel, and does not.
    let seen = w.evil.history().len();
    w.opens_its_own_copy(want).await;
    let seen = w.seen_since(seen);
    let from_password = ["/v1/auth/emergency-kit", "/verifiers", "/envelope"];
    let sent = |s: &&String| from_password.iter().any(|p| s.ends_with(p));
    assert_eq!(seen.iter().find(sent), None);
}

cases! { refused_at_login_and_unlock;
    kdf_below_the_floor: "kdf-below-floor" => Refusal::Malformed;
    kdf_lowered_to_the_floor: "kdf-lowered" => Refusal::Untrusted;
    password_envelope_altered: "pw-envelope-altered" => Refusal::Untrusted;
}

/// The key envelope is needed (and checked) only by a new device.
#[tokio::test(flavor = "multi_thread")]
async fn key_envelope_altered() {
    let w = World::new().await;
    w.attack("key-envelope-altered");
    let seen = w.evil.history().len();
    let (new, r) = w.kit_login().await;
    Refusal::Untrusted.check(r);
    assert!(w.evil.fired() > 0);
    assert!(!new.is_unlocked());
    nothing_was_sent(&w, seen);
}

/// After a password change the old envelope is still well-formed and opens
/// with the old password: the server must not be able to bring it back.
#[tokio::test(flavor = "multi_thread")]
async fn password_envelope_from_before_a_change() {
    let w = World::new().await;
    let old = SecretString::from(PW);
    let new_pw = SecretString::from("another long enough password");
    let account = w.victim.client.account();
    account.change_password(old, new_pw).await.unwrap();
    w.attack("pw-envelope-old");
    // `kit_login` uses the old password, which opens the old envelope.
    let (new, r) = w.kit_login().await;
    Refusal::Untrusted.check(r);
    assert!(w.evil.fired() > 0);
    assert!(!new.is_unlocked());
}

/// The refusal must be the client's own. The genuine server also refuses an
/// old code, which would hide a missing check.
async fn recovery_is_refused(w: &World, code: SecretString) {
    let seen = w.evil.history().len();
    let (d, r) = w.recovery_login(code).await;
    assert!(w.evil.fired() > 0);
    nothing_was_sent(w, seen);
    Refusal::Untrusted.check(r);
    assert!(!d.is_unlocked());
}

#[tokio::test(flavor = "multi_thread")]
async fn recovery_envelope_altered() {
    let w = World::new().await;
    let code = w.recovery_code().await;
    w.attack("recovery-envelope-altered");
    recovery_is_refused(&w, code).await;
}

/// The recovery login needs the other two envelopes as well: for the
/// parameters of the new password and for the kit.
#[tokio::test(flavor = "multi_thread")]
async fn other_envelopes_altered_at_the_recovery_login() {
    let w = World::new().await;
    let code = w.recovery_code().await;
    for name in ["pw-envelope-altered", "key-envelope-altered"] {
        w.attack(name);
        recovery_is_refused(&w, code.clone()).await;
    }
}

/// The envelope of a replaced or removed code is still well-formed and opens
/// with that code: only the hash in the chain says that it no longer counts.
#[tokio::test(flavor = "multi_thread")]
async fn recovery_envelope_of_an_old_code() {
    let w = World::new().await;
    let old = w.recovery_code().await;
    w.recovery_code().await;
    w.attack("recovery-envelope-old");
    recovery_is_refused(&w, old.clone()).await;

    w.evil.honest();
    let account = w.victim.client.account();
    let proof = AccessProof::Password(PW.into());
    account.remove_recovery_code(proof).await.unwrap();
    w.attack("recovery-envelope-old");
    recovery_is_refused(&w, old).await;
}

/// The server answers the bootstrap with a complete account of its own:
/// valid signatures, matching envelopes, another genesis.
#[tokio::test(flavor = "multi_thread")]
async fn bootstrap_of_another_account() {
    let mut w = World::new().await;
    let password = pr_account::Password::new("chosen by the server");
    let own = pr_account::new_account(pr_account::NewAccountInput {
        device: pr_account::DeviceKeys::generate().unwrap(),
        device_name: "server".to_owned(),
        platform: "cli".to_owned(),
        password: &password,
        kdf: pr_crypto::KdfParams::new(65_536, 3, 1).unwrap(),
        time: 1_700_000_000,
    })
    .unwrap();
    let (genesis, pw, key) = (own.genesis, own.pw_envelope, own.key_envelope);
    w.evil.attack(attacks::on_bootstrap(move |b, _| {
        b.chain = vec![genesis.clone()];
        b.head_seq = 0;
        b.pw_envelope = pw.clone();
        b.key_envelope = key.clone();
        Some(())
    }));
    let (new, r) = w.kit_login().await;
    Refusal::Untrusted.check(r);
    assert!(w.evil.fired() > 0);
    assert!(!new.is_unlocked());
    w.opens_its_own_copy(Refusal::Untrusted).await;
}

/// The genesis entry as a test version before SCR-22 wrote it: without the
/// personal vault and the commitment to the first root.
fn as_before_scr22(body: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let mut v = cbor::decode(body).unwrap();
    let Value::Map(m) = &mut v else {
        panic!("a map")
    };
    let Some((_, Value::Array(chain))) = m.iter_mut().find(|(k, _)| *k == Value::Uint(1)) else {
        panic!("a chain")
    };
    let Value::Array(signed) = &mut chain[0] else {
        panic!("a signed entry")
    };
    let Value::Embedded { inner, .. } = &signed[0] else {
        panic!("an embedded entry")
    };
    let mut entry = (**inner).clone();
    let Value::Array(parts) = &mut entry else {
        panic!("an entry")
    };
    let Value::Map(payload) = &mut parts[6] else {
        panic!("a payload")
    };
    payload.retain(|(k, _)| ![7, 8].map(Value::Uint).contains(k));
    let hash = pr_crypto::h(&cbor::encode(&entry));
    signed[0] = Value::embed(entry);
    (cbor::encode(&v), hash)
}

/// An account of a test version before SCR-22: a device that signs in is told
/// what it is, but only if that is the account its kit names. Otherwise the
/// server could claim it of any account (ADR 0804).
#[tokio::test(flavor = "multi_thread")]
async fn an_account_of_an_older_test_version() {
    let mut w = World::new().await;
    let seen = Arc::new(Mutex::new([0u8; 32]));
    let note = seen.clone();
    w.evil.attack(attacks::after(move |req, reply, _| {
        let boot = req.is("GET", "/v1/account/bootstrap", "") && reply.status == 200;
        boot.then(|| {
            let (body, hash) = as_before_scr22(&reply.body);
            *note.lock().unwrap() = hash;
            Reply::new(200, body)
        })
    }));
    let (_, r) = w.kit_login().await;
    Refusal::Untrusted.check(r);

    let own = w.kit.expose().to_owned();
    let g = own.split('&').find(|p| p.starts_with("g=")).unwrap();
    let hash = pr_account::base32_encode(&*seen.lock().unwrap());
    w.kit = own.replace(g, &format!("g={hash}")).as_str().into();
    let (new, r) = w.kit_login().await;
    assert_eq!(r.err(), Some(ClientError::AccountFormatOld));
    assert!(!new.is_unlocked());
}
