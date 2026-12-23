// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Exchanged and weakened envelopes, forged bootstrap data.

use pr_client::{AccessProof, Client, SecretString};
use pr_evil_server::attacks;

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
