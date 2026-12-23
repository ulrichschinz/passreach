// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Writes `fixture/client.bin`: a device that created an account on the
//! in-process server, saved and synced items, then changed two more without a
//! connection, so that the outbox holds commits. Usage: fixture FILE

#![forbid(unsafe_code)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "fixture writer, not shipped"
)]

use std::sync::{Arc, Mutex};

use pr_client::real::{RealClient, invite_link};
use pr_client::{Client, ListFilter, SecretString};
use pr_client_fuzz::{
    BASE, CheapPlatform, Direct, Offline, PASSWORD, RealSigner, State, VERSIONS, device, login,
};
use pr_mock_server::{Config, InProcess};
use pr_store::{MemoryStore, Table};

#[tokio::main(flavor = "current_thread")]
async fn main() {
    let out = std::env::args().nth(1).expect("usage: fixture FILE");
    let server = Arc::new(
        InProcess::new(Config {
            signer: Some(RealSigner::generate()),
            ..Config::default()
        })
        .unwrap(),
    );
    let link = invite_link(BASE, &server.server_id(), &server.add_invite(None));
    let http = Arc::new(Direct {
        server,
        sent: Mutex::default(),
    });
    let store = Arc::new(MemoryStore::new());
    let platform = Arc::new(CheapPlatform::default());
    let draft = |i: usize| login(VERSIONS[i].0, VERSIONS[i].1, VERSIONS[i].2);

    let c = RealClient::with_storage(http, store.clone(), platform.clone());
    c.load().await.unwrap();
    c.onboarding()
        .create_account(&link, SecretString::from(PASSWORD), device())
        .await
        .unwrap();
    let mail = c.vault().create(draft(0)).await.unwrap();
    c.sync().now().await.unwrap();
    c.vault()
        .update(mail.summary.id, mail.revision, draft(1))
        .await
        .unwrap();
    c.vault().create(draft(2)).await.unwrap();
    c.sync().now().await.unwrap();
    c.lock().await.unwrap();

    let c = RealClient::with_storage(Arc::new(Offline), store.clone(), platform.clone());
    c.load().await.unwrap();
    c.unlock_with_password(SecretString::from(PASSWORD))
        .await
        .unwrap();
    c.vault().create(draft(3)).await.unwrap();
    let bank = c.vault().list(ListFilter::default()).await.unwrap();
    let bank = bank.into_iter().find(|i| i.name == "Bank").unwrap();
    let bank = c.vault().get(bank.id).await.unwrap();
    c.vault()
        .update(bank.summary.id, bank.revision, draft(4))
        .await
        .unwrap();

    let slots = platform.0.lock().unwrap().clone();
    let state = State::dump(&*store, &slots).await;
    assert_eq!(State::decode(&state.encode()), state);
    let count = |t| state.entries.iter().filter(|(x, ..)| *x == t).count();
    assert!(count(Table::Outbox) > 0 && count(Table::Commits) > 0);
    std::fs::write(&out, state.encode()).unwrap();
    println!("{out}: {} entries", state.entries.len());
}
