// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! What a device reads back from its store: account metadata, sealed device
//! keys, bootstrap pages, commit pages and the outbox (ADR 0680). The input
//! is a list of edits of an honest device's store; then the client loads
//! and unlocks without a connection.
//!
//! Oracles: nothing panics; every item shown is one the honest device
//! saved, unchanged; without edits everything is there; an unlock that fails
//! leaves the client locked; without the marks of what the device has
//! verified (ADR 0828) the same is shown; whether it fails or not, the outbox on disk stays
//! as it is (it holds the only copy of changes that were never sent).

#![no_main]

use std::sync::{Arc, Mutex};

use libfuzzer_sys::fuzz_target;
use pr_client::real::RealClient;
use pr_client::{Client, FieldValue, ListFilter, SecretString};
use pr_client_fuzz::{CheapPlatform, Offline, PASSWORD, State, VERSIONS, honest};
use pr_fuzz_support::{Cursor, block_on};
use pr_store::{Store, Table};

/// Applies one edit to an entry's value or key.
fn edit(c: &mut Cursor<'_>, s: &mut State) {
    if s.entries.is_empty() {
        c.byte();
        return;
    }
    let i = usize::from(c.byte()) % s.entries.len();
    let op = c.byte();
    let value = &mut s.entries[i].2;
    let at = usize::from(c.u16()) % value.len().max(1);
    match op % 9 {
        0 => {
            for (dst, src) in value[at..].iter_mut().zip(c.bytes()) {
                *dst = *src;
            }
        }
        1 => {
            if let Some(b) = value.get_mut(at) {
                *b ^= c.byte().max(1);
            }
        }
        2 => value.truncate(at),
        3 => value.extend_from_slice(c.bytes()),
        4 => {
            let bytes = c.bytes().to_vec();
            value.splice(at..at, bytes);
        }
        5 => *value = c.bytes().to_vec(),
        6 => {
            s.entries.remove(i);
        }
        7 => {
            // Another entry's value under this key.
            let j = at % s.entries.len();
            s.entries[i].2 = s.entries[j].2.clone();
        }
        _ => {
            // The same value again under a neighbouring key.
            let (t, mut k, v) = s.entries[i].clone();
            if let Some(b) = k.last_mut() {
                *b = c.byte();
            }
            s.entries.retain(|(t2, k2, _)| (*t2, k2) != (t, &k));
            s.entries.push((t, k, v));
        }
    }
}

/// Name, user name and password of what a client on `state` shows, sorted;
/// `None` if it does not open.
async fn shown(state: State, edited: bool) -> Option<Vec<[String; 3]>> {
    let store = state.store().await;
    let outbox = store.scan(Table::Outbox, &[]).await.unwrap();
    let platform = Arc::new(CheapPlatform(Mutex::new(state.slots)));
    let client = RealClient::with_storage(Arc::new(Offline), store.clone(), platform);
    let mut opened = client.load().await.map(|_| ());
    if opened.is_ok() {
        opened = client
            .unlock_with_password(SecretString::from(PASSWORD))
            .await
            .map(|_| ());
    }
    assert_eq!(
        store.scan(Table::Outbox, &[]).await.unwrap(),
        outbox,
        "the outbox changed without a connection"
    );
    if let Err(e) = opened {
        assert!(edited, "the honest state does not open: {e}");
        assert!(!client.status().is_unlocked());
        assert!(client.vault().list(ListFilter::default()).await.is_err());
        return None;
    }
    assert!(client.status().is_unlocked());
    let mut out = Vec::new();
    for item in client.vault().list(ListFilter::default()).await.unwrap() {
        let view = client.vault().get(item.id).await.unwrap();
        let hidden = view.fields.iter().find_map(|f| match &f.value {
            FieldValue::Hidden { handle } => Some(handle.clone()),
            _ => None,
        });
        let password = client.vault().reveal(hidden.unwrap()).await.unwrap();
        let user = item.subtitle.unwrap_or_default();
        out.push([item.name, user, password.expose().to_owned()]);
    }
    out.sort();
    Some(out)
}

async fn check(state: State, edited: bool) {
    let mut unmarked = state.clone();
    let marks = |k: &[u8]| k.starts_with(b"vault-verified/");
    unmarked.entries.retain(|(_, k, _)| !marks(k));
    let marked = unmarked != state;
    assert!(edited || marked, "the honest state has no mark");
    let items = shown(state, edited).await;
    if !edited {
        assert_eq!(items.as_ref().map(Vec::len), Some(3));
    }
    for [name, user, password] in items.iter().flatten() {
        assert!(
            VERSIONS.contains(&(name.as_str(), user.as_str(), password.as_str())),
            "an item nobody saved: {name} {user}"
        );
    }
    if marked {
        let full = shown(unmarked, edited).await;
        assert_eq!(items, full, "a mark of verified commits hides something");
    }
}

fuzz_target!(|data: &[u8]| {
    let mut state = honest().clone();
    let mut c = Cursor(data);
    while !c.is_empty() {
        edit(&mut c, &mut state);
    }
    let edited = state != *honest();
    block_on(check(state, edited));
});
