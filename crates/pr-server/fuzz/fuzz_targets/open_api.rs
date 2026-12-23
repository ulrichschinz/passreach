// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Up to twelve requests of a caller who has no session, against a server
//! with passreachd's signature checks and two existing accounts. The first
//! byte: bit 0 turns the rate limits on.
//!
//! Oracles: see `pr_server_fuzz::oracle` and `send`: above all, a login
//! succeeds only with the recorded secret of the emergency kit (the token it
//! gives is not used). No endpoint that needs a token answers with success,
//! whatever 32-byte value of an earlier answer is tried as one, and the
//! existing accounts and their vaults stay as they are.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::Cursor;
use pr_mock_server::cbor::{Value, decode};
use pr_server_fuzz::{Req, Session, fixture, run, send, server};

/// The accounts and vaults that existed before, as ids and encodings.
fn parts(snapshot: &[u8]) -> Vec<Value> {
    let v = decode(snapshot).unwrap();
    [2, 3]
        .iter()
        .flat_map(|i| v.at(*i).unwrap().as_array().unwrap().to_vec())
        .collect()
}

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor(data);
    let server = server(&fixture().snapshot, true, c.byte() & 1 == 1).unwrap();
    run(async {
        let mut s = Session::new(true, true);
        for _ in 0..12 {
            if c.is_empty() {
                break;
            }
            let r = Req::read(&mut c, &s);
            let status = send(&server, &mut s, &r, true).await;
            if let Some(e) = r.endpoint().filter(|e| e.auth.is_token()) {
                assert!(
                    status == 0 || status >= 400,
                    "{} {} without a session: {status}",
                    e.method,
                    e.pattern
                );
            }
        }
    });
    let after = parts(&server.snapshot());
    for part in parts(&fixture().snapshot) {
        assert!(
            after.contains(&part),
            "an account changed without a session"
        );
    }
    assert!(server.snapshot_round_trips());
});
