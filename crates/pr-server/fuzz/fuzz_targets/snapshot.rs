// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The state snapshot passreachd loads at start. An input that starts with
//! `R` is a snapshot; otherwise the first byte is a number of edits of an
//! honest one, followed by the edits and requests.
//!
//! Oracles: nothing panics; a snapshot that loads is stable once it was
//! written again; a server started from it answers every request,
//! under the rules of `pr_server_fuzz::oracle`.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::Cursor;
use pr_mock_server::cbor::{decode, encode};
use pr_server_fuzz::{Req, Session, fixture, mutate, run, send, server};

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor(data);
    let snapshot = match c.byte() {
        b'R' => std::mem::take(&mut c.0).to_vec(),
        n => {
            let mut v = decode(&fixture().snapshot).unwrap();
            for _ in 0..n % 8 {
                mutate(&mut v, &mut c);
            }
            encode(&v)
        }
    };
    let Some(first) = server(&snapshot, false, false) else {
        assert!(snapshot != fixture().snapshot);
        return;
    };
    let written = first.snapshot();
    let again = server(&written, false, false).expect("a written snapshot loads");
    assert!(again.snapshot() == written, "the snapshot is not stable");
    run(async {
        let mut s = Session::new(false, false);
        for _ in 0..6 {
            if c.is_empty() {
                break;
            }
            let r = Req::read(&mut c, &s);
            send(&again, &mut s, &r, false).await;
        }
    });
});
