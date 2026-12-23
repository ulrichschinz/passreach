// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Up to twelve requests that may carry a session or an enroll token of one
//! of two accounts, also the session of a revoked device or an expired one.
//! The first byte: bit 0 turns the rate limits on, bit 1 passreachd's
//! signature checks; without them edited chain entries and commits reach the
//! rules behind the checks; bit 2 puts the accounts into the restore phase
//! (ADR 0765).
//!
//! Oracles: see `pr_server_fuzz::oracle` and `send`; an upload of the other
//! account stays whole; the state always survives a restart.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_fuzz_support::Cursor;
use pr_mock_server::domain::begin_restoring_in;
use pr_server_fuzz::{Req, Session, fixture, run, send, server};

fuzz_target!(|data: &[u8]| {
    let mut c = Cursor(data);
    let flags = c.byte();
    let verify = flags & 2 != 0;
    let mut state = fixture().snapshot.clone();
    if flags & 4 != 0 {
        state = begin_restoring_in(&state, fixture().now).unwrap();
    }
    let server = server(&state, verify, flags & 1 != 0).unwrap();
    run(async {
        let mut s = Session::new(false, verify);
        s.begin_upload(&server).await;
        for _ in 0..12 {
            if c.is_empty() {
                break;
            }
            let r = Req::read(&mut c, &s);
            send(&server, &mut s, &r, true).await;
        }
        s.check_upload(&server).await;
    });
    assert!(server.snapshot_round_trips());
});
