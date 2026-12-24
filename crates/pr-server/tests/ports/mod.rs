// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! A port for a daemon that a test starts itself.

use std::net::{TcpListener, UdpSocket};
use std::sync::Mutex;

/// The ports of this process, kept until it ends.
static HELD: Mutex<Vec<UdpSocket>> = Mutex::new(Vec::new());

/// A port of 127.0.0.1 nobody takes before the daemon does. One that the
/// system picks (port 0) and that is closed again is not that: another test
/// or any program with a connection can get the same one a moment later. So it
/// lies below the range the system picks from (Linux from 32768 on, others
/// from 49152), and its UDP twin, which no daemon uses, keeps other tests off.
pub fn free_port() -> u16 {
    const FIRST: u32 = 12_000;
    const PORTS: u32 = 20_000;
    let mut held = HELD.lock().unwrap();
    for i in 0..PORTS {
        let at = std::process::id().wrapping_mul(37).wrapping_add(i) % PORTS;
        let port = u16::try_from(FIRST + at).unwrap();
        if let Ok(twin) = UdpSocket::bind(("127.0.0.1", port))
            && TcpListener::bind(("127.0.0.1", port)).is_ok()
        {
            held.push(twin);
            return port;
        }
    }
    panic!("no free port");
}
