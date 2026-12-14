// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: AGPL-3.0-or-later

//! The parts of `passreachd` that the admin tool (`passreach-admin`,
//! crates/pr-admin) shares: storage, backup, seed wrapping and the data
//! directory lock.

#![forbid(unsafe_code)]

pub mod backup;
pub mod lock;
pub mod seedwrap;
pub mod store;
pub mod verify;

/// The invitation link clients take (`spec/protocol.md` §9.3), same
/// format as `pr_client::real::invite_link`.
pub fn invite_link(base_url: &str, server_id: &[u8; 32], token: &[u8; 32]) -> String {
    let mut u = String::new();
    for b in base_url.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            u.push(char::from(b));
        } else {
            u.push_str(&format!("%{b:02X}"));
        }
    }
    format!(
        "passreach:invite?u={u}&f={}&t={}",
        pr_account::base32_encode(server_id),
        pr_account::base32_encode(token)
    )
}
