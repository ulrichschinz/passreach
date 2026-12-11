// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Malicious PassReach server used to test that clients detect attacks.
//!
//! Skeleton only: the binary prints its name and version and exits.

#![forbid(unsafe_code)]

/// Name and version of this binary, as shown to the user.
fn banner() -> String {
    format!("pr-evil-server {}", env!("CARGO_PKG_VERSION"))
}

fn main() {
    println!("{}", banner());
}

#[cfg(test)]
mod tests {
    use super::banner;

    #[test]
    fn banner_names_the_binary() {
        assert!(banner().starts_with("pr-evil-server "));
    }
}
