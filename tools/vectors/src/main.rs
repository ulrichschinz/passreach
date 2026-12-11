// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Runner for the PassReach test vectors in spec/vectors.
//!
//! Skeleton only: the binary prints its name and version and exits.

#![forbid(unsafe_code)]

/// Name and version of this binary, as shown to the user.
fn banner() -> String {
    format!("pr-vectors {}", env!("CARGO_PKG_VERSION"))
}

fn main() {
    println!("{}", banner());
}

#[cfg(test)]
mod tests {
    use super::banner;

    #[test]
    fn banner_names_the_binary() {
        assert!(banner().starts_with("pr-vectors "));
    }
}
