// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The attack tests (`docs/05`, card T-01): the real client
//! (`pr_client::real`) against a real `passreachd`, with
//! [`pr_evil_server::EvilServer`] in between. Run with `just attack-test`.
//!
//! Every test names one attack and the error the client must give. A
//! refusal alone is not enough: each test also checks that the attack fired,
//! that the client took nothing over, and that it works again once the
//! server is honest.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests: a failed expectation is a test failure"
)]

mod chain;
mod commits;
mod damaged;
mod encoding;
mod envelopes;
mod false_urk;
mod given_up;
mod healing;
mod identity;
mod kit_value;
mod last_revision;
mod local_copy;
mod lost_answers;
mod open_rotation;
mod pairing;
mod password;
mod restored;
mod rogue;
mod snapshot;
mod vault_keys;
mod world;

/// Every attack of the catalogue is the subject of a test. A new one that the
/// client does not withstand yet still gets its test, marked
/// `#[ignore = "known failure: ..."]`.
#[test]
fn the_catalogue_is_covered() {
    let tests = [
        include_str!("chain.rs"),
        include_str!("commits.rs"),
        include_str!("encoding.rs"),
        include_str!("envelopes.rs"),
        include_str!("identity.rs"),
        include_str!("local_copy.rs"),
        include_str!("pairing.rs"),
        include_str!("snapshot.rs"),
    ]
    .concat();
    let mut names = std::collections::BTreeSet::new();
    for n in pr_evil_server::attacks::CATALOGUE {
        assert!(names.insert(n.name), "{} is listed twice", n.name);
        let quoted = format!("\"{}\"", n.name);
        assert!(tests.contains(&quoted), "no test for {}", n.name);
    }
}
