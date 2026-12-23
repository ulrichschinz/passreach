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
//!
//! Tests marked `#[ignore = "known failure: ..."]` show a bug in product
//! code. They fail today; remove the mark with the fix.

#![allow(
    missing_docs,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    reason = "tests: a failed expectation is a test failure"
)]

mod chain;
mod commits;
mod encoding;
mod envelopes;
mod identity;
mod known_failures;
mod local_copy;
mod pairing;
mod rogue;
mod snapshot;
mod world;

/// The attacks of the catalogue that the client does not withstand yet: no
/// regular test uses them, only `known_failures`. Remove a name with the fix
/// and move its test to the regular ones.
const ONLY_KNOWN_FAILURES: &[&str] = &["bootstrap-loop", "chain-loop", "events-error-unsigned"];

/// Every attack of the catalogue is the subject of a test that runs, or is
/// listed as a known failure.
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
        if ONLY_KNOWN_FAILURES.contains(&n.name) {
            assert!(
                include_str!("known_failures.rs").contains(&quoted),
                "no known failure for {}",
                n.name
            );
            assert!(
                !tests.contains(&quoted),
                "{} has a regular test: take it off the list",
                n.name
            );
        } else {
            assert!(tests.contains(&quoted), "no test for {}", n.name);
        }
    }
    for n in ONLY_KNOWN_FAILURES {
        assert!(names.contains(n), "{n} is not in the catalogue");
    }
}
