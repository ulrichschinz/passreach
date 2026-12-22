// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Answers that are correctly signed but broken or oversized CBOR.

use crate::world::{Refusal, World, cases};

async fn refused(name: &str, want: Refusal) {
    let w = World::new().await;
    w.attack(name);
    let (new, r) = w.kit_login().await;
    want.check(r);
    assert!(w.evil.fired() > 0);
    assert!(!new.is_unlocked());
    w.sync_is_refused(want).await;
}

cases! { refused;
    truncated: "cbor-truncated" => Refusal::Malformed;
    trailing_byte: "cbor-trailing" => Refusal::Malformed;
    empty_body: "cbor-empty" => Refusal::Malformed;
    length_bomb: "cbor-length-bomb" => Refusal::Malformed;
    deep_nesting: "cbor-deep" => Refusal::Malformed;
    oversized: "cbor-oversized" => Refusal::Malformed;
}
