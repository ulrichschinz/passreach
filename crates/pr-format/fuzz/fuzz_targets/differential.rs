// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Differential target: the profile verdict of pr-format against the
//! independent minicbor-based validator, plus the round-trip oracle for the
//! structures with the most nesting.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    pr_format_fuzz::differential(data);
    pr_format_fuzz::check(&["ItemBody", "SignedChainEntry", "CommitsResponse"], data);
});
