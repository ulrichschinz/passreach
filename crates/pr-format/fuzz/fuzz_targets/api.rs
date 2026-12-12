// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Strict decode, encode and the round-trip oracle for every API body
//! (`spec/cddl/70-api.cddl`).

#![no_main]

use libfuzzer_sys::fuzz_target;
use std::sync::OnceLock;

static NAMES: OnceLock<Vec<&'static str>> = OnceLock::new();

fuzz_target!(|data: &[u8]| {
    pr_format_fuzz::check(NAMES.get_or_init(pr_format_fuzz::api), data);
});
