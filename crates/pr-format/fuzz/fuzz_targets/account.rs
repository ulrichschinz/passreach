// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Strict decode, encode and the round-trip oracle for every structure of
//! the `account` family.

#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    pr_format_fuzz::check(pr_format_fuzz::ACCOUNT, data);
});
