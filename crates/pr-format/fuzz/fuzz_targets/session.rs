// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Strict decode, encode and the round-trip oracle for every structure of
//! the `session` family.
//!
//! One mutation in four re-encodes a CBOR head in another width
//! (`pr_format_fuzz::mutate`): the family is mostly fixed-size fields, where
//! libFuzzer's byte mutations rarely build a non-shortest head that still
//! fits the schema and the size bound (ADR 0525 amendment).

#![no_main]

use libfuzzer_sys::{fuzz_mutator, fuzz_target};

fuzz_mutator!(|data: &mut [u8], size: usize, max_size: usize, seed: u32| {
    if seed.is_multiple_of(4)
        && let Some(n) = pr_format_fuzz::mutate::reencode_head(data, size, max_size, seed >> 2)
    {
        return n;
    }
    libfuzzer_sys::fuzzer_mutate(data, size, max_size)
});

fuzz_target!(|data: &[u8]| {
    pr_format_fuzz::check(pr_format_fuzz::SESSION, data);
});
