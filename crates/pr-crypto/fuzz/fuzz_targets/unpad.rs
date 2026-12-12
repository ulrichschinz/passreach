// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! unpad on arbitrary bytes never panics; whatever it accepts pads back to
//! exactly the input, and pad(x) always unpads to x.

#![no_main]

use libfuzzer_sys::fuzz_target;
use pr_crypto::{pad, unpad};

fuzz_target!(|data: &[u8]| {
    if let Ok(content) = unpad(data) {
        assert_eq!(pad(content.expose()).unwrap().expose(), data);
    }
    if let Ok(padded) = pad(data) {
        assert_eq!(unpad(padded.expose()).unwrap().expose(), data);
    }
});
