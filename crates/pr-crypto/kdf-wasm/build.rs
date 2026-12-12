// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Links the WASM module stack-first and exports the layout globals the
//! host checks before it runs the KDF (ADR 0304 item 3, ADR 0544).

#![forbid(unsafe_code)]

fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default() == "wasm32" {
        for arg in [
            "--stack-first",
            "--export=__stack_pointer",
            "--export=__data_end",
            "--export=__heap_base",
        ] {
            println!("cargo::rustc-link-arg-cdylib={arg}");
        }
    }
}
