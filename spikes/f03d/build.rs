// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! For the wasm32 cdylib, export the linker symbols the host needs to clear
//! the shadow stack after a derivation (see `harness/bench-core.mjs`,
//! `clearStack`): the stack pointer global and the end of static data.
fn main() {
    if std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() == Ok("wasm32") {
        println!("cargo:rustc-link-arg-cdylib=--export=__stack_pointer");
        println!("cargo:rustc-link-arg-cdylib=--export=__data_end");
        println!("cargo:rustc-link-arg-cdylib=--export=__heap_base");
    }
}
