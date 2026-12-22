// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Client requests to Valgrind's memcheck (ADR 0702): marks memory as
//! "undefined", so that memcheck reports every branch and every memory
//! address that depends on it. Outside Valgrind the instruction sequence
//! does nothing.

const RUNNING_ON_VALGRIND: usize = 0x1001;
const COUNT_ERRORS: usize = 0x1201;
const MAKE_MEM_UNDEFINED: usize = 0x4d43_0001;
const MAKE_MEM_DEFINED: usize = 0x4d43_0002;

#[cfg(all(target_arch = "x86_64", target_os = "linux"))]
fn request(req: usize, addr: usize, len: usize) -> usize {
    let args = [req, addr, len, 0, 0, 0];
    let out: usize;
    #[allow(
        unsafe_code,
        reason = "Valgrind's client requests are a magic instruction sequence (ADR 0702)"
    )]
    // SAFETY: the sequence from valgrind.h for amd64: the four rotations add
    // up to 128 bits and leave rdi as it was, `xchg rbx, rbx` does nothing.
    // Valgrind reads `args` and changes only its own notes about the memory.
    unsafe {
        core::arch::asm!(
            "rol rdi, 3",
            "rol rdi, 13",
            "rol rdi, 61",
            "rol rdi, 51",
            "xchg rbx, rbx",
            in("rax") args.as_ptr(),
            inout("rdx") 0_usize => out,
            out("rdi") _,
            options(nostack),
        );
    }
    out
}

#[cfg(not(all(target_arch = "x86_64", target_os = "linux")))]
fn request(_: usize, _: usize, _: usize) -> usize {
    0
}

/// Whether the process runs under Valgrind.
#[must_use]
pub fn active() -> bool {
    request(RUNNING_ON_VALGRIND, 0, 0) != 0
}

/// The errors memcheck has reported so far.
#[must_use]
pub fn errors() -> usize {
    request(COUNT_ERRORS, 0, 0)
}

/// From now on memcheck reports what depends on `data`.
pub fn secret(data: &[u8]) {
    request(MAKE_MEM_UNDEFINED, data.as_ptr() as usize, data.len());
}

/// Takes [`secret`] back: `data` may be looked at.
pub fn public(data: &[u8]) {
    request(MAKE_MEM_DEFINED, data.as_ptr() as usize, data.len());
}
