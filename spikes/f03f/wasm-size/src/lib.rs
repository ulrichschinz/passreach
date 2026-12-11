//! Tiny `no_std` cdylib. Exactly one feature selects the backend; without a
//! feature it is the baseline (allocator + exports, no codec).
//!
//! Being `no_std` with its own `#[panic_handler]`, this crate fails to link
//! if any dependency pulls in `std` — that is the `no_std` proof.
#![no_std]

extern crate alloc;

use alloc::vec::Vec;
use core::alloc::{GlobalAlloc, Layout};
use core::cell::UnsafeCell;

/// Bump allocator over wasm linear memory; never frees. Enough for a size measurement.
struct Bump(UnsafeCell<usize>);
// SAFETY: wasm32-unknown-unknown without threads is single threaded.
unsafe impl Sync for Bump {}

unsafe impl GlobalAlloc for Bump {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        const PAGE: usize = 65536;
        let top = &mut *self.0.get();
        if *top == 0 {
            *top = core::arch::wasm32::memory_size(0) * PAGE;
        }
        let start = (*top + layout.align() - 1) & !(layout.align() - 1);
        let end = start + layout.size();
        let have = core::arch::wasm32::memory_size(0) * PAGE;
        if end > have {
            let pages = (end - have).div_ceil(PAGE);
            if core::arch::wasm32::memory_grow(0, pages) == usize::MAX {
                return core::ptr::null_mut();
            }
        }
        *top = end;
        start as *mut u8
    }
    unsafe fn dealloc(&self, _: *mut u8, _: Layout) {}
}

#[global_allocator]
static ALLOC: Bump = Bump(UnsafeCell::new(0));

#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    core::arch::wasm32::unreachable()
}

/// Host allocates an input buffer.
#[no_mangle]
pub extern "C" fn buf(len: usize) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len);
    let p = v.as_mut_ptr();
    core::mem::forget(v);
    p
}

fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    // SAFETY: the host passes a buffer obtained from `buf`.
    unsafe { core::slice::from_raw_parts(ptr, len) }
}

fn fold(out: &[u8]) -> u32 {
    // High bit is reserved for errors.
    out.iter()
        .fold(out.len() as u32, |a, b| a.rotate_left(5) ^ u32::from(*b))
        & 0x7fff_ffff
}

#[cfg(any(feature = "own", feature = "minicbor", feature = "ciborium"))]
mod with_codec {
    use super::*;
    #[cfg(feature = "own")]
    type C = f03f::Codec<f03f::own::Own>;
    #[cfg(feature = "minicbor")]
    type C = f03f::Codec<f03f::mini::Mini>;
    #[cfg(feature = "ciborium")]
    type C = f03f::Codec<f03f::cib::Cib>;

    /// Decode and re-encode one structure; `which`: 0 record, 1 commit, 2 heads, 3 item body.
    #[no_mangle]
    pub extern "C" fn roundtrip(which: u32, ptr: *const u8, len: usize) -> u32 {
        let b = input(ptr, len);
        let out = match which {
            0 => C::decode_record(b).and_then(|v| C::encode_record(&v)),
            1 => C::decode_commit(b).and_then(|v| C::encode_commit(&v)),
            2 => C::decode_vault_heads(b).and_then(|v| C::encode_vault_heads(&v)),
            _ => C::decode_item_body(b).and_then(|v| C::encode_item_body(&v)),
        };
        match out {
            Ok(o) => fold(&o),
            Err(e) => 0x8000_0000 | e as u32,
        }
    }
}

#[cfg(feature = "ciborium-value")]
#[no_mangle]
pub extern "C" fn roundtrip(_which: u32, ptr: *const u8, len: usize) -> u32 {
    let v: ciborium::Value = match ciborium::de::from_reader(input(ptr, len)) {
        Ok(v) => v,
        Err(_) => return 0x8000_0000,
    };
    let mut out = Vec::new();
    match ciborium::ser::into_writer(&v, &mut out) {
        Ok(()) => fold(&out),
        Err(_) => 0x8000_0001,
    }
}

#[cfg(not(any(
    feature = "own",
    feature = "minicbor",
    feature = "ciborium",
    feature = "ciborium-value"
)))]
#[no_mangle]
pub extern "C" fn roundtrip(_which: u32, ptr: *const u8, len: usize) -> u32 {
    let v = input(ptr, len).to_vec();
    fold(&v)
}
