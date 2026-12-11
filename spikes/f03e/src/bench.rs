//! Throughput loops for the spike. Not part of the construction.

use crate::{open, seal, KEY_LEN, NONCE_LEN};
use alloc::vec;

const KEY: [u8; KEY_LEN] = [0x42; KEY_LEN];
const AAD: &[u8] = b"\x87\x00frecord-bench-header-of-typical-size-0123456789abcdef0123456789";

fn nonce(i: u32) -> [u8; NONCE_LEN] {
    let mut n = [0x24u8; NONCE_LEN];
    n[..4].copy_from_slice(&i.to_le_bytes());
    n
}

/// Seals a `len`-byte message `iters` times (fresh nonce each time). Returns a checksum.
#[must_use]
pub fn seal_loop(len: u32, iters: u32) -> u32 {
    let pt = vec![0xA5u8; len as usize];
    let mut acc = 0u32;
    for i in 0..iters {
        let s = seal(&KEY, &nonce(i), AAD, &pt);
        acc = acc
            .wrapping_add(u32::from(s.ct[s.ct.len() - 1]))
            .wrapping_add(u32::from(s.commit[0]));
    }
    acc
}

/// Seals once (not timed by callers that subtract; negligible for iters >> 1), then opens `iters` times.
#[must_use]
pub fn open_loop(len: u32, iters: u32) -> u32 {
    let pt = vec![0xA5u8; len as usize];
    let s = seal(&KEY, &nonce(0), AAD, &pt);
    let mut acc = 0u32;
    for _ in 0..iters {
        let p = open(&KEY, AAD, &s.commit, &s.nonce, &s.ct).expect("opens");
        acc = acc.wrapping_add(u32::from(p[p.len() - 1]));
    }
    acc
}

/// Opens with a wrong key `iters` times: measures the cost of the rejected-at-commit path.
#[must_use]
pub fn reject_loop(len: u32, iters: u32) -> u32 {
    let pt = vec![0xA5u8; len as usize];
    let s = seal(&KEY, &nonce(0), AAD, &pt);
    let wrong = [0x43u8; KEY_LEN];
    let mut acc = 0u32;
    for _ in 0..iters {
        acc += u32::from(open(&wrong, AAD, &s.commit, &s.nonce, &s.ct).is_err());
    }
    acc
}

#[cfg(target_arch = "wasm32")]
mod exports {
    #[no_mangle]
    pub extern "C" fn f03e_seal_loop(len: u32, iters: u32) -> u32 {
        super::seal_loop(len, iters)
    }
    #[no_mangle]
    pub extern "C" fn f03e_open_loop(len: u32, iters: u32) -> u32 {
        super::open_loop(len, iters)
    }
    #[no_mangle]
    pub extern "C" fn f03e_reject_loop(len: u32, iters: u32) -> u32 {
        super::reject_loop(len, iters)
    }
}
