//! Raw `extern "C"` exports for `wasm32-unknown-unknown`, driven by `wasm/run.mjs`
//! under Node. No wasm-bindgen, no imports: the module is self-contained.
//!
//! Protocol: the host writes the inputs back to back at `io_ptr()`, calls a function
//! with the input lengths, and reads the outputs from `io_ptr()`.
//! Status codes: 0 ok, 1 wrong length, 2 invalid key, 3 unknown implementation.
//! Implementation ids: 0 = `ml-kem`, 1 = `libcrux-ml-kem`.

#![allow(clippy::missing_safety_doc)]
// The feature-less build exists only as the size baseline; it exports stubs.
#![cfg_attr(
    not(any(feature = "rustcrypto", feature = "libcrux")),
    allow(dead_code, unused_variables)
)]

use crate::{Error, MlKem1024};
use core::ptr::addr_of_mut;

const IO_LEN: usize = 16 * 1024;
static mut IO: [u8; IO_LEN] = [0; IO_LEN];

fn io() -> &'static mut [u8; IO_LEN] {
    // SAFETY: wasm32-unknown-unknown without threads; the host never re-enters.
    unsafe { &mut *addr_of_mut!(IO) }
}

fn status<T>(r: Result<T, Error>, write: impl FnOnce(T)) -> u32 {
    match r {
        Ok(v) => {
            write(v);
            0
        }
        Err(Error::Length) => 1,
        Err(Error::InvalidKey) => 2,
    }
}

fn put(parts: &[&[u8]]) {
    let io = io();
    let mut off = 0;
    for p in parts {
        io[off..off + p.len()].copy_from_slice(p);
        off += p.len();
    }
}

/// Copies the two inputs out of the IO buffer (so outputs may overwrite it).
fn inputs(a: usize, b: usize) -> Option<(Vec<u8>, Vec<u8>)> {
    let io = io();
    if a.checked_add(b)? > IO_LEN {
        return None;
    }
    Some((io[..a].to_vec(), io[a..a + b].to_vec()))
}

fn keygen<I: MlKem1024>(seed_len: usize) -> u32 {
    let Some((seed, _)) = inputs(seed_len, 0) else {
        return 1;
    };
    status(I::keygen(&seed), |(ek, dk)| put(&[&ek, &dk]))
}

fn encaps<I: MlKem1024>(ek_len: usize, m_len: usize) -> u32 {
    let Some((ek, m)) = inputs(ek_len, m_len) else {
        return 1;
    };
    status(I::encaps(&ek, &m), |(ct, ss)| put(&[&ct, &ss]))
}

fn decaps_seed<I: MlKem1024>(seed_len: usize, ct_len: usize) -> u32 {
    let Some((seed, ct)) = inputs(seed_len, ct_len) else {
        return 1;
    };
    status(
        I::dk_from_seed(&seed).and_then(|dk| I::decaps(&dk, &ct)),
        |ss| put(&[&ss]),
    )
}

fn decaps_expanded<I: MlKem1024>(dk_len: usize, ct_len: usize) -> u32 {
    let Some((dk, ct)) = inputs(dk_len, ct_len) else {
        return 1;
    };
    status(
        I::dk_from_expanded(&dk).and_then(|dk| I::decaps(&dk, &ct)),
        |ss| put(&[&ss]),
    )
}

fn check_ek<I: MlKem1024>(len: usize) -> u32 {
    let Some((ek, _)) = inputs(len, 0) else {
        return 1;
    };
    status(I::check_ek(&ek), |()| ())
}

fn check_dk<I: MlKem1024>(len: usize) -> u32 {
    let Some((dk, _)) = inputs(len, 0) else {
        return 1;
    };
    status(I::dk_from_expanded(&dk), |_| ())
}

/// Runs `iters` operations and returns a checksum so the work cannot be optimised
/// away. op: 0 keygen (from seed), 1 encaps (incl. key check), 2 decaps (expanded
/// handle prepared once), 3 seed -> key -> decaps.
fn bench<I: MlKem1024>(op: u32, iters: u32) -> u32 {
    let mut rng = crate::prng::SplitMix64::new(0xBE7C);
    let mut seed = [0u8; crate::SEED_LEN];
    rng.fill(&mut seed);
    let (ek, _) = I::keygen(&seed).unwrap();
    let dk = I::dk_from_seed(&seed).unwrap();
    let (ct, _) = I::encaps(&ek, &[9u8; 32]).unwrap();
    let mut acc = 0u32;
    for i in 0..iters {
        seed[0] = i as u8;
        seed[1] = (i >> 8) as u8;
        acc = acc.wrapping_add(match op {
            0 => I::keygen(&seed).unwrap().0[5] as u32,
            1 => I::encaps(&ek, &seed[..32]).unwrap().1[5] as u32,
            2 => I::decaps_fixed(&dk, &ct)[5] as u32,
            _ => I::decaps_fixed(&I::dk_from_seed(&seed).unwrap(), &ct)[5] as u32,
        });
    }
    acc
}

macro_rules! dispatch {
    ($id:expr, $f:ident ( $($arg:expr),* )) => {
        match $id {
            #[cfg(feature = "rustcrypto")]
            0 => $f::<crate::rc::RustCrypto>($($arg),*),
            #[cfg(feature = "libcrux")]
            1 => $f::<crate::lc::Libcrux>($($arg),*),
            _ => 3,
        }
    };
}

#[unsafe(no_mangle)]
pub extern "C" fn io_ptr() -> *mut u8 {
    io().as_mut_ptr()
}

#[unsafe(no_mangle)]
pub extern "C" fn kem_keygen(id: u32, seed_len: usize) -> u32 {
    dispatch!(id, keygen(seed_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn kem_encaps(id: u32, ek_len: usize, m_len: usize) -> u32 {
    dispatch!(id, encaps(ek_len, m_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn kem_decaps_seed(id: u32, seed_len: usize, ct_len: usize) -> u32 {
    dispatch!(id, decaps_seed(seed_len, ct_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn kem_decaps_expanded(id: u32, dk_len: usize, ct_len: usize) -> u32 {
    dispatch!(id, decaps_expanded(dk_len, ct_len))
}

#[unsafe(no_mangle)]
pub extern "C" fn kem_check_ek(id: u32, len: usize) -> u32 {
    dispatch!(id, check_ek(len))
}

#[unsafe(no_mangle)]
pub extern "C" fn kem_check_dk(id: u32, len: usize) -> u32 {
    dispatch!(id, check_dk(len))
}

#[unsafe(no_mangle)]
pub extern "C" fn kem_bench(id: u32, op: u32, iters: u32) -> u32 {
    dispatch!(id, bench(op, iters))
}

/// Differential cross-check inside WASM; returns the number of mismatches.
#[cfg(all(feature = "rustcrypto", feature = "libcrux"))]
#[unsafe(no_mangle)]
pub extern "C" fn kem_cross_check(n: u32, seed: u64) -> u32 {
    crate::cross_check::<crate::rc::RustCrypto, crate::lc::Libcrux>(n, seed)
}
