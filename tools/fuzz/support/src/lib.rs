// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Shared helpers of the fuzz targets (ADR 0760): a byte cursor that turns
//! fuzzer input into choices, and the switch for known findings.

#![forbid(unsafe_code)]

use std::sync::OnceLock;

/// Whether an oracle should overlook the open product bug `_bug`.
///
/// A target that found a bug outside its reach (another lane's product
/// code) keeps the oracle and passes over exactly this bug, so that it can
/// find the next one. With `PR_FUZZ_STRICT=1` nothing is overlooked:
/// `tools/fuzz/fuzz.py known` runs every committed reproducer that way and
/// fails once a bug is gone, so the exemption cannot outlive it.
#[must_use]
pub fn known(_bug: &str) -> bool {
    static STRICT: OnceLock<bool> = OnceLock::new();
    !*STRICT.get_or_init(|| std::env::var_os("PR_FUZZ_STRICT").is_some())
}

/// Reads choices from the front of the input; an empty input reads zeros.
#[derive(Clone, Copy, Debug)]
pub struct Cursor<'a>(pub &'a [u8]);

impl<'a> Cursor<'a> {
    /// The next byte, or 0.
    pub fn byte(&mut self) -> u8 {
        let Some((&b, rest)) = self.0.split_first() else {
            return 0;
        };
        self.0 = rest;
        b
    }

    /// The next two bytes, big-endian.
    pub fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.byte(), self.byte()])
    }

    /// The next eight bytes, big-endian.
    pub fn u64(&mut self) -> u64 {
        u64::from_be_bytes(core::array::from_fn(|_| self.byte()))
    }

    /// Up to `n` bytes.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let (head, rest) = self.0.split_at(n.min(self.0.len()));
        self.0 = rest;
        head
    }

    /// A byte string with a one-byte length in front.
    pub fn bytes(&mut self) -> &'a [u8] {
        let n = usize::from(self.byte());
        self.take(n)
    }

    /// Text with a one-byte length in front; invalid UTF-8 is replaced.
    pub fn text(&mut self) -> String {
        String::from_utf8_lossy(self.bytes()).into_owned()
    }

    /// Whether the input is used up.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// Runs a future that never waits for anything outside itself.
///
/// # Panics
/// If the future is pending 1000 times in a row.
pub fn block_on<F: Future>(f: F) -> F::Output {
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    let mut f = core::pin::pin!(f);
    for _ in 0..1000 {
        if let core::task::Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
    }
    panic!("the future waits for something outside the harness");
}
