// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Test-only: ARM Data-Independent Timing (DIT, FEAT_DIT) for the calling
//! thread (ADR 0547).
//!
//! With DIT set, Armv8.4+ cores guarantee that the timing of the
//! data-processing instructions listed by Arm does not depend on their
//! operand values. Browsers and WASM engines never set it, and Rust's
//! standard library does not either, so pr-crypto's timing gate measures
//! with DIT off; a run with DIT on is the control that tells an
//! operand-value effect of the CPU apart from a data-dependent branch or
//! memory access in the code (ADR 0545).
//!
//! The only `unsafe` is one `msr`/`mrs` instruction each, which touch the
//! DIT bit of PSTATE and nothing else; they are allowed at EL0 by the
//! architecture and by macOS and Linux. On targets without FEAT_DIT every
//! function reports "unsupported" and changes nothing.

#![deny(unsafe_code)]

pub mod memcheck;

/// Whether this CPU implements FEAT_DIT.
#[must_use]
pub fn supported() -> bool {
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("dit")
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        false
    }
}

/// Sets (`true`) or clears (`false`) DIT for the calling thread. Returns
/// `false`, and changes nothing, when the CPU has no FEAT_DIT.
pub fn set(on: bool) -> bool {
    if !supported() {
        return false;
    }
    #[cfg(target_arch = "aarch64")]
    #[allow(
        unsafe_code,
        reason = "msr DIT is the only way to set DIT; FEAT_DIT was checked above (ADR 0547)"
    )]
    // SAFETY: FEAT_DIT is present (checked above), so the instruction is
    // defined at EL0; it changes only PSTATE.DIT of this thread, which
    // affects timing, not results, of later instructions.
    unsafe {
        if on {
            core::arch::asm!("msr DIT, #1", options(nomem, nostack, preserves_flags));
        } else {
            core::arch::asm!("msr DIT, #0", options(nomem, nostack, preserves_flags));
        }
    }
    // Without FEAT_DIT on this architecture `supported()` is always false and
    // the early return above is taken; `on` is only read by the asm block.
    #[cfg(not(target_arch = "aarch64"))]
    let _ = on;
    true
}

/// The DIT bit of the calling thread, or `None` without FEAT_DIT.
#[must_use]
pub fn get() -> Option<bool> {
    if !supported() {
        return None;
    }
    #[cfg(target_arch = "aarch64")]
    {
        let v: u64;
        #[allow(
            unsafe_code,
            reason = "mrs DIT is the only way to read DIT; FEAT_DIT was checked above (ADR 0547)"
        )]
        // SAFETY: FEAT_DIT is present (checked above); reading DIT has no
        // side effect.
        unsafe {
            core::arch::asm!("mrs {0}, DIT", out(reg) v, options(nomem, nostack, preserves_flags));
        }
        // DIT is bit 24 of the register view.
        Some(v & (1 << 24) != 0)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        None
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn set_and_get_round_trip() {
        if !super::supported() {
            assert_eq!(super::get(), None);
            assert!(!super::set(true));
            return;
        }
        assert!(super::set(true));
        assert_eq!(super::get(), Some(true));
        assert!(super::set(false));
        assert_eq!(super::get(), Some(false));
    }
}
