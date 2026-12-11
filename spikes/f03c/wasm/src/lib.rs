//! WASM harness for spike F-03c.
//!
//! * [`work`]: the benchmark workloads, plain Rust, shared with the native
//!   benchmark (`examples/native_bench.rs`).
//! * `extern "C"` exports for Node: `bench_*`, and with feature `selftest`
//!   the known-answer tests.

pub mod work;

#[cfg(feature = "selftest")]
pub mod selftest;

#[cfg(target_arch = "wasm32")]
mod exports {
    use super::work;
    use core::convert::Infallible;
    use hpke::rand_core::{TryCryptoRng, TryRng};

    #[link(wasm_import_module = "env")]
    unsafe extern "C" {
        /// Fills `len` bytes at `ptr` in linear memory with host entropy.
        fn host_random(ptr: *mut u8, len: usize);
    }

    /// RNG backed by the host (`crypto.getRandomValues` in Node/browsers).
    pub struct HostRng;

    impl TryRng for HostRng {
        type Error = Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            let mut b = [0u8; 4];
            self.try_fill_bytes(&mut b)?;
            Ok(u32::from_le_bytes(b))
        }
        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            let mut b = [0u8; 8];
            self.try_fill_bytes(&mut b)?;
            Ok(u64::from_le_bytes(b))
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Infallible> {
            // SAFETY: `dst` is a valid, writable region of `dst.len()` bytes
            // in this module's linear memory; the host writes exactly that.
            unsafe { host_random(dst.as_mut_ptr(), dst.len()) };
            Ok(())
        }
    }
    impl TryCryptoRng for HostRng {}

    macro_rules! export {
        ($($name:ident => $f:path),* $(,)?) => {$(
            #[unsafe(no_mangle)]
            pub extern "C" fn $name(n: u32) -> u32 { $f(n, &mut HostRng) }
        )*};
    }
    export! {
        bench_keygen => work::keygen,
        bench_pk_parse => work::pk_parse,
        bench_seal => work::seal,
        bench_open => work::open,
        bench_encap => work::encap,
        bench_decap => work::decap,
    }

    /// Runs the known-answer tests. Returns 0 on success, otherwise the
    /// number of the first failing check (1..=4, see `selftest.rs`).
    #[cfg(feature = "selftest")]
    #[unsafe(no_mangle)]
    pub extern "C" fn selftest() -> u32 {
        super::selftest::run(&mut HostRng)
    }
}
