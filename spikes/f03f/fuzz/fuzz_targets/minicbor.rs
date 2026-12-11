#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    f03f_fuzz::check::<f03f::mini::Mini>(data);
});
