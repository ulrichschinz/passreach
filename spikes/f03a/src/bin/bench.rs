//! Plain speed measurement (native), same four operations as `kem_bench` in WASM.
//!
//!   cargo run --release --bin bench

use f03a::prng::SplitMix64;
use f03a::{MlKem1024, SEED_LEN};
use std::hint::black_box;
use std::time::Instant;

const ITERS: u32 = 5_000;
const ROUNDS: usize = 9;

fn best_and_median(mut f: impl FnMut()) -> (f64, f64) {
    for _ in 0..ITERS / 10 {
        f();
    }
    let mut us: Vec<f64> = (0..ROUNDS)
        .map(|_| {
            let t0 = Instant::now();
            for _ in 0..ITERS {
                f();
            }
            t0.elapsed().as_secs_f64() * 1e6 / ITERS as f64
        })
        .collect();
    us.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (us[0], us[ROUNDS / 2])
}

fn bench<I: MlKem1024>() {
    let mut rng = SplitMix64::new(0xBE7C);
    let mut seed = [0u8; SEED_LEN];
    rng.fill(&mut seed);
    let (ek, _) = I::keygen(&seed).unwrap();
    let dk = I::dk_from_seed(&seed).unwrap();
    let (ct, _) = I::encaps(&ek, &[9u8; 32]).unwrap();
    let mut i = 0u32;
    let mut next_seed = move || {
        i = i.wrapping_add(1);
        seed[..4].copy_from_slice(&i.to_le_bytes());
        seed
    };
    let line = |op: &str, (best, median): (f64, f64)| {
        println!(
            "speed native [{}] {op}: best {best:.1}, median {median:.1}",
            I::NAME
        );
    };
    let mut s = next_seed;
    line(
        "keygen (seed -> ek, dk)",
        best_and_median(|| {
            black_box(I::keygen(black_box(&s())).unwrap());
        }),
    );
    let mut s = next_seed;
    line(
        "encaps (incl. ek check)",
        best_and_median(|| {
            black_box(I::encaps(black_box(&ek), &s()[..32]).unwrap());
        }),
    );
    line(
        "decaps (prepared key)",
        best_and_median(|| {
            black_box(I::decaps_fixed(black_box(&dk), black_box(&ct)));
        }),
    );
    line(
        "seed -> key -> decaps",
        best_and_median(|| {
            let dk = I::dk_from_seed(black_box(&next_seed())).unwrap();
            black_box(I::decaps_fixed(&dk, black_box(&ct)));
        }),
    );
}

fn main() {
    println!(
        "speed native ({} {}), {ITERS} iterations x {ROUNDS} rounds, microseconds per operation",
        std::env::consts::ARCH,
        std::env::consts::OS
    );
    bench::<f03a::rc::RustCrypto>();
    bench::<f03a::lc::Libcrux>();
    bench::<f03a::lc::LibcruxPortable>();
    bench::<f03a::lc::LibcruxPortableUnpacked>();
}
