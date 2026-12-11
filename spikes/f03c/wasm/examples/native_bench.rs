//! Native timings of the workloads in `f03c_wasm::work`.
//! `cargo run --release -p f03c-wasm --example native_bench`

use f03c_wasm::work;
use hpke::rand_core::{CryptoRng, UnwrapErr};
use std::time::Instant;

fn time<R: CryptoRng>(f: fn(u32, &mut R) -> u32, n: u32, rng: &mut R) -> f64 {
    let t = Instant::now();
    let r = f(n, rng);
    assert_ne!(r, u32::MAX, "workload failed");
    std::hint::black_box(r);
    t.elapsed().as_secs_f64() * 1e6
}

fn main() {
    let mut rng = UnwrapErr(getrandom::SysRng);
    type F<R> = fn(u32, &mut R) -> u32;
    let jobs: [(&str, F<_>); 6] = [
        ("keygen (seed -> key pair -> pk bytes)", work::keygen),
        ("public key parse + validate", work::pk_parse),
        ("seal_to (64 B)", work::seal),
        ("open_from (64 B)", work::open),
        ("KEM encap", work::encap),
        ("KEM decap", work::decap),
    ];
    let (n1, n2) = (200u32, 2200u32);
    println!("| operation | native µs/op (median of 7) |\n|---|---|");
    for (name, f) in jobs {
        time(f, n1, &mut rng); // warm-up
        let mut runs: Vec<f64> = (0..7)
            .map(|_| (time(f, n2, &mut rng) - time(f, n1, &mut rng)) / f64::from(n2 - n1))
            .collect();
        runs.sort_by(f64::total_cmp);
        println!("| {name} | {:.1} |", runs[3]);
    }
}
