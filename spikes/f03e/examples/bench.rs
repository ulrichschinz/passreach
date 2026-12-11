//! Native throughput: `cargo run --release --features bench --example bench`

use f03e_aead_commit::bench::{open_loop, reject_loop, seal_loop};
use std::hint::black_box;
use std::time::Instant;

fn measure(f: fn(u32, u32) -> u32, len: u32, iters: u32) -> f64 {
    black_box(f(len, iters / 10 + 1)); // warm-up
    let mut best = f64::MAX;
    for _ in 0..5 {
        let t = Instant::now();
        black_box(f(black_box(len), black_box(iters)));
        best = best.min(t.elapsed().as_secs_f64());
    }
    best / f64::from(iters)
}

fn main() {
    println!("native {} {}", std::env::consts::ARCH, std::env::consts::OS);
    println!(
        "{:>9} {:>12} {:>10} {:>12} {:>10} {:>14}",
        "size", "seal us/op", "seal MiB/s", "open us/op", "open MiB/s", "reject us/op"
    );
    for (len, iters) in [
        (512u32, 200_000u32),
        (16 * 1024, 20_000),
        (4 * 1024 * 1024, 100),
    ] {
        let s = measure(seal_loop, len, iters);
        let o = measure(open_loop, len, iters);
        let r = measure(reject_loop, len, iters.max(20_000) * 10); // many iterations: amortises the one setup seal
        let mib = f64::from(len) / (1024.0 * 1024.0);
        println!(
            "{:>9} {:>12.3} {:>10.1} {:>12.3} {:>10.1} {:>14.3}",
            len,
            s * 1e6,
            mib / s,
            o * 1e6,
            mib / o,
            r * 1e6
        );
    }
}
