// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! Native timings: `cargo run --release --example bench_native -- [runs=7] [tags.json]`
//!
//! For m = 64, 128, 256 MiB (t = 3, p = 1, Argon2id) and each
//! implementation: median, p95 (nearest rank), min, max over `runs` runs,
//! one unmeasured warm-up per cell. Prints one JSON object. With a second
//! argument it also writes the tags (hex) as the reference that the WASM
//! harnesses compare against; it panics before writing if the
//! implementations disagree.

use f03d_argon2::{Input, Variant, alternative, bench_input as b, rustcrypto};
use std::time::Instant;

fn hex(x: &[u8]) -> String {
    x.iter().map(|v| format!("{v:02x}")).collect()
}

fn stats(mut a: Vec<f64>) -> String {
    a.sort_by(|x, y| x.total_cmp(y));
    let q = |r: f64| a[((r * a.len() as f64).ceil() as usize).clamp(1, a.len()) - 1];
    format!(
        "{{\"median\":{:.1},\"p95\":{:.1},\"min\":{:.1},\"max\":{:.1},\"runs\":{}}}",
        q(0.5),
        q(0.95),
        a[0],
        a[a.len() - 1],
        a.len()
    )
}

type HashFn<'a> = &'a dyn Fn(&Input<'_>, &mut [u8]);

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let runs: usize = args.get(1).and_then(|s| s.parse().ok()).unwrap_or(7);
    let impls: [(&str, HashFn<'_>); 3] = [
        ("rustcrypto", &|i, o| rustcrypto::hash(i, o, false).unwrap()),
        ("rustcrypto_wipe", &|i, o| {
            rustcrypto::hash(i, o, true).unwrap()
        }),
        ("rust_argon2", &|i, o| alternative::hash(i, o).unwrap()),
    ];
    let mut cells = Vec::new();
    let mut tags = Vec::new();
    for m in b::M_MIB {
        let inp = Input {
            variant: Variant::Id,
            password: b::PASSWORD,
            salt: &b::SALT,
            secret: &[],
            ad: &[],
            m_kib: m * 1024,
            t: b::T,
            p: b::P,
        };
        let mut seen: Option<[u8; 32]> = None;
        for (name, f) in &impls {
            let mut out = [0u8; 32];
            f(&inp, &mut out); // warm-up
            let mut times = Vec::new();
            for _ in 0..runs {
                let t0 = Instant::now();
                f(&inp, &mut out);
                times.push(t0.elapsed().as_secs_f64() * 1e3);
            }
            match seen {
                None => seen = Some(out),
                Some(s) => assert_eq!(s, out, "implementations disagree at m={m} MiB"),
            }
            cells.push(format!("\"{name}/{m}\":{}", stats(times)));
        }
        if let Some(s) = seen {
            tags.push(format!("\"{m}\":\"{}\"", hex(&s)));
        }
    }
    let tags = format!("{{{}}}", tags.join(","));
    println!(
        "{{\"env\":\"native {} {}\",\"timings_ms\":{{{}}},\"tags\":{tags}}}",
        std::env::consts::ARCH,
        std::env::consts::OS,
        cells.join(",")
    );
    if let Some(path) = args.get(2) {
        std::fs::write(path, format!("{tags}\n")).unwrap();
    }
}
