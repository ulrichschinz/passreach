//! dudect-style timing test for ML-KEM-1024 decapsulation (Reparaz, Balasch,
//! Verbauwhede: "dude, is my code constant time?", 2017).
//!
//! Two input classes are measured in random order and compared with Welch's t-test.
//! |t| > 4.5 is the usual "evidence of a leak" threshold, |t| > 10 is strong evidence.
//!
//! Layout precautions: both classes use pools of the same shape (`POOL` separately
//! allocated entries, the "fixed" class holding `POOL` copies of one input), the class
//! and pool index are drawn before the timed region, and the implementations are
//! measured in alternating chunks so that machine noise hits all of them alike.
//!
//!   cargo run --release --bin timing -- [--n 1000000] [--seed 1] [--tests t0,t1,t2,t2z,t3]

use f03a::prng::SplitMix64;
use f03a::{CT_LEN, MlKem1024, SEED_LEN};
use std::hint::black_box;
use std::time::Instant;

const POOL: usize = 256;
const CHUNK: usize = 5_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Test {
    /// Control: both classes hold copies of the same (key, ciphertext). Any |t| above
    /// the threshold here is an artefact of the harness or the machine, not a leak.
    Null,
    /// Fixed key; valid ciphertexts vs. ciphertexts with one flipped bit (implicit
    /// rejection). Both classes use fresh ciphertexts per pool entry.
    ValidVsRejected,
    /// One fixed (key, valid ciphertext) vs. random keys with valid ciphertexts.
    /// CAVEAT: the public matrix seed rho differs too; an implementation that
    /// re-expands the matrix by rejection sampling inside decapsulation shows a
    /// difference here that depends on public data only.
    FixedVsRandomKey,
    /// Same d (same s, same ek), same invalid ciphertext; fixed vs. random z. Isolates
    /// the secret implicit-rejection value.
    FixedVsRandomZ,
    /// Fixed key; one fixed valid ciphertext vs. random valid ciphertexts (the decrypted
    /// message and the re-encryption randomness are secret).
    FixedVsRandomCt,
}

impl Test {
    fn id(self) -> &'static str {
        match self {
            Test::Null => "t0",
            Test::ValidVsRejected => "t1",
            Test::FixedVsRandomKey => "t2",
            Test::FixedVsRandomZ => "t2z",
            Test::FixedVsRandomCt => "t3",
        }
    }
    fn label(self) -> &'static str {
        match self {
            Test::Null => "T0  control: identical classes (fixed key, fixed valid ct)",
            Test::ValidVsRejected => "T1  valid vs rejected ciphertext (fixed key)",
            Test::FixedVsRandomKey => "T2  fixed vs random key (valid ct; rho differs!)",
            Test::FixedVsRandomZ => "T2z fixed vs random z (same d, rejected ct)",
            Test::FixedVsRandomCt => "T3  fixed vs random valid ciphertext (fixed key)",
        }
    }
    const ALL: [Test; 5] = [
        Test::Null,
        Test::ValidVsRejected,
        Test::FixedVsRandomKey,
        Test::FixedVsRandomZ,
        Test::FixedVsRandomCt,
    ];
}

/// One pool entry: decapsulation handle and ciphertext.
type Entry<I> = Box<(<I as MlKem1024>::Dk, [u8; CT_LEN])>;

struct Pools<I: MlKem1024> {
    classes: [Vec<Entry<I>>; 2],
}

fn seed(rng: &mut SplitMix64) -> [u8; SEED_LEN] {
    let mut s = [0u8; SEED_LEN];
    rng.fill(&mut s);
    s
}

fn valid_ct<I: MlKem1024>(s: &[u8; SEED_LEN], rng: &mut SplitMix64) -> [u8; CT_LEN] {
    let (ek, _) = I::keygen(s).unwrap();
    let mut m = [0u8; 32];
    rng.fill(&mut m);
    I::encaps(&ek, &m).unwrap().0
}

fn flip(mut ct: [u8; CT_LEN], rng: &mut SplitMix64) -> [u8; CT_LEN] {
    let pos = (rng.next_u64() % (CT_LEN as u64 * 8)) as usize;
    ct[pos / 8] ^= 1 << (pos % 8);
    ct
}

/// Inputs are derived from `rng` only, so every implementation gets the same inputs.
fn build<I: MlKem1024>(test: Test, mut rng: SplitMix64) -> Pools<I> {
    let rng = &mut rng;
    let k0 = seed(rng);
    let ct0 = valid_ct::<I>(&k0, rng);
    let mut classes = [Vec::with_capacity(POOL), Vec::with_capacity(POOL)];
    for _ in 0..POOL {
        // Allocate the two classes' entries in random order so that neither class
        // systematically gets the lower or the higher heap addresses.
        let first = (rng.next_u64() & 1) as usize;
        for class in [first, 1 - first] {
            classes[class].push(Box::new(entry::<I>(test, class, &k0, &ct0, rng)));
        }
    }
    Pools { classes }
}

/// One pool entry of the given class.
fn entry<I: MlKem1024>(
    test: Test,
    class: usize,
    k0: &[u8; SEED_LEN],
    ct0: &[u8; CT_LEN],
    rng: &mut SplitMix64,
) -> (I::Dk, [u8; CT_LEN]) {
    let dk0 = || I::dk_from_seed(k0).unwrap();
    let ct0 = *ct0;
    let bad0 = {
        let mut c = ct0;
        c[100] ^= 0x10;
        c
    };
    match (test, class) {
        (Test::Null, _) => (dk0(), ct0),
        (Test::ValidVsRejected, 0) => (dk0(), valid_ct::<I>(k0, rng)),
        (Test::ValidVsRejected, _) => (dk0(), flip(valid_ct::<I>(k0, rng), rng)),
        (Test::FixedVsRandomKey, 0) => (dk0(), ct0),
        (Test::FixedVsRandomKey, _) => {
            let k = seed(rng);
            let ct = valid_ct::<I>(&k, rng);
            (I::dk_from_seed(&k).unwrap(), ct)
        }
        (Test::FixedVsRandomZ, 0) => (dk0(), bad0),
        (Test::FixedVsRandomZ, _) => {
            let mut k = *k0;
            rng.fill(&mut k[32..]);
            (I::dk_from_seed(&k).unwrap(), bad0)
        }
        (Test::FixedVsRandomCt, 0) => (dk0(), ct0),
        (Test::FixedVsRandomCt, _) => (dk0(), valid_ct::<I>(k0, rng)),
    }
}

#[inline(never)]
fn measure<I: MlKem1024>(pools: &Pools<I>, class: usize, idx: usize) -> u64 {
    let entry = &*pools.classes[class][idx];
    let t0 = Instant::now();
    let ss = I::decaps_fixed(black_box(&entry.0), black_box(&entry.1));
    let dt = t0.elapsed();
    black_box(ss);
    dt.as_nanos() as u64
}

struct Subject {
    name: &'static str,
    measure: Box<dyn Fn(usize, usize) -> u64>,
    samples: [Vec<u32>; 2],
}

fn subject<I: MlKem1024 + 'static>(test: Test, rng: &SplitMix64, n: usize) -> Subject {
    let pools = build::<I>(test, rng.clone());
    Subject {
        name: I::NAME,
        measure: Box::new(move |c, i| measure::<I>(&pools, c, i)),
        samples: [
            Vec::with_capacity(n / 2 + n / 8),
            Vec::with_capacity(n / 2 + n / 8),
        ],
    }
}

/// Welch's t statistic over the samples `<= cut` of both classes.
fn welch(a: &[u32], b: &[u32], cut: u32) -> (f64, f64, f64, usize, usize) {
    let stats = |v: &[u32]| {
        let (mut n, mut sum, mut sq) = (0usize, 0f64, 0f64);
        for &x in v.iter().filter(|&&x| x <= cut) {
            let x = x as f64;
            n += 1;
            sum += x;
            sq += x * x;
        }
        let mean = sum / n as f64;
        let var = (sq - sum * mean) / (n as f64 - 1.0);
        (n, mean, var)
    };
    let (na, ma, va) = stats(a);
    let (nb, mb, vb) = stats(b);
    let t = (ma - mb) / (va / na as f64 + vb / nb as f64).sqrt();
    (t, ma, mb, na, nb)
}

fn report(test: Test, s: &Subject) {
    let [a, b] = &s.samples;
    let mut all: Vec<u32> = a.iter().chain(b.iter()).copied().collect();
    all.sort_unstable();
    let pct = |p: f64| all[((all.len() - 1) as f64 * p) as usize];
    let (t_raw, ma, mb, na, nb) = welch(a, b, u32::MAX);
    // dudect crops the upper tail at a ladder of pooled percentiles and takes the
    // largest |t|; a crop removes preemption and interrupt outliers.
    let mut t_max = t_raw;
    let mut p_max = 1.0;
    let mut crops = Vec::new();
    for p in [0.50, 0.75, 0.90, 0.95, 0.99, 0.999] {
        let (t, ..) = welch(a, b, pct(p));
        crops.push((p, t));
        if t.is_finite() && t.abs() > t_max.abs() {
            t_max = t;
            p_max = p;
        }
    }
    let (t99, m0, m1, ..) = welch(a, b, pct(0.99));
    println!(
        "TIMING {:4} | {:32} | n={} ({}+{}) | median {} ns | mean0 {:.1} mean1 {:.1} | t_raw {:+7.2} | t_p99 {:+7.2} (d={:+.1} ns) | max|t| {:6.2} @p{}",
        test.id(),
        s.name,
        na + nb,
        na,
        nb,
        pct(0.5),
        ma,
        mb,
        t_raw,
        t99,
        m1 - m0,
        t_max.abs(),
        p_max * 100.0
    );
    let crops: Vec<String> = crops
        .iter()
        .map(|(p, t)| format!("p{}:{:+.2}", p * 100.0, t))
        .collect();
    println!("             crops: {}", crops.join(" "));
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let arg = |name: &str| {
        args.iter()
            .position(|a| a == name)
            .and_then(|i| args.get(i + 1))
            .cloned()
    };
    let n: usize = arg("--n").map(|v| v.parse().unwrap()).unwrap_or(1_000_000);
    let seed: u64 = arg("--seed").map(|v| v.parse().unwrap()).unwrap_or(1);
    let wanted = arg("--tests").unwrap_or_else(|| "t0,t1,t2,t2z,t3".into());
    let tests: Vec<Test> = Test::ALL
        .into_iter()
        .filter(|t| wanted.split(',').any(|w| w == t.id()))
        .collect();

    println!(
        "dudect-style timing test, ML-KEM-1024 decapsulation, {n} measurements per implementation and test, seed {seed}, pool {POOL}, clock std::time::Instant"
    );
    for test in tests {
        println!("--- {}", test.label());
        let input_rng = SplitMix64::new(seed ^ 0x00D0_DEC7);
        let mut subjects = [
            subject::<f03a::rc::RustCrypto>(test, &input_rng, n),
            subject::<f03a::lc::Libcrux>(test, &input_rng, n),
            subject::<f03a::lc::LibcruxPortable>(test, &input_rng, n),
            subject::<f03a::lc::LibcruxPortableUnpacked>(test, &input_rng, n),
        ];
        let mut sched = SplitMix64::new(seed.wrapping_mul(0x1234_5678_9ABC_DEF1) ^ test as u64);
        // Warm-up, discarded.
        for s in &subjects {
            for i in 0..2_000 {
                black_box((s.measure)(i & 1, i % POOL));
            }
        }
        let mut done = 0;
        while done < n {
            let chunk = CHUNK.min(n - done);
            for s in subjects.iter_mut() {
                for _ in 0..chunk {
                    let r = sched.next_u64();
                    let class = (r & 1) as usize;
                    let idx = ((r >> 8) % POOL as u64) as usize;
                    let ns = (s.measure)(class, idx);
                    s.samples[class].push(ns.min(u32::MAX as u64) as u32);
                }
            }
            done += chunk;
        }
        for s in &subjects {
            report(test, s);
        }
    }
}
