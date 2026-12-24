// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The rate limiter with the values passreachd runs with (`spec/api.md`
//! §1.6) and the bounds of its tables. The contract tests set small values,
//! so they cannot see a wrong default.

use pr_mock_server::ratelimit::{Limiter, RateLimits};

/// What `passreachd` starts with (it only switches the limits on).
fn on() -> RateLimits {
    RateLimits {
        enabled: true,
        ..RateLimits::default()
    }
}

/// How many requests at one moment get through; the wait after them.
fn allowed(mut hit: impl FnMut() -> Result<(), u64>) -> (usize, u64) {
    let mut n = 0;
    loop {
        match hit() {
            Ok(()) => n += 1,
            Err(wait) => return (n, wait),
        }
        assert!(n < 10_000, "no limit");
    }
}

#[test]
fn the_defaults_are_those_of_the_specification() {
    let mut l = Limiter::new(on());
    assert_eq!(allowed(|| l.source("s", 0)), (30, 60));
    assert_eq!(allowed(|| l.failure("s", 0)), (30, 60));
    assert_eq!(allowed(|| l.device(b"d", 0)), (600, 60));
    assert_eq!(allowed(|| l.pair(b"d", "s", 0)), (10, 60));
}

/// One that never stops asking waits longer each time, 15 minutes at most.
#[test]
fn a_lockout_grows_to_fifteen_minutes_by_default() {
    let mut l = Limiter::new(on());
    let mut longest = 0;
    let mut steps = Vec::new();
    for now in 0..2 * 3600 {
        let wait = l.pair(b"d", "s", now).err().unwrap_or(0);
        if wait > longest {
            longest = wait;
            steps.push(wait);
        }
    }
    assert_eq!(steps, [60, 120, 240, 480, 900]);
}

#[test]
fn the_table_of_pairs_ends_at_its_default_size() {
    let mut l = Limiter::new(on());
    for n in 0..100_002u32 {
        assert_eq!(l.pair(&n.to_be_bytes(), "s", 0), Ok(()));
    }
    assert_eq!(l.pair_count(), 100_000);
}

/// A full table forgets who was away longest, not who is at it right now.
#[test]
fn the_pair_seen_least_recently_makes_room() {
    let mut l = Limiter::new(RateLimits {
        per_pair: 2,
        max_pairs: 40,
        ..on()
    });
    for n in 0..40u8 {
        l.pair(&[n], "s", 0).unwrap();
    }
    for n in 20..40u8 {
        l.pair(&[n], "s", 1).unwrap();
    }
    for n in 100..120u8 {
        l.pair(&[n], "s", 2).unwrap();
    }
    // The 20 that came back are still counted: their third request is over.
    for n in 20..40u8 {
        assert_eq!(l.pair(&[n], "s", 3), Err(60), "{n}");
    }
}

/// Between two lock-outs a pair keeps its level, and so its place: else a
/// flood of new pairs would set the next lock-out back to one minute.
#[test]
fn a_pair_between_two_lockouts_keeps_its_place() {
    let mut l = Limiter::new(RateLimits {
        per_pair: 1,
        max_pairs: 1,
        ..on()
    });
    l.pair(b"a", "s", 0).unwrap();
    assert_eq!(l.pair(b"a", "s", 0), Err(60));
    // The lock-out is over, its level is not (until 900).
    assert_eq!(l.pair(b"b", "s", 200), Err(700));
    assert_eq!(l.pair(b"a", "s", 200), Ok(()));
    assert_eq!(l.pair(b"a", "s", 200), Err(120));
}

/// Above 4096 windows a table drops the empty ones, and only those: many
/// sources at once do not give a refused one a fresh minute.
#[test]
fn many_sources_do_not_reset_the_count_of_one() {
    let mut l = Limiter::new(on());
    l.source("long-gone", 0).unwrap();
    assert_eq!(allowed(|| l.source("busy", 100)).0, 30);
    assert_eq!(allowed(|| l.failure("busy", 100)).0, 30);
    assert_eq!(allowed(|| l.device(b"busy", 100)).0, 600);
    for n in 0..5000u32 {
        l.source(&n.to_string(), 101).unwrap();
        l.failure(&n.to_string(), 101).unwrap();
        l.device(&n.to_be_bytes(), 101).unwrap();
    }
    assert!(l.source("busy", 102).is_err());
    assert!(l.failure("busy", 102).is_err());
    assert!(l.device(b"busy", 102).is_err());
    assert!(!format!("{l:?}").contains("long-gone"), "kept for ever");
}
