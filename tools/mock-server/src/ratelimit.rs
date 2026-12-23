// SPDX-FileCopyrightText: PassReach contributors
// SPDX-License-Identifier: MPL-2.0

//! The rate limits of `spec/api.md` §1.6 and the global signing budget of
//! §1.3 (SCR-03 F-05 item 17), on the mock clock.
//!
//! Off by default: the mock also serves tests of other packages that send
//! many requests from one address. `Config::rate_limits` or
//! `/mock/rate-limits` switch it on (ADR 0503, ADR 0504). `POST /v1/pairing`
//! (10 per device and hour) is limited by the domain in any case.

use std::collections::{HashMap, VecDeque};

/// Settings of the limiter. The defaults are those of api.md §1.6.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RateLimits {
    /// Limits are enforced at all.
    pub enabled: bool,
    /// Unauthenticated requests per source and minute.
    pub per_source: usize,
    /// `auth/*` and restore requests per (device or account, source) pair
    /// and minute, before the lock-out starts.
    pub per_pair: usize,
    /// Longest pair lock-out in seconds (it doubles from 60 s up to this).
    pub max_lockout: u64,
    /// Requests per authenticated device (or enroll token) and minute.
    pub per_device: usize,
    /// Failed token authentications per source and minute (failure bucket).
    pub failures: usize,
    /// Most pair entries the limiter keeps (api.md §1.6 "Limiter state").
    pub max_pairs: usize,
    /// Responses signed before a token has authenticated, per minute; `None`
    /// keeps no budget (it is a SHOULD, api.md §1.3).
    pub signing_budget: Option<usize>,
    /// Take the source from `X-Forwarded-For` of connections from loopback
    /// (`passreachd --trusted-proxy`, api.md §1.6; also lets one test act
    /// from several sources).
    pub trust_forwarded_for: bool,
}

impl Default for RateLimits {
    fn default() -> Self {
        RateLimits {
            enabled: false,
            per_source: 30,
            per_pair: 10,
            max_lockout: 900,
            per_device: 600,
            failures: 30,
            max_pairs: 100_000,
            signing_budget: None,
            trust_forwarded_for: false,
        }
    }
}

/// Seconds of a window.
const MINUTE: u64 = 60;
/// A pair's lock-out level returns to zero after this long without a
/// request over its limit (api.md §1.6).
const LEVEL_RESET: u64 = 900;

/// A sliding one-minute window of request times. Every request counts,
/// whatever its answer (api.md §1.6).
#[derive(Clone, Debug, Default)]
struct Window(VecDeque<u64>);

impl Window {
    fn prune(&mut self, now: u64) {
        while self.0.front().is_some_and(|t| t + MINUTE <= now) {
            self.0.pop_front();
        }
    }

    /// Counts a request; `Err(retry_after)` if `limit` requests were already
    /// in the window. Retry-After is when fewer than `limit` remain if the
    /// caller sends nothing meanwhile.
    fn hit(&mut self, now: u64, limit: usize) -> Result<(), u64> {
        self.prune(now);
        let over = self.0.len() >= limit;
        self.0.push_back(now);
        if !over {
            return Ok(());
        }
        let idx = self.0.len().saturating_sub(limit);
        let free = self.0.get(idx).copied().unwrap_or(now) + MINUTE;
        Err(free.saturating_sub(now).max(1))
    }

    fn len_at(&mut self, now: u64) -> usize {
        self.prune(now);
        self.0.len()
    }
}

#[derive(Clone, Debug, Default)]
struct Pair {
    window: Window,
    level: u32,
    locked_until: u64,
    last_over: u64,
    last_seen: u64,
}

impl Pair {
    fn decay(&mut self, now: u64) {
        if self.level > 0 && now >= self.locked_until && now >= self.last_over + LEVEL_RESET {
            self.level = 0;
        }
    }

    /// Carries a lock-out: running, or a level not yet back at zero.
    fn locked(&self, now: u64) -> bool {
        now < self.locked_until || self.level > 0
    }

    /// When the entry stops carrying a lock-out if nothing more arrives.
    fn free_at(&self) -> u64 {
        if self.level == 0 {
            self.locked_until
        } else {
            self.locked_until.max(self.last_over + LEVEL_RESET)
        }
    }
}

/// Above this many windows a table drops the ones that ran empty.
const SWEEP_AT: usize = 4096;

/// Keeps a table of windows from growing with every source ever seen.
fn sweep<K: Eq + std::hash::Hash>(table: &mut HashMap<K, Window>, now: u64) {
    if table.len() >= SWEEP_AT {
        table.retain(|_, w| w.len_at(now) > 0);
    }
}

/// The limiter state.
#[derive(Clone, Debug, Default)]
pub struct Limiter {
    /// Settings.
    pub cfg: RateLimits,
    sources: HashMap<String, Window>,
    failures: HashMap<String, Window>,
    devices: HashMap<Vec<u8>, Window>,
    pairs: HashMap<(Vec<u8>, String), Pair>,
    budget: Window,
}

impl Limiter {
    /// A limiter with these settings and no state.
    pub fn new(cfg: RateLimits) -> Limiter {
        Limiter {
            cfg,
            ..Limiter::default()
        }
    }

    /// `true` if the global signing budget is spent for this minute.
    pub fn budget_exhausted(&mut self, now: u64) -> bool {
        match self.cfg.signing_budget {
            Some(b) if self.cfg.enabled => self.budget.len_at(now) >= b,
            _ => false,
        }
    }

    /// Counts one response signed before a token has authenticated.
    pub fn spend_budget(&mut self, now: u64) {
        if self.cfg.enabled && self.cfg.signing_budget.is_some() {
            self.budget.prune(now);
            self.budget.0.push_back(now);
        }
    }

    /// The per-source limit of unauthenticated requests (§1.7 step 1).
    pub fn source(&mut self, source: &str, now: u64) -> Result<(), u64> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let limit = self.cfg.per_source;
        sweep(&mut self.sources, now);
        self.sources
            .entry(source.to_owned())
            .or_default()
            .hit(now, limit)
    }

    /// Counts a failed token authentication; `Err` while the source is over
    /// its failure bucket (the answer is then `429`, not `401`).
    pub fn failure(&mut self, source: &str, now: u64) -> Result<(), u64> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let limit = self.cfg.failures;
        sweep(&mut self.failures, now);
        self.failures
            .entry(source.to_owned())
            .or_default()
            .hit(now, limit)
    }

    /// The per-device limit after authentication (`key`: the device id or
    /// `H(enroll token)`).
    pub fn device(&mut self, key: &[u8], now: u64) -> Result<(), u64> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let limit = self.cfg.per_device;
        sweep(&mut self.devices, now);
        self.devices
            .entry(key.to_vec())
            .or_default()
            .hit(now, limit)
    }

    /// The per-(device or account, source) limit of `auth/*` and restore:
    /// `per_pair` a minute, then a lock-out that doubles from 60 s up to
    /// `max_lockout` while the pair keeps going over; the level returns to
    /// zero after 15 minutes without a request over the limit. The table is
    /// bounded: a new pair evicts the least recently seen entry that carries
    /// no lock-out, and gets `429` itself if every entry carries one.
    pub fn pair(&mut self, key: &[u8], source: &str, now: u64) -> Result<(), u64> {
        if !self.cfg.enabled {
            return Ok(());
        }
        let id = (key.to_vec(), source.to_owned());
        if !self.pairs.contains_key(&id) && self.pairs.len() >= self.cfg.max_pairs {
            for p in self.pairs.values_mut() {
                p.decay(now);
            }
            let victim = self
                .pairs
                .iter()
                .filter(|(_, p)| !p.locked(now))
                .min_by_key(|(_, p)| p.last_seen)
                .map(|(k, _)| k.clone());
            match victim {
                Some(k) => {
                    self.pairs.remove(&k);
                }
                None => {
                    let free = self.pairs.values().map(Pair::free_at).min().unwrap_or(now);
                    return Err(free.saturating_sub(now).max(1));
                }
            }
        }
        let limit = self.cfg.per_pair;
        let max = self.cfg.max_lockout.max(1);
        let p = self.pairs.entry(id).or_default();
        p.last_seen = now;
        p.decay(now);
        if now < p.locked_until {
            p.window.prune(now);
            p.window.0.push_back(now);
            p.last_over = now;
            return Err(p.locked_until - now);
        }
        if p.window.hit(now, limit).is_err() {
            p.level = p.level.saturating_add(1);
            let shift = (p.level - 1).min(20);
            let lock = MINUTE.saturating_mul(1u64 << shift).min(max);
            p.locked_until = now + lock;
            p.last_over = now;
            return Err(lock);
        }
        Ok(())
    }

    /// Number of pair entries (for tests of the bound).
    pub fn pair_count(&self) -> usize {
        self.pairs.len()
    }
}

#[cfg(test)]
mod tests {
    use super::{Limiter, RateLimits};

    fn on() -> RateLimits {
        RateLimits {
            enabled: true,
            ..RateLimits::default()
        }
    }

    #[test]
    fn off_by_default() {
        let mut l = Limiter::new(RateLimits::default());
        for _ in 0..1000 {
            assert!(l.source("a", 0).is_ok());
            assert!(l.pair(b"k", "a", 0).is_ok());
        }
    }

    #[test]
    fn window_counts_refused_requests_and_names_the_free_time() {
        let mut l = Limiter::new(RateLimits {
            per_source: 3,
            ..on()
        });
        for t in [0, 10, 20] {
            assert_eq!(l.source("a", t), Ok(()));
        }
        // 4th at t=30: refused; free when the 2nd (t=10) leaves: 40 s.
        assert_eq!(l.source("a", 30), Err(40));
        assert_eq!(l.source("b", 30), Ok(()));
        // The refused request at t=30 counts: at t=69 the window holds
        // t=10, 20, 30 and refuses; at t=70 (the Retry-After) it holds 20, 30.
        assert!(l.source("a", 69).is_err());
        let mut m = Limiter::new(RateLimits {
            per_source: 3,
            ..on()
        });
        for t in [0, 10, 20] {
            assert_eq!(m.source("a", t), Ok(()));
        }
        assert_eq!(m.source("a", 30), Err(40));
        assert_eq!(m.source("a", 70), Ok(()));
    }

    #[test]
    fn pair_lockout_doubles_up_to_the_maximum_and_decays() {
        let mut l = Limiter::new(RateLimits {
            per_pair: 2,
            max_lockout: 300,
            ..on()
        });
        assert!(l.pair(b"d", "s", 0).is_ok());
        assert!(l.pair(b"d", "s", 0).is_ok());
        assert_eq!(l.pair(b"d", "s", 0), Err(60));
        // During the lock-out: refused, no escalation.
        assert_eq!(l.pair(b"d", "s", 30), Err(30));
        // Another source or key is not affected.
        assert!(l.pair(b"d", "t", 30).is_ok());
        assert!(l.pair(b"e", "s", 30).is_ok());
        // A sender that keeps going fills the window during the lock-out,
        // so the request after it is over again: level 2, 3, then capped.
        assert_eq!(l.pair(b"d", "s", 40), Err(20));
        assert_eq!(l.pair(b"d", "s", 60), Err(120));
        assert_eq!(l.pair(b"d", "s", 130), Err(50));
        assert_eq!(l.pair(b"d", "s", 150), Err(30));
        assert_eq!(l.pair(b"d", "s", 180), Err(240));
        assert_eq!(l.pair(b"d", "s", 400), Err(20));
        assert_eq!(l.pair(b"d", "s", 410), Err(10));
        assert_eq!(l.pair(b"d", "s", 420), Err(300));
        // A client that waits Retry-After without sending gets through.
        let mut w = Limiter::new(RateLimits {
            per_pair: 2,
            ..on()
        });
        assert!(w.pair(b"d", "s", 0).is_ok());
        assert!(w.pair(b"d", "s", 0).is_ok());
        assert_eq!(w.pair(b"d", "s", 0), Err(60));
        assert!(w.pair(b"d", "s", 60).is_ok());
        // 15 minutes without a request over the limit after the lock-out
        // (until 720): level back at zero, the next lock-out is 60 s.
        assert!(l.pair(b"d", "s", 720 + 900).is_ok());
        assert!(l.pair(b"d", "s", 720 + 900).is_ok());
        assert_eq!(l.pair(b"d", "s", 720 + 900), Err(60));
    }

    #[test]
    fn pair_table_is_bounded_and_never_evicts_a_lockout() {
        let mut l = Limiter::new(RateLimits {
            per_pair: 1,
            max_pairs: 2,
            ..on()
        });
        assert!(l.pair(b"a", "s", 0).is_ok());
        assert!(l.pair(b"a", "s", 0).is_err()); // a locked
        assert!(l.pair(b"b", "s", 1).is_ok());
        // Full: c evicts b (no lock-out), never a.
        assert!(l.pair(b"c", "s", 2).is_ok());
        assert_eq!(l.pair_count(), 2);
        assert!(l.pair(b"a", "s", 3).is_err(), "a's lock-out survived");
        // Lock c too: a new pair gets 429 until an entry is free again.
        assert!(l.pair(b"c", "s", 3).is_err());
        let r = l.pair(b"d", "s", 4);
        assert!(r.is_err());
        assert_eq!(l.pair_count(), 2);
        // a is free at max(60, 0 + 900) = 900 at the latest.
        assert!(r.unwrap_err() <= 900);
        assert!(l.pair(b"d", "s", 2000).is_ok());
    }

    #[test]
    fn budget_counts_only_what_is_spent() {
        let mut l = Limiter::new(RateLimits {
            signing_budget: Some(2),
            ..on()
        });
        assert!(!l.budget_exhausted(0));
        l.spend_budget(0);
        l.spend_budget(0);
        assert!(l.budget_exhausted(0));
        assert!(l.budget_exhausted(59));
        assert!(!l.budget_exhausted(60));
    }
}
