// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-Gotham-Commercial
// Copyright (C) 2026 0x9Angel.

use std::collections::HashMap;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use crypto_gotham::source::SourceKey;

const WIRE_BYTES_PER_PACKET: u64 = 2064;

const QUOTA_WINDOW: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum ThrottleReason {
    Rate,
    DailyQuota,
}

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum RateDecision {
    Allow,
    Throttled(ThrottleReason),
}

impl RateDecision {
    #[must_use]
    pub fn is_allowed(&self) -> bool {
        matches!(self, RateDecision::Allow)
    }
}

#[derive(Debug)]
pub struct RateLimiter {
    max_pps: f64,
    burst: f64,
    tokens: f64,
    last_refill: Instant,

    max_bytes_per_day: u64,
    bytes_used: u64,
    window_start: Instant,
}

impl RateLimiter {
    #[must_use]
    pub fn unlimited() -> Self {
        Self::new(0.0, 0)
    }

    #[must_use]
    pub fn new(max_pps: f64, max_bytes_per_day: u64) -> Self {
        let max_pps = max_pps.max(0.0);
        let burst = if max_pps > 0.0 { max_pps * 2.0 } else { 0.0 };
        Self {
            max_pps,
            burst,
            tokens: burst,
            last_refill: Instant::now(),
            max_bytes_per_day,
            bytes_used: 0,
            window_start: Instant::now(),
        }
    }

    #[must_use]
    pub fn is_unlimited(&self) -> bool {
        self.max_pps == 0.0 && self.max_bytes_per_day == 0
    }

    #[must_use]
    pub fn bytes_used_today(&self) -> u64 {
        self.bytes_used
    }

    pub fn check(&mut self, packet_len: usize) -> RateDecision {
        self.check_at(packet_len, Instant::now())
    }

    pub fn check_at(&mut self, _packet_len: usize, now: Instant) -> RateDecision {
        let mut bytes_used = self.bytes_used;
        let mut window_start = self.window_start;
        if self.max_bytes_per_day > 0 {
            if now.saturating_duration_since(window_start) >= QUOTA_WINDOW {
                bytes_used = 0;
                window_start = now;
            }
            if bytes_used.saturating_add(WIRE_BYTES_PER_PACKET) > self.max_bytes_per_day {
                return RateDecision::Throttled(ThrottleReason::DailyQuota);
            }
        }

        let mut tokens = self.tokens;
        if self.max_pps > 0.0 {
            let elapsed = now
                .saturating_duration_since(self.last_refill)
                .as_secs_f64();
            tokens = (tokens + elapsed * self.max_pps).min(self.burst);
            if tokens < 1.0 {
                return RateDecision::Throttled(ThrottleReason::Rate);
            }
        }

        if self.max_pps > 0.0 {
            self.tokens = tokens - 1.0;
            self.last_refill = now;
        }
        if self.max_bytes_per_day > 0 {
            self.bytes_used = bytes_used.saturating_add(WIRE_BYTES_PER_PACKET);
            self.window_start = window_start;
        }
        RateDecision::Allow
    }
}

const ACTIVE_WINDOW: Duration = Duration::from_secs(10);

const SITE_WEIGHT: usize = 4;

const RECOUNT_EVERY: Duration = Duration::from_millis(250);

struct SourceBucket {
    tokens: f64,
    ceiling: f64,
    refilled: Instant,
    seen: Instant,
    daily: RateLimiter,
}

struct SparePool {
    tokens: f64,
    burst: f64,
    refilled: Option<Instant>,
}

impl SparePool {
    fn new(total_pps: f64) -> Self {
        let burst = total_pps * 2.0;
        Self {
            tokens: burst,
            burst,
            refilled: None,
        }
    }

    fn refill(&mut self, total_pps: f64, now: Instant) {
        if let Some(at) = self.refilled {
            let elapsed = now.saturating_duration_since(at).as_secs_f64();
            self.tokens = (self.tokens + elapsed * total_pps).min(self.burst);
        }
        self.refilled = Some(now);
    }

    fn spend(&mut self) {
        self.tokens = (self.tokens - 1.0).max(-self.burst);
    }
}

pub struct PerSourceLimiter {
    buckets: HashMap<SourceKey, SourceBucket>,
    max_entries: usize,
    max_pps: f64,
    max_bytes_per_day: u64,
    total_pps: f64,
    spare: Option<SparePool>,
    sites: HashMap<SourceKey, usize>,
    units: usize,
    counted_at: Option<Instant>,
}

fn site_of(key: SourceKey) -> SourceKey {
    key.site().unwrap_or(key)
}

fn weight(site: SourceKey, members: usize) -> usize {
    match site {
        SourceKey::V6Site(_) => members.min(SITE_WEIGHT),
        SourceKey::V4(_) | SourceKey::V6(_) => members.min(1),
    }
}

impl PerSourceLimiter {
    #[must_use]
    pub fn new(max_pps: f64, max_bytes_per_day: u64, max_entries: usize) -> Self {
        Self {
            buckets: HashMap::new(),
            max_entries: max_entries.max(1),
            max_pps: max_pps.max(0.0),
            max_bytes_per_day,
            total_pps: 0.0,
            spare: None,
            sites: HashMap::new(),
            units: 0,
            counted_at: None,
        }
    }

    #[must_use]
    pub fn with_total(mut self, total_pps: f64) -> Self {
        self.total_pps = total_pps.max(0.0);
        self.spare = (self.total_pps > 0.0).then(|| SparePool::new(self.total_pps));
        self
    }

    fn ceiling_burst(&self) -> f64 {
        (self.max_pps * 2.0).max(1.0)
    }

    pub fn check(&mut self, src: IpAddr, packet_len: usize) -> RateDecision {
        self.check_at(src, packet_len, Instant::now())
    }

    fn share_of(&self, key: SourceKey) -> f64 {
        let fair = if self.total_pps > 0.0 {
            let site = site_of(key);
            let members = self.sites.get(&site).copied().unwrap_or(0).max(1);
            self.total_pps * weight(site, members) as f64
                / (self.units.max(1) as f64 * members as f64)
        } else {
            f64::INFINITY
        };
        let cap = if self.max_pps > 0.0 {
            self.max_pps
        } else {
            f64::INFINITY
        };
        let share = fair.min(cap);
        if share.is_finite() {
            share
        } else {
            0.0
        }
    }

    fn join(&mut self, key: SourceKey) {
        let site = site_of(key);
        let members = self.sites.entry(site).or_default();
        let before = weight(site, *members);
        *members += 1;
        self.units = self.units - before + weight(site, *members);
    }

    fn recount(&mut self, now: Instant) {
        if self
            .counted_at
            .is_some_and(|at| now.saturating_duration_since(at) < RECOUNT_EVERY)
        {
            return;
        }
        let active: Vec<SourceKey> = self
            .buckets
            .iter()
            .filter(|(_, b)| now.saturating_duration_since(b.seen) <= ACTIVE_WINDOW)
            .map(|(k, _)| *k)
            .collect();
        self.sites.clear();
        self.units = 0;
        for key in active {
            self.join(key);
        }
        self.counted_at = Some(now);
    }

    pub fn check_at(&mut self, src: IpAddr, packet_len: usize, now: Instant) -> RateDecision {
        let key = SourceKey::of(src);
        if !self.buckets.contains_key(&key) {
            if self.buckets.len() >= self.max_entries {
                if let Some(victim) = self
                    .buckets
                    .iter()
                    .min_by_key(|(_, b)| b.seen)
                    .map(|(k, _)| *k)
                {
                    self.buckets.remove(&victim);
                }
            }
            self.recount(now);
            self.join(key);
            let opening = self.share_of(key).max(1.0);
            self.buckets.insert(
                key,
                SourceBucket {
                    tokens: opening,
                    ceiling: self.max_pps.max(1.0),
                    refilled: now,
                    seen: now,
                    daily: RateLimiter::new(0.0, self.max_bytes_per_day),
                },
            );
        } else {
            self.recount(now);
        }
        let share = self.share_of(key);
        let ceiling_rate = self.max_pps;
        let ceiling_burst = self.ceiling_burst();
        let total_pps = self.total_pps;
        let spare = self.spare.as_mut().map(|pool| {
            pool.refill(total_pps, now);
            pool.tokens
        });
        let Some(bucket) = self.buckets.get_mut(&key) else {
            return RateDecision::Throttled(ThrottleReason::Rate);
        };
        bucket.seen = now;
        let elapsed = now.saturating_duration_since(bucket.refilled).as_secs_f64();
        let mut tokens = bucket.tokens;
        if share > 0.0 {
            tokens = (tokens + elapsed * share).min((2.0 * share).max(1.0));
        }
        let mut ceiling = bucket.ceiling;
        if spare.is_some() && ceiling_rate > 0.0 {
            ceiling = (ceiling + elapsed * ceiling_rate).min(ceiling_burst);
        }
        let own_share = share <= 0.0 || tokens >= 1.0;
        let under_ceiling = spare.is_none() || ceiling_rate <= 0.0 || ceiling >= 1.0;
        let borrowed = spare.is_some_and(|spare| spare >= 1.0);
        if !under_ceiling || !(own_share || borrowed) {
            bucket.tokens = tokens;
            bucket.ceiling = ceiling;
            bucket.refilled = now;
            return RateDecision::Throttled(ThrottleReason::Rate);
        }
        let daily = bucket.daily.check_at(packet_len, now);
        if !daily.is_allowed() {
            return daily;
        }
        if share > 0.0 {
            bucket.tokens = if own_share { tokens - 1.0 } else { tokens };
            bucket.refilled = now;
        }
        if spare.is_some() {
            bucket.ceiling = ceiling - 1.0;
            bucket.refilled = now;
            if let Some(pool) = self.spare.as_mut() {
                pool.spend();
            }
        }
        RateDecision::Allow
    }

    #[must_use]
    pub fn tracked(&self) -> usize {
        self.buckets.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unlimited_never_throttles() {
        let mut rl = RateLimiter::unlimited();
        assert!(rl.is_unlimited());
        let now = Instant::now();
        for _ in 0..1_000_000 {
            assert_eq!(rl.check_at(2048, now), RateDecision::Allow);
        }
    }

    #[test]
    fn rate_bucket_blocks_after_burst_then_refills() {
        let mut rl = RateLimiter::new(10.0, 0);
        let t0 = Instant::now();
        for i in 0..20 {
            assert_eq!(
                rl.check_at(2048, t0),
                RateDecision::Allow,
                "burst packet {i}"
            );
        }
        assert_eq!(
            rl.check_at(2048, t0),
            RateDecision::Throttled(ThrottleReason::Rate)
        );
        let t1 = t0 + Duration::from_secs(1);
        assert_eq!(rl.check_at(2048, t1), RateDecision::Allow);
    }

    #[test]
    fn rate_throttle_consumes_nothing() {
        let mut rl = RateLimiter::new(1.0, 0);
        let t0 = Instant::now();
        assert!(rl.check_at(2048, t0).is_allowed());
        assert!(rl.check_at(2048, t0).is_allowed());
        for _ in 0..100 {
            assert_eq!(
                rl.check_at(2048, t0),
                RateDecision::Throttled(ThrottleReason::Rate)
            );
        }
    }

    #[test]
    fn daily_quota_blocks_then_resets_after_window() {
        let budget = WIRE_BYTES_PER_PACKET * 3;
        let mut rl = RateLimiter::new(0.0, budget);
        let t0 = Instant::now();
        for i in 0..3 {
            assert_eq!(
                rl.check_at(2048, t0),
                RateDecision::Allow,
                "quota packet {i}"
            );
        }
        assert_eq!(
            rl.check_at(2048, t0),
            RateDecision::Throttled(ThrottleReason::DailyQuota)
        );
        assert_eq!(rl.bytes_used_today(), budget);
        let almost = t0 + QUOTA_WINDOW - Duration::from_secs(1);
        assert_eq!(
            rl.check_at(2048, almost),
            RateDecision::Throttled(ThrottleReason::DailyQuota)
        );
        let next_day = t0 + QUOTA_WINDOW;
        assert_eq!(rl.check_at(2048, next_day), RateDecision::Allow);
        assert_eq!(rl.bytes_used_today(), WIRE_BYTES_PER_PACKET);
    }

    #[test]
    fn quota_accounts_wire_bytes_not_packet_len() {
        let budget = WIRE_BYTES_PER_PACKET;
        let mut rl = RateLimiter::new(0.0, budget);
        let t0 = Instant::now();
        assert_eq!(rl.check_at(1, t0), RateDecision::Allow);
        assert_eq!(
            rl.check_at(1, t0),
            RateDecision::Throttled(ThrottleReason::DailyQuota)
        );
    }

    #[test]
    fn both_guards_active_either_can_throttle() {
        let mut rl = RateLimiter::new(1000.0, WIRE_BYTES_PER_PACKET * 2);
        let t0 = Instant::now();
        assert!(rl.check_at(2048, t0).is_allowed());
        assert!(rl.check_at(2048, t0).is_allowed());
        assert_eq!(
            rl.check_at(2048, t0),
            RateDecision::Throttled(ThrottleReason::DailyQuota)
        );
        let mut rl2 = RateLimiter::new(2.0, u64::MAX);
        assert!(rl2.check_at(2048, t0).is_allowed());
        assert!(rl2.check_at(2048, t0).is_allowed());
        assert!(rl2.check_at(2048, t0).is_allowed());
        assert!(rl2.check_at(2048, t0).is_allowed());
        assert_eq!(
            rl2.check_at(2048, t0),
            RateDecision::Throttled(ThrottleReason::Rate)
        );
    }

    #[test]
    fn a_flood_from_one_source_does_not_shed_another() {
        use std::net::{IpAddr, Ipv4Addr};
        let mut lim = PerSourceLimiter::new(10.0, 0, 64);
        let t0 = Instant::now();
        let flooder = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9));
        let victim = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));

        let mut throttled = 0;
        for _ in 0..200 {
            if !lim.check_at(flooder, 2048, t0).is_allowed() {
                throttled += 1;
            }
        }
        assert!(throttled > 0, "the flooder must hit its own limit");

        for _ in 0..10 {
            assert!(
                lim.check_at(victim, 2048, t0).is_allowed(),
                "a second source must not pay for the first one's flood"
            );
        }
    }

    #[test]
    fn the_source_table_is_bounded_and_evicts_the_longest_idle() {
        use std::net::{IpAddr, Ipv4Addr};
        let mut lim = PerSourceLimiter::new(10.0, 0, 4);
        let t0 = Instant::now();

        for i in 0..5u8 {
            lim.check_at(
                IpAddr::V4(Ipv4Addr::new(203, 0, 113, i)),
                2048,
                t0 + Duration::from_millis(u64::from(i)),
            );
        }
        assert_eq!(lim.tracked(), 4, "the table must stay at its bound");

        let oldest = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 0));
        assert!(
            lim.check_at(oldest, 2048, t0 + Duration::from_millis(10))
                .is_allowed(),
            "an evicted source starts fresh, which only forgives a quiet one"
        );
        assert_eq!(lim.tracked(), 4);
    }

    #[test]
    fn the_addresses_of_one_ipv6_subnet_share_one_bucket() {
        use std::net::IpAddr;
        let mut lim = PerSourceLimiter::new(10.0, 0, 64);
        let t0 = Instant::now();
        let first: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        while lim.check_at(first, 2048, t0).is_allowed() {}
        let rotated: IpAddr = "2001:db8:1:2:ffff::7".parse().unwrap();
        assert_eq!(
            lim.check_at(rotated, 2048, t0),
            RateDecision::Throttled(ThrottleReason::Rate),
            "a fresh interface id inside the same /64 must not buy a fresh bucket"
        );
        let elsewhere: IpAddr = "2001:db8:1:3::1".parse().unwrap();
        assert!(lim.check_at(elsewhere, 2048, t0).is_allowed());
    }

    #[test]
    fn a_quiet_source_keeps_its_share_while_others_flood() {
        use std::net::{IpAddr, Ipv4Addr};
        let mut lim = PerSourceLimiter::new(200.0, 0, 64).with_total(110.0);
        let t0 = Instant::now();
        for n in 0..10u8 {
            let flooder = IpAddr::V4(Ipv4Addr::new(203, 0, 113, n));
            for _ in 0..400 {
                lim.check_at(flooder, 2048, t0);
            }
        }
        let quiet = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
        for _ in 0..5 {
            assert!(lim.check_at(quiet, 2048, t0).is_allowed());
        }
    }

    #[test]
    fn the_sources_together_stay_within_the_total() {
        use std::net::{IpAddr, Ipv4Addr};
        let total = 100.0;
        let mut lim = PerSourceLimiter::new(200.0, 0, 64).with_total(total);
        let t0 = Instant::now();
        let seconds = 10u32;
        let mut admitted = 0u32;
        for ms in 0..seconds * 1000 {
            let now = t0 + Duration::from_millis(u64::from(ms));
            for n in 0..20u8 {
                if lim
                    .check_at(IpAddr::V4(Ipv4Addr::new(203, 0, 113, n)), 2048, now)
                    .is_allowed()
                {
                    admitted += 1;
                }
            }
        }
        let ceiling = total as u32 * (seconds + 5);
        assert!(
            admitted <= ceiling,
            "twenty sources at one packet a millisecond each passed {admitted}, \
             over {seconds} s at {total} packets a second"
        );
        assert!(
            admitted >= total as u32 * (seconds - 1),
            "and the relay is not starved either: {admitted}"
        );
    }

    fn admitted_per_source(
        lim: &mut PerSourceLimiter,
        sources: &[IpAddr],
        every: Duration,
        warm_up: Duration,
        measured: Duration,
    ) -> Vec<u32> {
        let t0 = Instant::now();
        let mut counts = vec![0u32; sources.len()];
        let mut at = Duration::ZERO;
        while at < warm_up + measured {
            for (i, src) in sources.iter().enumerate() {
                if lim.check_at(*src, 2048, t0 + at).is_allowed() && at >= warm_up {
                    counts[i] += 1;
                }
            }
            at += every;
        }
        counts
    }

    #[test]
    fn sources_that_outnumber_twice_the_rate_still_share_all_of_it() {
        use std::net::Ipv4Addr;
        let total = 10.0;
        let mut lim = PerSourceLimiter::new(200.0, 0, 4096).with_total(total);
        let sources: Vec<IpAddr> = (0..30u8)
            .map(|n| IpAddr::V4(Ipv4Addr::new(203, 0, 113, n)))
            .collect();
        let measured = Duration::from_secs(30);
        let counts = admitted_per_source(
            &mut lim,
            &sources,
            Duration::from_millis(100),
            Duration::from_secs(12),
            measured,
        );
        let aggregate: u32 = counts.iter().sum();
        let expected = total * measured.as_secs_f64();
        assert!(
            f64::from(aggregate) >= 0.8 * expected,
            "thirty sources on a ten-packet relay passed {aggregate} packets in {measured:?}, \
             expected about {expected}"
        );
        assert!(
            f64::from(aggregate) <= 1.2 * expected,
            "and no more than the relay's rate: {aggregate}"
        );
        assert!(
            counts.iter().all(|&n| n > 0),
            "every source keeps getting packets through: {counts:?}"
        );
    }

    fn busy_source_next_to_near_idle_ones(idle: u32, every_ms: u64) -> (u32, u32) {
        use std::net::Ipv4Addr;
        let mut lim = PerSourceLimiter::new(PER_SOURCE_PPS, 0, 4096).with_total(RELAY_PPS);
        let busy = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 4));
        let quiet = |n: u32| {
            IpAddr::V4(Ipv4Addr::new(
                10,
                (n >> 16) as u8,
                (n >> 8) as u8,
                (n & 0xff) as u8,
            ))
        };
        let t0 = Instant::now();
        let warm_up_ms = 12_000u64;
        let measured_ms = 20_000u64;
        let mut busy_passed = 0u32;
        let mut quiet_passed = 0u32;
        for ms in 0..warm_up_ms + measured_ms {
            let now = t0 + Duration::from_millis(ms);
            if lim.check_at(busy, 2048, now).is_allowed() && ms >= warm_up_ms {
                busy_passed += 1;
            }
            for n in 0..idle {
                if ms % every_ms == u64::from(n) * every_ms / u64::from(idle)
                    && lim.check_at(quiet(n), 2048, now).is_allowed()
                    && ms >= warm_up_ms
                {
                    quiet_passed += 1;
                }
            }
        }
        (busy_passed, quiet_passed)
    }

    const RELAY_PPS: f64 = 2000.0;
    const PER_SOURCE_PPS: f64 = 200.0;

    #[test]
    fn a_hundred_near_idle_sources_do_not_cut_a_busy_upstream_to_an_equal_split() {
        let (busy, quiet) = busy_source_next_to_near_idle_ones(100, 9_000);
        let seconds = 20.0;
        assert!(
            f64::from(busy) >= 0.9 * PER_SOURCE_PPS * seconds,
            "one source offering a packet every millisecond passed {busy} in {seconds} s next to a \
             hundred sources that send one packet every nine seconds; its cap is \
             {PER_SOURCE_PPS} a second, an equal split of {RELAY_PPS} gives it about {}",
            RELAY_PPS / 101.0
        );
        assert!(quiet >= 40, "and the quiet sources are served: {quiet}");
    }

    #[test]
    fn two_thousand_near_idle_sources_do_not_cut_a_busy_upstream_to_one_packet_a_second() {
        let (busy, quiet) = busy_source_next_to_near_idle_ones(2000, 10_000);
        let seconds = 20.0;
        assert!(
            f64::from(busy) >= 0.9 * PER_SOURCE_PPS * seconds,
            "one busy source passed {busy} packets in {seconds} s next to two thousand that send \
             one packet every ten seconds"
        );
        assert!(quiet >= 300, "and the quiet sources are served: {quiet}");
    }

    #[test]
    fn a_lone_source_on_an_idle_relay_still_stops_at_its_own_ceiling() {
        let mut lim = PerSourceLimiter::new(PER_SOURCE_PPS, 0, 64).with_total(RELAY_PPS);
        let source: IpAddr = "203.0.113.9".parse().unwrap();
        let t0 = Instant::now();
        let seconds = 20u64;
        let mut passed = 0u32;
        for ms in 0..seconds * 1000 {
            for _ in 0..5 {
                if lim
                    .check_at(source, 2048, t0 + Duration::from_millis(ms))
                    .is_allowed()
                {
                    passed += 1;
                }
            }
        }
        let ceiling = PER_SOURCE_PPS * (seconds as f64 + 2.0);
        assert!(
            f64::from(passed) <= ceiling,
            "one source offering 5000 packets a second passed {passed} in {seconds} s with \
             {RELAY_PPS} to spare; its ceiling is {PER_SOURCE_PPS} a second"
        );
        assert!(f64::from(passed) >= 0.9 * PER_SOURCE_PPS * seconds as f64);
    }

    #[test]
    fn a_source_asking_for_no_more_than_its_share_keeps_it_while_others_borrow_all_the_rest() {
        use std::net::Ipv4Addr;
        let total = 100.0;
        let mut lim = PerSourceLimiter::new(50.0, 0, 64).with_total(total);
        let greedy: Vec<IpAddr> = (0..4u8)
            .map(|n| IpAddr::V4(Ipv4Addr::new(203, 0, 113, n)))
            .collect();
        let modest: Vec<IpAddr> = (0..4u8)
            .map(|n| IpAddr::V4(Ipv4Addr::new(198, 51, 100, n)))
            .collect();
        let t0 = Instant::now();
        let warm_up_ms = 12_000u64;
        let measured_ms = 20_000u64;
        let mut greedy_passed = 0u32;
        let mut modest_passed = vec![0u32; modest.len()];
        for ms in 0..warm_up_ms + measured_ms {
            let now = t0 + Duration::from_millis(ms);
            for src in &greedy {
                for _ in 0..2 {
                    if lim.check_at(*src, 2048, now).is_allowed() && ms >= warm_up_ms {
                        greedy_passed += 1;
                    }
                }
            }
            if ms % 80 == 0 {
                for (i, src) in modest.iter().enumerate() {
                    if lim.check_at(*src, 2048, now).is_allowed() && ms >= warm_up_ms {
                        modest_passed[i] += 1;
                    }
                }
            }
        }
        let seconds = measured_ms as f64 / 1000.0;
        let guaranteed = total / (greedy.len() + modest.len()) as f64;
        for passed in &modest_passed {
            assert!(
                f64::from(*passed) >= 0.8 * guaranteed * seconds,
                "a source sending {} a second, below its {guaranteed} guaranteed, passed {passed} \
                 packets in {seconds} s while four others asked for everything",
                1000.0 / 80.0
            );
        }
        let aggregate = greedy_passed + modest_passed.iter().sum::<u32>();
        assert!(
            f64::from(aggregate) <= 1.2 * total * seconds,
            "the relay stays within its rate: {aggregate}"
        );
        assert!(
            f64::from(aggregate) >= 0.9 * total * seconds,
            "and what the modest sources leave is used: {aggregate}"
        );
    }

    #[test]
    fn one_ipv6_site_cannot_crowd_out_other_sources_by_spreading_over_its_subnets() {
        use std::net::Ipv4Addr;
        let total = 100.0;
        let mut lim = PerSourceLimiter::new(200.0, 0, 4096).with_total(total);
        let honest: Vec<IpAddr> = (0..5u8)
            .map(|n| IpAddr::V4(Ipv4Addr::new(198, 51, 100, n)))
            .collect();
        let mut sources = honest.clone();
        sources.extend(
            (0..1000u16)
                .map(|n| IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0x77, n, 0, 0, 0, 1))),
        );
        let measured = Duration::from_secs(10);
        let counts = admitted_per_source(
            &mut lim,
            &sources,
            Duration::from_millis(50),
            Duration::from_secs(12),
            measured,
        );
        let fair = total / (honest.len() + SITE_WEIGHT) as f64;
        for (src, n) in honest.iter().zip(&counts) {
            assert!(
                f64::from(*n) >= 0.8 * fair * measured.as_secs_f64(),
                "{src} passed {n} packets in {measured:?} while one /48 spread over a thousand \
                 /64s; its fair rate is about {fair} a second"
            );
        }
        let aggregate: u32 = counts.iter().sum();
        assert!(
            f64::from(aggregate) <= 1.2 * total * measured.as_secs_f64(),
            "the relay stays within its rate: {aggregate}"
        );
    }
}
