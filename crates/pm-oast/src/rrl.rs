//! Response rate limiting for the hosted DNS server (ADR-0024 section 4), pure: time is passed in.
//!
//! An authoritative server that answers anyone can be used to reflect traffic at a victim whose address was spoofed
//! as the source. Beyond a rate the server stays silent: per source prefix (/24 for IPv4, /56 for IPv6) at most 200
//! answers per second, and 5,000 per second in all. Each limit is a token bucket holding one second of burst.
//!
//! Memory is bounded: at most [`MAX_PREFIXES`] prefixes are tracked. When the table is full, buckets idle for a
//! second (full again, so forgetting them changes nothing) are dropped, at most once a second; if it is still full,
//! new prefixes share one overflow bucket, so a flood from many spoofed prefixes costs answers for the newcomers,
//! not memory or CPU.

use std::collections::HashMap;
use std::net::IpAddr;

pub const PER_PREFIX_RATE: u32 = 200;
pub const GLOBAL_RATE: u32 = 5_000;
pub const MAX_PREFIXES: usize = 65_536;

/// Tokens are counted in thousandths so that refilling by milliseconds needs no floating point.
const COST: u64 = 1_000;

#[derive(Debug, Clone, Copy)]
struct Bucket {
    /// Thousandths of a token.
    tokens: u64,
    last_ms: u64,
}

impl Bucket {
    fn full(rate: u32, now_ms: u64) -> Bucket {
        Bucket { tokens: u64::from(rate) * COST, last_ms: now_ms }
    }

    /// Refills to `now_ms` (a clock that goes backwards adds nothing).
    fn refill(&mut self, rate: u32, now_ms: u64) {
        let elapsed = now_ms.saturating_sub(self.last_ms);
        // `rate` tokens per second is `rate` thousandths per millisecond.
        self.tokens = (self.tokens + elapsed.saturating_mul(u64::from(rate))).min(u64::from(rate) * COST);
        self.last_ms = self.last_ms.max(now_ms);
    }

    fn can_take(&self) -> bool {
        self.tokens >= COST
    }
}

/// A source prefix: the family and the masked address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Prefix([u8; 8]);

/// The prefix of `ip`: /24 for IPv4 (and IPv4-mapped IPv6), /56 for IPv6.
pub fn prefix_of(ip: IpAddr) -> Prefix {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    };
    let mut p = [0u8; 8];
    match ip {
        IpAddr::V4(a) => {
            p[0] = 4;
            p[1..4].copy_from_slice(&a.octets()[..3]);
        }
        IpAddr::V6(a) => {
            p[0] = 6;
            p[1..8].copy_from_slice(&a.octets()[..7]);
        }
    }
    Prefix(p)
}

/// The limiter. One per server; not thread-safe by itself (wrap it in a mutex or give it to one task).
#[derive(Debug)]
pub struct Rrl {
    per_prefix: u32,
    global_rate: u32,
    global: Bucket,
    overflow: Bucket,
    prefixes: HashMap<Prefix, Bucket>,
    max_prefixes: usize,
    last_sweep_ms: u64,
    /// Answers refused, for counters.
    dropped: u64,
}

impl Rrl {
    /// The defaults of ADR-0024: 200 per second per prefix, 5,000 in all, `now_ms` is the start time.
    pub fn new(now_ms: u64) -> Rrl {
        Rrl::with_limits(PER_PREFIX_RATE, GLOBAL_RATE, MAX_PREFIXES, now_ms)
    }

    pub fn with_limits(per_prefix: u32, global: u32, max_prefixes: usize, now_ms: u64) -> Rrl {
        Rrl {
            per_prefix,
            global_rate: global,
            global: Bucket::full(global, now_ms),
            overflow: Bucket::full(per_prefix, now_ms),
            prefixes: HashMap::new(),
            max_prefixes,
            last_sweep_ms: now_ms,
            dropped: 0,
        }
    }

    /// Whether to answer a query from `ip` at `now_ms`. A `true` spends one token from the prefix's bucket and from
    /// the global one; a `false` spends nothing.
    pub fn allow(&mut self, ip: IpAddr, now_ms: u64) -> bool {
        let (per, glob) = (self.per_prefix, self.global_rate);
        self.global.refill(glob, now_ms);
        let key = prefix_of(ip);
        if !self.prefixes.contains_key(&key) && self.prefixes.len() >= self.max_prefixes {
            self.sweep(now_ms);
        }
        let global_ok = self.global.can_take();
        let bucket = if self.prefixes.contains_key(&key) || self.prefixes.len() < self.max_prefixes {
            self.prefixes.entry(key).or_insert_with(|| Bucket::full(per, now_ms))
        } else {
            &mut self.overflow
        };
        bucket.refill(per, now_ms);
        if global_ok && bucket.can_take() {
            bucket.tokens -= COST;
            self.global.tokens -= COST;
            true
        } else {
            self.dropped += 1;
            false
        }
    }

    /// Forgets prefixes idle for a second, at most once a second.
    fn sweep(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.last_sweep_ms) < 1_000 {
            return;
        }
        self.last_sweep_ms = now_ms;
        self.prefixes.retain(|_, b| now_ms.saturating_sub(b.last_ms) < 1_000);
    }

    /// Prefixes tracked now.
    pub fn tracked(&self) -> usize {
        self.prefixes.len()
    }

    /// Queries refused so far.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn v6(s: &str) -> IpAddr {
        IpAddr::V6(s.parse::<Ipv6Addr>().unwrap())
    }

    #[test]
    fn prefixes_are_24_and_56_bits() {
        assert_eq!(prefix_of(v4(203, 0, 113, 1)), prefix_of(v4(203, 0, 113, 254)));
        assert_ne!(prefix_of(v4(203, 0, 113, 1)), prefix_of(v4(203, 0, 114, 1)));
        assert_eq!(prefix_of(v6("2001:db8:1:ff::1")), prefix_of(v6("2001:db8:1:ff:ffff::9")));
        assert_eq!(
            prefix_of(v6("2001:db8:1:ff00::1")),
            prefix_of(v6("2001:db8:1:ffff::1")),
            "/56: the 7th byte is the last kept"
        );
        assert_ne!(prefix_of(v6("2001:db8:1:ff::1")), prefix_of(v6("2001:db8:1:100::1")));
        assert_ne!(prefix_of(v4(32, 1, 13, 184)), prefix_of(v6("2001:db8::")), "families never collide");
        // An IPv4 client on a dual-stack socket is the same prefix as the plain address.
        assert_eq!(prefix_of(v6("::ffff:203.0.113.9")), prefix_of(v4(203, 0, 113, 1)));
    }

    #[test]
    fn two_hundred_a_second_per_prefix() {
        let mut r = Rrl::new(0);
        let ip = v4(198, 51, 100, 5);
        let allowed = (0..300).filter(|_| r.allow(ip, 0)).count();
        assert_eq!(allowed, 200, "one second of burst");
        assert_eq!(r.dropped(), 100);
        // Another address in the /24 shares the bucket; another /24 does not.
        assert!(!r.allow(v4(198, 51, 100, 6), 0));
        assert!(r.allow(v4(198, 51, 101, 6), 0));
        // 5 ms later one token is back (200 per second is 1 per 5 ms).
        assert!(!r.allow(ip, 4));
        assert!(r.allow(ip, 5));
        assert!(!r.allow(ip, 5));
        // A full second later the burst is back, and never more than a second's worth.
        let n = (0..300).filter(|_| r.allow(ip, 10_000)).count();
        assert_eq!(n, 200);
    }

    #[test]
    fn five_thousand_a_second_in_all() {
        let mut r = Rrl::new(0);
        let mut allowed = 0;
        // 100 prefixes at 100 queries each: no prefix is over its limit, the total is.
        for i in 0..100u8 {
            for _ in 0..100 {
                allowed += usize::from(r.allow(v4(10, 0, i, 1), 0));
            }
        }
        assert_eq!(allowed, 5_000);
        assert!(!r.allow(v4(10, 1, 0, 1), 0), "a fresh prefix is refused too while the server is saturated");
        assert!(r.allow(v4(10, 1, 0, 1), 1), "and gets an answer as the global bucket refills (5 per ms)");
    }

    #[test]
    fn a_refused_query_spends_nothing() {
        let mut r = Rrl::with_limits(2, 1_000, 16, 0);
        let ip = v4(192, 0, 2, 1);
        assert!(r.allow(ip, 0) && r.allow(ip, 0) && !r.allow(ip, 0));
        // Half a second later exactly one token is back, not more, whatever number of refusals came in between.
        for _ in 0..50 {
            assert!(!r.allow(ip, 100));
        }
        assert!(r.allow(ip, 500));
        assert!(!r.allow(ip, 500));
    }

    #[test]
    fn a_clock_that_goes_backwards_is_harmless() {
        let mut r = Rrl::new(10_000);
        let ip = v4(192, 0, 2, 1);
        for _ in 0..200 {
            assert!(r.allow(ip, 10_000));
        }
        assert!(!r.allow(ip, 5_000), "no refill from the past");
        assert!(!r.allow(ip, 10_000), "and no extra credit when time returns");
        assert!(r.allow(ip, 10_005));
    }

    #[test]
    fn memory_is_bounded_under_a_flood_of_prefixes() {
        let mut r = Rrl::with_limits(10, 1_000_000, 100, 0);
        for i in 0..10_000u32 {
            let b = i.to_be_bytes();
            let _ = r.allow(v4(b[1], b[2], b[3], 1), 0);
            assert!(r.tracked() <= 100);
        }
        // The newcomers share the overflow bucket: its 10 tokens were spent, so they are refused.
        assert!(!r.allow(v4(250, 250, 250, 1), 0));
        // After a second the idle entries are swept and new prefixes are tracked again.
        assert!(r.allow(v4(251, 251, 251, 1), 1_500));
        assert!(r.tracked() <= 100);
        assert!(r.tracked() < 100, "swept");
    }

    #[test]
    fn sweeping_is_rate_limited() {
        let mut r = Rrl::with_limits(10, 1_000_000, 4, 0);
        for i in 0..4u8 {
            assert!(r.allow(v4(10, 0, i, 1), 0));
        }
        assert_eq!(r.tracked(), 4);
        // Within a second of the start nothing is swept even though the table is full.
        assert!(r.allow(v4(10, 9, 9, 1), 900), "overflow bucket still has tokens");
        assert_eq!(r.tracked(), 4);
        assert!(r.allow(v4(10, 9, 9, 1), 2_000));
        assert!(r.tracked() <= 4);
    }

    proptest! {
        /// Whatever the order of queries and clock jumps, the answers in any one second never exceed the limits
        /// by more than the burst.
        #[test]
        fn never_more_than_the_burst_plus_the_refill(
            events in proptest::collection::vec((0u8..4, 0u64..50), 1..800)
        ) {
            let (per, glob) = (20u32, 50u32);
            let mut r = Rrl::with_limits(per, glob, 8, 0);
            let mut now = 0u64;
            let mut answered: Vec<(u64, u8)> = Vec::new();
            for (who, dt) in events {
                now += dt;
                if r.allow(v4(10, 0, who, 1), now) {
                    answered.push((now, who));
                }
            }
            let total = answered.len() as u64;
            prop_assert!(total <= u64::from(glob) + now * u64::from(glob) / 1000 + 1);
            for who in 0..4u8 {
                let n = answered.iter().filter(|(_, w)| *w == who).count() as u64;
                prop_assert!(n <= u64::from(per) + now * u64::from(per) / 1000 + 1);
            }
            prop_assert!(r.tracked() <= 8);
        }
    }
}
