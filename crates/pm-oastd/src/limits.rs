//! Caps, per-source limits and counters (ADR-0024 section 4). Everything here is bounded: a flood costs counters, not
//! memory or disk.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use pm_oast::ids::Window;
use serde::Serialize;

const DAY_MS: i64 = 86_400_000;

/// The numbers the server enforces. Defaults are the ADR's; the ones with a name in [`Limits::SETTABLE`] can be
/// stored in `oast.db` by the console (`limit set`) and are read at start.
#[derive(Debug, Clone)]
pub struct Limits {
    /// An interaction is removed this long after it was first seen (14 days).
    pub retention_ms: i64,
    /// An acknowledged interaction is kept this much longer (24 hours).
    pub ack_keep_ms: i64,
    /// Stored interactions per project (20,000).
    pub max_interactions: u32,
    /// Distinct interactions per id per project (50); identical repeats from one source are folded into a count.
    pub max_per_id: u32,
    /// Bytes stored per interaction (64 KiB, the most the parsers keep).
    pub max_interaction_bytes: usize,
    /// Distinct live ids written per project per day (5,000).
    pub max_ids_per_day: u32,
    /// Size of `oast.db` above which only counters are kept (2 GiB).
    pub max_db_bytes: u64,
    /// Interactions stored per source address per project per minute (20).
    pub per_source_per_min: u32,
    /// The queue in front of the one writer (10,000).
    pub queue_capacity: usize,
    /// Which issue days of an id are accepted.
    pub window: Window,
    /// Connections in all and per source address, for HTTP and DNS over TCP (1,024 and 32).
    pub max_conns: usize,
    pub conns_per_source: usize,
    /// The same for the API (256 and 16).
    pub api_max_conns: usize,
    pub api_conns_per_source: usize,
    /// Failed API authentications per source per minute before answers become 429 (20).
    pub auth_failures_per_min: u32,
}

impl Default for Limits {
    fn default() -> Limits {
        Limits {
            retention_ms: 14 * DAY_MS,
            ack_keep_ms: DAY_MS,
            max_interactions: 20_000,
            max_per_id: 50,
            max_interaction_bytes: pm_oast::http_reader::MAX_INTERACTION,
            max_ids_per_day: 5_000,
            max_db_bytes: 2 * 1024 * 1024 * 1024,
            per_source_per_min: 20,
            queue_capacity: 10_000,
            window: Window::DEFAULT,
            max_conns: 1_024,
            conns_per_source: 32,
            api_max_conns: 256,
            api_conns_per_source: 16,
            auth_failures_per_min: 20,
        }
    }
}

impl Limits {
    /// The names `limit set` accepts.
    pub const SETTABLE: &'static [&'static str] = &[
        "retention_days",
        "ack_hours",
        "max_interactions",
        "max_per_id",
        "max_interaction_bytes",
        "max_ids_per_day",
        "max_db_bytes",
        "per_source_per_min",
        "id_max_age_days",
    ];

    /// Sets one limit by name; refuses an unknown name or a value that makes no sense.
    pub fn set(&mut self, name: &str, value: u64) -> Result<(), String> {
        let bad = |what: &str| Err(format!("{name}: {what}"));
        let small = u32::try_from(value).ok();
        match name {
            "retention_days" if (1..=3650).contains(&value) => self.retention_ms = value as i64 * DAY_MS,
            "ack_hours" if (0..=24 * 365).contains(&value) => self.ack_keep_ms = value as i64 * 3_600_000,
            "max_interactions" if small.is_some_and(|v| v >= 1) => self.max_interactions = value as u32,
            "max_per_id" if small.is_some_and(|v| v >= 1) => self.max_per_id = value as u32,
            "max_interaction_bytes" if (1..=pm_oast::http_reader::MAX_INTERACTION as u64).contains(&value) => {
                self.max_interaction_bytes = value as usize
            }
            "max_ids_per_day" if small.is_some_and(|v| v >= 1) => self.max_ids_per_day = value as u32,
            "max_db_bytes" if value >= 1 => self.max_db_bytes = value,
            "per_source_per_min" if small.is_some_and(|v| v >= 1) => self.per_source_per_min = value as u32,
            "id_max_age_days" if (1..=3650).contains(&value) => self.window.max_age_days = value as u16,
            _ if Limits::SETTABLE.contains(&name) => return bad("out of range"),
            _ => return Err(format!("unknown limit {name:?}; known: {}", Limits::SETTABLE.join(", "))),
        }
        Ok(())
    }
}

const MAX_TRACKED: usize = 65_536;

/// Per source address and project: at most `per_min` stored interactions in a minute. Bounded: at most
/// [`MAX_TRACKED`] entries; when full, the entries of earlier minutes go, and if it is still full new sources are
/// refused until the minute ends (a flood of distinct sources costs answers, not memory).
#[derive(Debug, Default)]
pub struct SourceLimits {
    map: HashMap<(u16, IpAddr), (i64, u32)>,
    /// The minute of the last sweep (a full table is swept at most once a minute, so a flood of new sources cannot
    /// make every arrival cost a scan).
    swept: i64,
}

impl SourceLimits {
    pub fn allow(&mut self, project: u16, ip: IpAddr, now_ms: i64, per_min: u32) -> bool {
        let minute = now_ms.div_euclid(60_000);
        if !self.map.contains_key(&(project, ip)) && self.map.len() >= MAX_TRACKED {
            if self.swept != minute {
                self.swept = minute;
                self.map.retain(|_, (m, _)| *m == minute);
            }
            if self.map.len() >= MAX_TRACKED {
                return false;
            }
        }
        let e = self.map.entry((project, ip)).or_insert((minute, 0));
        if e.0 != minute {
            *e = (minute, 0);
        }
        if e.1 >= per_min {
            return false;
        }
        e.1 += 1;
        true
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Failed API authentications per source per minute. Bounded like [`SourceLimits`].
#[derive(Debug, Default)]
pub struct AuthThrottle {
    map: HashMap<IpAddr, (i64, u32)>,
    swept: i64,
}

impl AuthThrottle {
    /// Counts one failure; true when the source is over its limit (its failures now get 429).
    pub fn failed(&mut self, ip: IpAddr, now_ms: i64, per_min: u32) -> bool {
        let minute = now_ms.div_euclid(60_000);
        if !self.map.contains_key(&ip) && self.map.len() >= 4_096 {
            if self.swept != minute {
                self.swept = minute;
                self.map.retain(|_, (m, _)| *m == minute);
            }
            if self.map.len() >= 4_096 {
                return true;
            }
        }
        let e = self.map.entry(ip).or_insert((minute, 0));
        if e.0 != minute {
            *e = (minute, 0);
        }
        e.1 = e.1.saturating_add(1);
        e.1 > per_min
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

/// Connection caps: in all and per source address. The listener stops accepting work above them (the connection is
/// closed at once), it never queues.
#[derive(Debug)]
pub struct ConnLimits {
    total: usize,
    per_source: usize,
    state: Mutex<(usize, HashMap<IpAddr, usize>)>,
}

/// Held while a connection is served; dropping it gives the place back.
#[derive(Debug)]
pub struct ConnGuard {
    limits: Arc<ConnLimits>,
    ip: IpAddr,
}

impl ConnLimits {
    pub fn new(total: usize, per_source: usize) -> Arc<ConnLimits> {
        Arc::new(ConnLimits { total, per_source, state: Mutex::new((0, HashMap::new())) })
    }

    pub fn enter(self: &Arc<Self>, ip: IpAddr) -> Option<ConnGuard> {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if s.0 >= self.total || s.1.get(&ip).copied().unwrap_or(0) >= self.per_source {
            return None;
        }
        s.0 += 1;
        *s.1.entry(ip).or_insert(0) += 1;
        Some(ConnGuard { limits: self.clone(), ip })
    }

    pub fn open(&self) -> usize {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).0
    }
}

impl Drop for ConnGuard {
    fn drop(&mut self) {
        let mut s = self.limits.state.lock().unwrap_or_else(|e| e.into_inner());
        s.0 = s.0.saturating_sub(1);
        if let Some(n) = s.1.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                s.1.remove(&self.ip);
            }
        }
    }
}

macro_rules! counters {
    ($($name:ident),* $(,)?) => {
        /// What the server counts and does not store. Since start; the server saves a snapshot to `oast.db` for
        /// `status`.
        #[derive(Debug, Default)]
        pub struct Counters { $(pub $name: AtomicU64),* }

        /// A copy of [`Counters`] at one moment.
        #[derive(Debug, Clone, Default, Serialize, PartialEq, Eq)]
        pub struct CounterSnapshot { $(pub $name: u64),* }

        impl Counters {
            pub fn snapshot(&self) -> CounterSnapshot {
                CounterSnapshot { $($name: self.$name.load(Ordering::Relaxed)),* }
            }
        }

        impl CounterSnapshot {
            /// `(name, value)` pairs, for the console and the stored snapshot.
            pub fn pairs(&self) -> Vec<(&'static str, u64)> {
                vec![$((stringify!($name), self.$name)),*]
            }
        }
    };
}

counters!(
    stored,
    folded,
    invalid,
    dropped_suspended,
    dropped_source_limit,
    dropped_queue_full,
    dropped_id_cap,
    dropped_project_cap,
    dropped_ids_per_day,
    dropped_storage_full,
    dns_queries,
    dns_rrl_dropped,
    http_requests,
    conns_refused,
    api_requests,
    api_auth_failures,
);

impl Counters {
    pub fn add(&self, c: &AtomicU64) {
        c.fetch_add(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(n: u8) -> IpAddr {
        IpAddr::from([10, 0, 0, n])
    }

    #[test]
    fn a_source_gets_its_share_per_minute() {
        let mut s = SourceLimits::default();
        let t = 1_000_000_000_000;
        for _ in 0..20 {
            assert!(s.allow(1, ip(1), t, 20));
        }
        assert!(!s.allow(1, ip(1), t + 10, 20));
        assert!(s.allow(1, ip(2), t, 20), "another source");
        assert!(s.allow(2, ip(1), t, 20), "another project");
        assert!(s.allow(1, ip(1), t + 60_000, 20), "next minute");
    }

    #[test]
    fn the_source_table_is_bounded() {
        let mut s = SourceLimits::default();
        let t = 5_000_000_000;
        let mut refused = 0;
        for i in 0..(MAX_TRACKED as u32 + 500) {
            if !s.allow(1, IpAddr::from(i.to_be_bytes()), t, 20) {
                refused += 1;
            }
        }
        assert_eq!(s.len(), MAX_TRACKED);
        assert_eq!(refused, 500);
        assert!(s.allow(1, IpAddr::from([9, 9, 9, 9]), t + 60_000, 20), "a later minute makes room");
        assert!(s.len() <= MAX_TRACKED);
    }

    #[test]
    fn connection_places_are_given_back() {
        let l = ConnLimits::new(3, 2);
        let a = l.enter(ip(1)).unwrap();
        let _b = l.enter(ip(1)).unwrap();
        assert!(l.enter(ip(1)).is_none(), "two per source");
        let _c = l.enter(ip(2)).unwrap();
        assert!(l.enter(ip(3)).is_none(), "three in all");
        drop(a);
        assert_eq!(l.open(), 2);
        assert!(l.enter(ip(3)).is_some());
    }

    #[test]
    fn limits_are_set_by_name_and_checked() {
        let mut l = Limits::default();
        l.set("retention_days", 3).unwrap();
        assert_eq!(l.retention_ms, 3 * DAY_MS);
        assert!(l.set("retention_days", 0).is_err());
        assert!(l.set("max_per_id", u64::MAX).is_err());
        assert!(l.set("no_such", 1).is_err());
        assert!(l.set("max_interaction_bytes", 1 << 20).is_err());
    }

    #[test]
    fn the_auth_throttle_trips_and_is_bounded() {
        let mut t = AuthThrottle::default();
        let now = 60_000;
        for _ in 0..3 {
            assert!(!t.failed(ip(1), now, 3));
        }
        assert!(t.failed(ip(1), now, 3));
        assert!(!t.failed(ip(2), now, 3));
    }
}
