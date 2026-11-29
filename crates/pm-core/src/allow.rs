//! Which client addresses may connect to a listener (threat model F-4).
//!
//! [`AllowList`] is the pure part: a list of IP addresses and CIDR ranges (IPv4 and IPv6) and the question "is this
//! address in it?". [`ClientFilter`] is what a listener holds: a list that can be replaced while the listener runs,
//! a count of refused connections and a rate limit on the log line about them. Nothing here does I/O; the accept
//! loops (`pm-proxy`, `pm-api`) ask [`ClientFilter::admit`] before they read or write a byte.
//!
//! An empty list allows every client: whether that is acceptable is decided where the bind address is known
//! ([`AllowList::require_for_bind`]): loopback only, so a listener beyond loopback needs a non-empty list.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex;
use std::sync::RwLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

/// Most entries one list may hold.
pub const MAX_ENTRIES: usize = 64;

/// One address or range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Net {
    addr: IpAddr,
    prefix: u8,
}

impl Net {
    /// Parses `1.2.3.4`, `10.0.0.0/8`, `::1`, `fd00::/8` or a mapped form such as `::ffff:10.0.0.0/104`. A mapped
    /// IPv4 range is stored as the IPv4 range it means, so it matches a client however the socket reports it.
    pub fn parse(text: &str) -> Result<Net, String> {
        let text = text.trim();
        if text.is_empty() {
            return Err("an empty entry".into());
        }
        let (addr_text, prefix_text) = match text.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (text, None),
        };
        let addr: IpAddr =
            addr_text.trim().parse().map_err(|_| format!("{text:?} is not an IP address or a CIDR range"))?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix_text {
            None => max,
            Some(p) => {
                let p = p.trim();
                if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(format!("{text:?}: the prefix length must be a number"));
                }
                let n: u8 = p.parse().map_err(|_| format!("{text:?}: the prefix length must be 0 to {max}"))?;
                if n > max {
                    return Err(format!("{text:?}: the prefix length must be 0 to {max}"));
                }
                n
            }
        };
        let (addr, prefix) = match addr {
            // `::ffff:a.b.c.d/n` with n >= 96 means the IPv4 range a.b.c.d/(n-96).
            IpAddr::V6(v6) if prefix >= 96 && v6.to_ipv4_mapped().is_some() => {
                (IpAddr::V4(v6.to_ipv4_mapped().unwrap_or(Ipv4Addr::UNSPECIFIED)), prefix - 96)
            }
            other => (other, prefix),
        };
        Ok(Net { addr: mask(addr, prefix), prefix })
    }

    /// Whether `ip` is in this range. A mapped IPv4 address (`::ffff:a.b.c.d`) counts as the IPv4 address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        match (self.addr, ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => mask(ip, self.prefix) == self.addr,
            _ => false,
        }
    }

    /// The range covers every address of its family (`0.0.0.0/0`, `::/0`).
    pub fn is_any(&self) -> bool {
        self.prefix == 0
    }
}

fn mask(ip: IpAddr, prefix: u8) -> IpAddr {
    match ip {
        IpAddr::V4(v4) => {
            let bits = u32::from(v4);
            let m = if prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(prefix.min(32))) };
            IpAddr::V4(Ipv4Addr::from(bits & m))
        }
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let m = if prefix == 0 { 0 } else { u128::MAX << (128 - u32::from(prefix.min(128))) };
            IpAddr::V6(Ipv6Addr::from(bits & m))
        }
    }
}

/// A parsed list of addresses and ranges.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AllowList {
    nets: Vec<Net>,
}

impl AllowList {
    /// Parses entries (each an address or a CIDR range). Blank entries are skipped; more than [`MAX_ENTRIES`] or any
    /// bad one is an error that names it.
    pub fn parse<S: AsRef<str>>(entries: &[S]) -> Result<AllowList, String> {
        let mut nets = Vec::new();
        for e in entries.iter().map(AsRef::as_ref).filter(|e| !e.trim().is_empty()) {
            nets.push(Net::parse(e)?);
        }
        if nets.len() > MAX_ENTRIES {
            return Err(format!("at most {MAX_ENTRIES} allowed client entries"));
        }
        Ok(AllowList { nets })
    }

    pub fn is_empty(&self) -> bool {
        self.nets.is_empty()
    }

    /// Whether `ip` is in any entry.
    pub fn contains(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|n| n.contains(ip))
    }

    /// Some entry covers every address of its family: the list does not restrict anything for that family.
    pub fn allows_any_address(&self) -> bool {
        self.nets.iter().any(Net::is_any)
    }

    /// The rule for a bind address: loopback may have an empty list (every client is on this machine); anything
    /// else needs at least one entry, so that listening beyond this machine is always an explicit choice.
    pub fn require_for_bind(&self, bind: SocketAddr) -> Result<(), String> {
        if bind.ip().is_loopback() || !self.is_empty() {
            return Ok(());
        }
        Err(format!(
            "{bind} is reachable from other machines and has no allowed clients: list the addresses or ranges that \
             may connect (e.g. 192.168.1.0/24), or 0.0.0.0/0 and ::/0 to allow every client on purpose"
        ))
    }
}

/// What [`ClientFilter::admit`] decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admit {
    Allowed,
    /// Close the connection. `log`: the caller should log it now; the number is how many refusals happened since the
    /// last logged one (this one included).
    Refused {
        log: Option<u64>,
    },
}

/// How often a refusal is logged at most.
pub const LOG_EVERY: Duration = Duration::from_secs(10);

#[derive(Debug, Default)]
struct Shared {
    list: RwLock<AllowList>,
    refused: AtomicU64,
    log: Mutex<LogState>,
}

#[derive(Debug, Default)]
struct LogState {
    last: Option<Instant>,
    pending: u64,
}

/// What a listener asks at accept. Cheap to clone; clones share the list and the counters, so changing the list
/// of a running listener is one call.
#[derive(Debug, Clone, Default)]
pub struct ClientFilter {
    shared: Arc<Shared>,
}

impl ClientFilter {
    pub fn new(list: AllowList) -> Self {
        let f = Self::default();
        f.set(list);
        f
    }

    /// Replaces the list (the counters stay).
    pub fn set(&self, list: AllowList) {
        *self.shared.list.write().unwrap_or_else(|e| e.into_inner()) = list;
    }

    /// An empty list allows everyone; otherwise the client must be in it.
    pub fn admit(&self, client: IpAddr) -> Admit {
        self.admit_at(client, Instant::now())
    }

    /// [`ClientFilter::admit`] with the clock given (tests).
    pub fn admit_at(&self, client: IpAddr, now: Instant) -> Admit {
        {
            let list = self.shared.list.read().unwrap_or_else(|e| e.into_inner());
            if list.is_empty() || list.contains(client) {
                return Admit::Allowed;
            }
        }
        self.shared.refused.fetch_add(1, Ordering::Relaxed);
        let mut log = self.shared.log.lock().unwrap_or_else(|e| e.into_inner());
        log.pending += 1;
        if log.last.is_none_or(|t| now.saturating_duration_since(t) >= LOG_EVERY) {
            log.last = Some(now);
            let n = std::mem::take(&mut log.pending);
            return Admit::Refused { log: Some(n) };
        }
        Admit::Refused { log: None }
    }

    /// Connections refused so far.
    pub fn refused(&self) -> u64 {
        self.shared.refused.load(Ordering::Relaxed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn list(entries: &[&str]) -> AllowList {
        AllowList::parse(entries).unwrap()
    }

    #[test]
    fn ipv4_addresses_and_ranges() {
        let l = list(&["192.168.1.0/24", "10.1.2.3"]);
        assert!(l.contains(ip("192.168.1.77")));
        assert!(l.contains(ip("192.168.1.0")) && l.contains(ip("192.168.1.255")));
        assert!(!l.contains(ip("192.168.2.1")));
        assert!(l.contains(ip("10.1.2.3")) && !l.contains(ip("10.1.2.4")));
        // Host bits in the entry are ignored, as in any CIDR notation.
        assert!(list(&["192.168.1.77/24"]).contains(ip("192.168.1.1")));
        assert!(list(&["0.0.0.0/0"]).contains(ip("8.8.8.8")));
        assert!(list(&["8.8.8.8/32"]).contains(ip("8.8.8.8")));
        assert!(!list(&["1.2.3.4/31"]).contains(ip("1.2.3.6")) && list(&["1.2.3.4/31"]).contains(ip("1.2.3.5")));
        // A range of one family never matches the other.
        assert!(!l.contains(ip("::1")));
    }

    #[test]
    fn ipv6_addresses_and_ranges() {
        let l = list(&["fd00::/8", "::1", "2001:db8:1::/48"]);
        assert!(l.contains(ip("fd12:3456::1")) && l.contains(ip("::1")));
        assert!(l.contains(ip("2001:db8:1:ffff::9")) && !l.contains(ip("2001:db8:2::1")));
        assert!(!l.contains(ip("fe80::1")));
        assert!(list(&["::/0"]).contains(ip("2606:4700::1")));
        assert!(!l.contains(ip("10.0.0.1")));
    }

    #[test]
    fn mapped_ipv4_in_ipv6_is_the_ipv4_address() {
        // A dual-stack socket reports an IPv4 client as ::ffff:a.b.c.d.
        let l = list(&["192.168.1.0/24"]);
        assert!(l.contains(ip("::ffff:192.168.1.5")));
        assert!(!l.contains(ip("::ffff:192.168.2.5")));
        // An entry written in the mapped form means the IPv4 range, for either spelling of the client.
        let m = list(&["::ffff:10.0.0.0/104", "::ffff:172.16.0.9"]);
        assert!(m.contains(ip("10.9.9.9")) && m.contains(ip("::ffff:10.9.9.9")));
        assert!(m.contains(ip("172.16.0.9")) && !m.contains(ip("172.16.0.10")));
        assert!(!m.contains(ip("11.0.0.1")));
        // A mapped range shorter than /96 is a plain IPv6 range (it would cover non-IPv4 addresses).
        assert!(!list(&["::ffff:0.0.0.0/80"]).contains(ip("10.0.0.1")));
        // Loopback in both spellings.
        assert!(list(&["127.0.0.1"]).contains(ip("::ffff:127.0.0.1")));
    }

    #[test]
    fn bad_entries_are_refused_with_their_text() {
        for bad in [
            "",
            "   ",
            "localhost",
            "10.0.0.0/33",
            "::1/129",
            "10.0.0.0/",
            "10.0.0.0/x",
            "10.0.0.0/-1",
            "1.2.3",
            "fe80::1%eth0",
            "10.0.0.0/8/8",
        ] {
            let r = AllowList::parse(&[bad]);
            // Blank entries are skipped by the list, never by an entry.
            if bad.trim().is_empty() {
                assert_eq!(r.unwrap(), AllowList::default());
                assert!(Net::parse(bad).is_err());
            } else {
                let e = r.unwrap_err();
                assert!(e.contains(bad.trim()) || e.contains("prefix"), "{bad}: {e}");
            }
        }
        let many: Vec<String> = (0..=MAX_ENTRIES).map(|i| format!("10.0.{i}.0/24")).collect();
        assert!(AllowList::parse(&many).is_err());
        assert!(AllowList::parse(&many[..MAX_ENTRIES]).is_ok());
    }

    #[test]
    fn a_non_loopback_bind_needs_an_entry() {
        let any = list(&["0.0.0.0/0"]);
        assert!(any.allows_any_address() && !list(&["10.0.0.0/8"]).allows_any_address());
        assert!(list(&["::/0"]).allows_any_address());
        let empty = AllowList::default();
        let lan: SocketAddr = "0.0.0.0:8080".parse().unwrap();
        for bind in ["127.0.0.1:8080", "[::1]:8080"] {
            assert!(empty.require_for_bind(bind.parse().unwrap()).is_ok(), "{bind}");
        }
        for bind in ["0.0.0.0:8080", "192.168.1.5:8080", "[::]:8080", "[fd00::1]:8080"] {
            let e = empty.require_for_bind(bind.parse().unwrap()).unwrap_err();
            assert!(e.contains("no allowed clients"), "{e}");
        }
        assert!(list(&["192.168.1.0/24"]).require_for_bind(lan).is_ok());
        assert!(any.require_for_bind(lan).is_ok());
    }

    #[test]
    fn the_filter_refuses_counts_and_rate_limits_its_log() {
        let f = ClientFilter::new(list(&["10.0.0.0/8"]));
        let t0 = Instant::now();
        assert_eq!(f.admit_at(ip("10.1.1.1"), t0), Admit::Allowed);
        assert_eq!(f.admit_at(ip("8.8.8.8"), t0), Admit::Refused { log: Some(1) });
        assert_eq!(f.admit_at(ip("8.8.4.4"), t0 + Duration::from_secs(1)), Admit::Refused { log: None });
        assert_eq!(f.admit_at(ip("8.8.4.4"), t0 + Duration::from_secs(9)), Admit::Refused { log: None });
        assert_eq!(f.admit_at(ip("1.1.1.1"), t0 + Duration::from_secs(10)), Admit::Refused { log: Some(3) });
        assert_eq!(f.refused(), 4);
        // Allowed clients never count, and a clone sees the same list and counter.
        let g = f.clone();
        assert_eq!(g.admit_at(ip("10.2.2.2"), t0), Admit::Allowed);
        g.set(list(&["8.8.8.0/24"]));
        assert_eq!(f.admit_at(ip("8.8.8.8"), t0), Admit::Allowed);
        assert!(matches!(f.admit_at(ip("10.1.1.1"), t0 + Duration::from_secs(30)), Admit::Refused { .. }));
        assert_eq!(g.refused(), 5);
        // An empty list allows everyone (the bind rule is checked where the address is known).
        f.set(AllowList::default());
        assert_eq!(f.admit(ip("203.0.113.9")), Admit::Allowed);
    }
}
