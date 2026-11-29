//! The egress floor (ADR-0023, threat model F-23): where a server's senders may never connect, whatever a project's
//! rules of engagement say.
//!
//! A project owner controls the ROE, the ROE controls where the server's `Sender` may connect, and the `Sender` runs
//! inside the server's network. The floor is a second list, set by whoever runs the server ([`Policy::set_floor`]),
//! that is checked next to the ROE and that no ROE can lift. `pm-policy` takes it as plain input and knows nothing
//! about servers: single-user mode never sets one, so [`Floor::off`] (the default) refuses nothing.
//!
//! What it denies, always on the **resolved** address (see [`Floor::check_addrs`]):
//!
//! * loopback (`127.0.0.0/8`, `::1`), the unspecified and "this network" addresses (`0.0.0.0/8`, `::`);
//! * link-local (`169.254.0.0/16`, `fe80::/10`), which holds the cloud metadata service (`169.254.169.254`), and the
//!   other metadata addresses: `fd00:ec2::254` (AWS, IPv6), `100.100.100.200` (Alibaba Cloud) and `168.63.129.16`
//!   (Azure's wire server);
//! * multicast, reserved and broadcast (`224.0.0.0/4`, `240.0.0.0/4`, `ff00::/8`), site-local (`fec0::/10`) and the
//!   dead tunnel prefixes whose address hides an IPv4 one (Teredo `2001::/32`, local-use NAT64 `64:ff9b:1::/48`);
//! * the server's own addresses (listen addresses, the public origin's resolution, interface addresses) and whatever
//!   the administrator lists.
//!
//! RFC 1918 and unique-local ranges stay **allowed**: internal engagements are the product. An administrator who
//! wants the management network refused lists it.
//!
//! Every form of an address that embeds an IPv4 one is checked as that IPv4 address as well (see [`candidates`]):
//! `::ffff:127.0.0.1`, NAT64 `64:ff9b::7f00:1`, 6to4 `2002:7f00:1::`, the deprecated `::127.0.0.1` and ISATAP.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use ipnet::IpNet;
use serde::{Deserialize, Serialize};

/// The networks every floor denies (see the module docs).
const BUILT_IN: &[&str] = &[
    "0.0.0.0/8",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "100.100.100.200/32",
    "168.63.129.16/32",
    "::/128",
    "::1/128",
    "fe80::/10",
    "fec0::/10",
    "ff00::/8",
    "fd00:ec2::254/128",
    "2001::/32",
    "64:ff9b:1::/48",
];

/// Host names refused before any lookup (they would resolve into the list above anyway; refusing the name gives a
/// clearer error and holds when a hostname override pins the name elsewhere). A leading dot matches the subdomains.
const BUILT_IN_HOSTS: &[&str] = &[
    "localhost",
    ".localhost",
    "metadata.google.internal",
    "metadata.goog",
    "metadata",
    "instance-data",
    "instance-data.ec2.internal",
];

/// What a server's administrator sets (the server settings `egress.*`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct FloorConfig {
    /// Extra networks to refuse, as CIDRs or single addresses (`10.99.0.0/16`, `192.168.1.5`). Added to the built-in
    /// list; nothing here can remove from it.
    pub deny: Vec<String>,
    /// Upstream proxy hosts a project may name. Empty (the default) means no project can use an upstream proxy.
    pub upstream_allow: Vec<String>,
    /// Let an integration's "allow private destinations" setting take effect (an office Jira). Loopback, link-local
    /// and the rest of the floor are refused even then. Off by default.
    pub integrations_allow_private: bool,
}

impl FloorConfig {
    /// Checks every entry parses; returns the first problem.
    pub fn validate(&self) -> Result<(), String> {
        parse_nets(&self.deny)?;
        for h in &self.upstream_allow {
            normalise_host(h)?;
        }
        Ok(())
    }

    /// The entries as written, canonicalised (lowercase hosts, networks in CIDR form), without repeats.
    pub fn normalized(&self) -> Result<Self, String> {
        let mut deny: Vec<String> = parse_nets(&self.deny)?.iter().map(ToString::to_string).collect();
        deny.sort();
        deny.dedup();
        let mut upstream_allow =
            self.upstream_allow.iter().map(|h| normalise_host(h)).collect::<Result<Vec<_>, _>>()?;
        upstream_allow.sort();
        upstream_allow.dedup();
        Ok(Self { deny, upstream_allow, integrations_allow_private: self.integrations_allow_private })
    }
}

fn parse_nets(entries: &[String]) -> Result<Vec<IpNet>, String> {
    entries
        .iter()
        .map(|e| {
            let e = e.trim();
            e.parse::<IpNet>()
                .or_else(|_| e.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| format!("{e:?} is not an address or a network (write 10.99.0.0/16 or 192.168.1.5)"))
        })
        .collect()
}

fn normalise_host(h: &str) -> Result<String, String> {
    let h = h.trim().trim_end_matches('.').to_ascii_lowercase();
    if h.is_empty() || h.contains(['/', ' ', '@', '?', '#']) || h.contains("://") {
        return Err(format!("{h:?} is not a host name or address"));
    }
    Ok(h.trim_start_matches('[').trim_end_matches(']').to_string())
}

/// The floor in force. [`Floor::off`] refuses nothing.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Floor {
    active: bool,
    deny: Vec<IpNet>,
    own: Vec<IpAddr>,
    /// Addresses the server's operator exempted (loopback and the server's own addresses only).
    exceptions: Vec<IpNet>,
    upstream_allow: Vec<String>,
    integrations_allow_private: bool,
}

impl Floor {
    /// No floor (single-user mode): nothing is refused by it.
    pub fn off() -> Self {
        Self::default()
    }

    /// The floor of a server: the built-in networks, the admin's `config`, and the server's `own` addresses.
    pub fn hosted(config: &FloorConfig, own: impl IntoIterator<Item = IpAddr>) -> Result<Self, String> {
        let mut deny: Vec<IpNet> = BUILT_IN.iter().filter_map(|n| n.parse().ok()).collect();
        deny.extend(parse_nets(&config.deny)?);
        let upstream_allow = config.upstream_allow.iter().map(|h| normalise_host(h)).collect::<Result<_, _>>()?;
        let mut own: Vec<IpAddr> = own.into_iter().filter(|ip| !ip.is_unspecified()).collect();
        own.sort();
        own.dedup();
        Ok(Self {
            active: true,
            deny,
            own,
            exceptions: Vec::new(),
            upstream_allow,
            integrations_allow_private: config.integrations_allow_private,
        })
    }

    /// Exempts addresses from the floor: for an operator who runs something the server must reach on the machine
    /// itself (an identity provider on loopback). Only loopback and the server's own addresses can be exempted;
    /// link-local and metadata, unspecified, multicast, reserved and tunnel ranges and the admin's own `deny` entries
    /// stay refused whatever is listed. Command line only: no setting of the API reaches this.
    pub fn with_exceptions(mut self, exceptions: &[String]) -> Result<Self, String> {
        self.exceptions = parse_nets(exceptions)?;
        Ok(self)
    }

    /// A floor of exactly these networks (no built-in list), for tests and embedders.
    pub fn with_networks(deny: Vec<IpNet>) -> Self {
        Self { active: true, deny, ..Self::default() }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    /// Whether an integration's "allow private" flag counts (it never does without a floor to bound it: then the
    /// integration's own guard decides, as in single-user mode).
    pub fn integrations_allow_private(&self) -> bool {
        !self.active || self.integrations_allow_private
    }

    /// The networks refused, built-in and the admin's, as text.
    pub fn networks(&self) -> Vec<String> {
        self.deny.iter().map(ToString::to_string).collect()
    }

    /// The server's own addresses the floor refuses.
    pub fn own_addresses(&self) -> &[IpAddr] {
        &self.own
    }

    /// Why `ip` is refused, if it is.
    pub fn denied(&self, ip: IpAddr) -> Option<String> {
        if !self.active {
            return None;
        }
        for c in candidates(ip) {
            let excepted = self.exceptions.iter().any(|e| e.contains(&c));
            if let Some(own) = self.own.iter().find(|o| **o == c || o.to_canonical() == c) {
                if excepted {
                    continue;
                }
                return Some(format!("{own} is this server's own address"));
            }
            if let Some(net) = self.deny.iter().find(|n| n.contains(&c)) {
                if excepted && (c.is_loopback() && BUILT_IN.contains(&net.to_string().as_str())) {
                    continue;
                }
                return Some(format!("in the egress floor ({net})"));
            }
        }
        None
    }

    /// Checks addresses a host name resolved to (or a literal address), right before connecting.
    pub fn check_addrs(&self, addrs: &[IpAddr]) -> Result<(), String> {
        for &ip in addrs {
            if let Some(why) = self.denied(ip) {
                return Err(format!("the egress floor refuses {ip}: {why}"));
            }
        }
        Ok(())
    }

    /// Refuses names that are known to mean the machine itself or a metadata service (before any lookup).
    pub fn check_host(&self, host: &str) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        let hit = BUILT_IN_HOSTS.iter().any(|b| match b.strip_prefix('.') {
            Some(suffix) => h.ends_with(*b) && h.len() > suffix.len(),
            None => h == *b,
        });
        if hit {
            return Err(format!("the egress floor refuses {host}: a name for this machine or a metadata service"));
        }
        if let Ok(ip) = h.trim_start_matches('[').trim_end_matches(']').parse::<IpAddr>() {
            self.check_addrs(&[ip])?;
        }
        Ok(())
    }

    /// Whether a project may use `host` as an upstream proxy: only the hosts the administrator listed.
    pub fn check_upstream(&self, host: &str) -> Result<(), String> {
        if !self.active {
            return Ok(());
        }
        let h = host.trim().trim_end_matches('.').to_ascii_lowercase();
        if self.upstream_allow.contains(&h) {
            Ok(())
        } else {
            Err(format!(
                "the egress floor refuses the upstream proxy {host}: this server's administrator has not allowed it \
                 (egress.upstream_allow)"
            ))
        }
    }
}

/// Every address `ip` has to be checked as: itself, the IPv4 address it maps to (`::ffff:a.b.c.d`), and the IPv4
/// address embedded by NAT64 (`64:ff9b::/96`), 6to4 (`2002::/16`), the deprecated IPv4-compatible form (`::a.b.c.d`)
/// and ISATAP (`…:0:5efe:a.b.c.d`).
pub fn candidates(ip: IpAddr) -> Vec<IpAddr> {
    let mut out = vec![ip];
    let canonical = ip.to_canonical();
    if canonical != ip {
        out.push(canonical);
    }
    if let IpAddr::V6(v6) = canonical {
        let s = v6.segments();
        let v4 = |hi: u16, lo: u16| IpAddr::V4(Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8));
        // NAT64, well-known prefix.
        if s[..6] == [0x64, 0xff9b, 0, 0, 0, 0] {
            out.push(v4(s[6], s[7]));
        }
        // 6to4.
        if s[0] == 0x2002 {
            out.push(v4(s[1], s[2]));
        }
        // IPv4-compatible (::a.b.c.d), apart from :: and ::1 which are checked as themselves.
        if s[..6] == [0; 6] && (s[6] != 0 || s[7] > 1) {
            out.push(v4(s[6], s[7]));
        }
        // ISATAP: 64-bit prefix, then 0000:5efe or 0200:5efe, then the IPv4 address.
        if (s[4] == 0 || s[4] == 0x0200) && s[5] == 0x5efe {
            out.push(v4(s[6], s[7]));
        }
    }
    out
}

/// The IPv6 form of an IPv4 address inside the NAT64 prefix (for tests).
pub fn nat64(v4: Ipv4Addr) -> Ipv6Addr {
    let o = v4.octets();
    Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, u16::from_be_bytes([o[0], o[1]]), u16::from_be_bytes([o[2], o[3]]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn floor() -> Floor {
        Floor::hosted(&FloorConfig::default(), ["10.1.2.3".parse().unwrap(), "2001:db8::5".parse().unwrap()]).unwrap()
    }

    fn denied(f: &Floor, ip: &str) -> bool {
        f.denied(ip.parse().unwrap()).is_some()
    }

    #[test]
    fn off_refuses_nothing() {
        let f = Floor::off();
        assert!(f.check_addrs(&["127.0.0.1".parse().unwrap(), "169.254.169.254".parse().unwrap()]).is_ok());
        assert!(f.check_host("localhost").is_ok());
        assert!(f.check_upstream("anything").is_ok());
        assert!(f.integrations_allow_private());
    }

    #[test]
    fn the_listed_addresses_and_their_encodings_are_denied() {
        let f = floor();
        for ip in [
            "127.0.0.1",
            "127.255.255.254",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:7f00:1",
            "169.254.169.254",
            "::ffff:169.254.169.254",
            "fd00:ec2::254",
            "100.100.100.200",
            "168.63.129.16",
            "0.0.0.0",
            "0.1.2.3",
            "::",
            "fe80::1",
            "fe80::a00:27ff:fe00:1",
            "224.0.0.1",
            "ff02::1",
            "255.255.255.255",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
            "2002:a9fe:a9fe::1",
            "::127.0.0.1",
            "::a9fe:a9fe",
            "fe80::5efe:127.0.0.1",
            "::200:5efe:7f00:1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "64:ff9b:1::1",
            "10.1.2.3",
            "::ffff:10.1.2.3",
            "64:ff9b::a01:203",
            "2001:db8::5",
        ] {
            assert!(denied(&f, ip), "{ip} must be refused");
        }
    }

    #[test]
    fn public_and_private_ranges_stay_allowed() {
        let f = floor();
        for ip in [
            "93.184.216.34",
            "8.8.8.8",
            "10.0.0.5",
            "172.16.4.4",
            "172.31.255.1",
            "192.168.1.10",
            "100.64.0.1",
            "fc00::1",
            "fd12:3456::1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "::ffff:192.168.1.1",
            "64:ff9b::5db8:d822",
            "2002:5db8:d822::1",
        ] {
            assert!(!denied(&f, ip), "{ip} must be allowed");
        }
    }

    #[test]
    fn the_admin_adds_networks_and_cannot_remove() {
        let cfg = FloorConfig { deny: vec!["10.99.0.0/16".into(), "192.168.1.5".into()], ..Default::default() };
        let f = Floor::hosted(&cfg, []).unwrap();
        assert!(denied(&f, "10.99.4.4"));
        assert!(denied(&f, "192.168.1.5"));
        assert!(!denied(&f, "192.168.1.6"));
        assert!(denied(&f, "127.0.0.1"));
        assert!(Floor::hosted(&FloorConfig { deny: vec!["nope".into()], ..Default::default() }, []).is_err());
    }

    #[test]
    fn host_names_for_this_machine_are_refused_before_lookup() {
        let f = floor();
        for h in [
            "localhost",
            "LOCALHOST.",
            "app.localhost",
            "metadata.google.internal",
            "metadata",
            "instance-data",
            "127.0.0.1",
            "[::1]",
            "::ffff:127.0.0.1",
        ] {
            assert!(f.check_host(h).is_err(), "{h}");
        }
        for h in ["example.com", "localhost.example.com", "notlocalhost", "10.0.0.5", "intranet.corp"] {
            assert!(f.check_host(h).is_ok(), "{h}");
        }
    }

    #[test]
    fn upstream_proxies_need_the_admin() {
        let none = floor();
        assert!(none.check_upstream("proxy.corp").is_err());
        let cfg = FloorConfig { upstream_allow: vec!["Proxy.Corp.".into()], ..Default::default() };
        let f = Floor::hosted(&cfg, []).unwrap();
        assert!(f.check_upstream("proxy.corp").is_ok());
        assert!(f.check_upstream("other.corp").is_err());
    }

    #[test]
    fn exceptions_cover_loopback_and_own_addresses_only() {
        let cfg = FloorConfig { deny: vec!["10.99.0.0/16".into()], ..Default::default() };
        let all = ["127.0.0.1/32", "169.254.169.254", "10.99.0.1", "10.1.2.3", "0.0.0.0/0"].map(String::from);
        let f = Floor::hosted(&cfg, ["10.1.2.3".parse().unwrap()]).unwrap().with_exceptions(&all).unwrap();
        assert!(!denied(&f, "127.0.0.1") && !denied(&f, "::ffff:127.0.0.1"), "loopback exempted");
        assert!(!denied(&f, "10.1.2.3"), "the server's own address exempted");
        assert!(!denied(&f, "127.0.0.2"), "0.0.0.0/0 covers all loopback");
        assert!(denied(&f, "169.254.169.254"), "metadata is never exempt");
        assert!(denied(&f, "10.99.0.1"), "the admin's own entries are never exempt");
        assert!(denied(&f, "224.0.0.1") && denied(&f, "fe80::1"));
        let one = Floor::hosted(&FloorConfig::default(), []).unwrap().with_exceptions(&["127.0.0.1".into()]).unwrap();
        assert!(!denied(&one, "127.0.0.1") && denied(&one, "127.0.0.2") && denied(&one, "::1"));
    }

    #[test]
    fn config_is_normalised() {
        let cfg = FloorConfig {
            deny: vec!["10.0.0.5".into(), "10.0.0.5/32".into()],
            upstream_allow: vec!["B.example".into(), "b.example".into()],
            integrations_allow_private: true,
        };
        let n = cfg.normalized().unwrap();
        assert_eq!(n.deny, vec!["10.0.0.5/32"]);
        assert_eq!(n.upstream_allow, vec!["b.example"]);
        assert!(FloorConfig { upstream_allow: vec!["http://x".into()], ..Default::default() }.validate().is_err());
    }
}
