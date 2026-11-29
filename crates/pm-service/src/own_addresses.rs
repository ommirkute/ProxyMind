//! The server's own addresses, for the egress floor (ADR-0023): a project must not be able to point the server's
//! senders at the server itself, on loopback or on an address another machine reaches it by.

use std::net::{IpAddr, SocketAddr};

/// What the server listens on, the addresses of its interfaces where the system says them cheaply (Linux: `/proc/net`;
/// elsewhere the source addresses of the default routes), and what `names` (the public origin's host, the machine's
/// host name) resolve to. A snapshot: a server that gets a new address later needs its administrator to save the
/// egress settings again (which recomputes it) or to list the address in `egress.deny`.
pub async fn own_addresses(listen: &[SocketAddr], names: &[String]) -> Vec<IpAddr> {
    let mut out: Vec<IpAddr> = listen.iter().map(SocketAddr::ip).collect();
    out.extend(interface_addresses());
    for name in names {
        let name = name.trim().trim_matches(['[', ']']);
        if name.is_empty() {
            continue;
        }
        if let Ok(ip) = name.parse::<IpAddr>() {
            out.push(ip);
            continue;
        }
        let lookup = tokio::net::lookup_host((name, 0));
        if let Ok(Ok(found)) = tokio::time::timeout(std::time::Duration::from_secs(3), lookup).await {
            out.extend(found.map(|a| a.ip()));
        }
    }
    out.retain(|ip| !ip.is_unspecified());
    out.sort();
    out.dedup();
    out
}

/// The machine's host name, when the system gives one without a library call.
pub fn host_name() -> Option<String> {
    let from_file = std::fs::read_to_string("/etc/hostname").ok().map(|s| s.trim().to_string());
    from_file.filter(|h| !h.is_empty()).or_else(|| std::env::var("HOSTNAME").ok().filter(|h| !h.is_empty()))
}

/// Addresses of this machine's interfaces, as far as they can be known without a platform library.
fn interface_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    // The source address the system would use towards a public address, for each family (no packet is sent).
    for (bind, target) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        if let Ok(s) = std::net::UdpSocket::bind(bind)
            && s.connect(target).is_ok()
            && let Ok(a) = s.local_addr()
        {
            out.push(a.ip());
        }
    }
    #[cfg(target_os = "linux")]
    {
        if let Ok(text) = std::fs::read_to_string("/proc/net/fib_trie") {
            out.extend(parse_fib_trie(&text));
        }
        if let Ok(text) = std::fs::read_to_string("/proc/net/if_inet6") {
            out.extend(parse_if_inet6(&text));
        }
    }
    out
}

/// The local IPv4 addresses in `/proc/net/fib_trie`: each `|-- a.b.c.d` line followed by `/32 host LOCAL`.
#[cfg(any(target_os = "linux", test))]
fn parse_fib_trie(text: &str) -> Vec<IpAddr> {
    let mut last: Option<IpAddr> = None;
    let mut out = Vec::new();
    for line in text.lines() {
        let t = line.trim();
        if let Some(addr) = t.strip_prefix("|--") {
            last = addr.trim().parse().ok();
        } else if t.starts_with("/32 host LOCAL")
            && let Some(a) = last.take()
        {
            out.push(a);
        }
    }
    out
}

/// The addresses in `/proc/net/if_inet6`: 32 hex digits first on each line.
#[cfg(any(target_os = "linux", test))]
fn parse_if_inet6(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let hex = l.split_whitespace().next()?;
            let bits = u128::from_str_radix(hex, 16).ok().filter(|_| hex.len() == 32)?;
            Some(IpAddr::V6(std::net::Ipv6Addr::from(bits)))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_addresses_are_read_from_proc_text() {
        let trie = "Main:\n  +-- 0.0.0.0/0 3 0 5\n     |-- 0.0.0.0\n        /0 universe UNICAST\n     +-- 10.0.0.0/24 2 0 2\n        |-- 10.0.0.0\n           /32 link BROADCAST\n        |-- 10.0.0.5\n           /32 host LOCAL\n";
        assert_eq!(parse_fib_trie(trie), vec!["10.0.0.5".parse::<IpAddr>().unwrap()]);
        let v6 = "fe80000000000000021122fffe334455 02 40 20 80 eth0\n00000000000000000000000000000001 01 80 10 80 lo\n";
        assert_eq!(
            parse_if_inet6(v6),
            vec!["fe80::211:22ff:fe33:4455".parse::<IpAddr>().unwrap(), "::1".parse::<IpAddr>().unwrap()]
        );
    }

    #[tokio::test]
    async fn own_addresses_include_listen_literals_and_skip_unspecified() {
        let listen: Vec<SocketAddr> = vec!["10.9.8.7:443".parse().unwrap(), "0.0.0.0:80".parse().unwrap()];
        let own = own_addresses(&listen, &["10.1.1.1".into()]).await;
        assert!(own.contains(&"10.9.8.7".parse::<IpAddr>().unwrap()));
        assert!(own.contains(&"10.1.1.1".parse::<IpAddr>().unwrap()));
        assert!(!own.iter().any(IpAddr::is_unspecified));
    }
}
