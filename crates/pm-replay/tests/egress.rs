//! The egress floor inside the connect path (ADR-0023, F-23): an `Egress` on the network is asked about the host name,
//! about every address a name resolved to (after a hostname override too) and about an upstream proxy and its
//! addresses, before any connection is made; the caller's own check cannot lift it, and with none (or an inactive
//! one) nothing changes.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use pm_replay::{Egress, Endpoint, HostOverride, NetConfig, Network, Sender, UpstreamRule};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// A floor of explicit addresses, with a switch and call counters.
struct Fixed {
    active: bool,
    denied: Vec<IpAddr>,
    denied_hosts: Vec<&'static str>,
    upstream_allowed: Vec<&'static str>,
    addr_checks: AtomicUsize,
}

impl Fixed {
    fn new(denied: &[&str]) -> Self {
        Self {
            active: true,
            denied: denied.iter().map(|s| s.parse().unwrap()).collect(),
            denied_hosts: vec![],
            upstream_allowed: vec![],
            addr_checks: AtomicUsize::new(0),
        }
    }
}

impl Egress for Fixed {
    fn active(&self) -> bool {
        self.active
    }

    fn check_host(&self, host: &str) -> Result<(), String> {
        if self.denied_hosts.contains(&host) { Err(format!("name {host} is refused")) } else { Ok(()) }
    }

    fn check_addrs(&self, addrs: &[IpAddr]) -> Result<(), String> {
        self.addr_checks.fetch_add(1, Ordering::SeqCst);
        match addrs.iter().find(|a| self.denied.contains(&a.to_canonical()) || self.denied.contains(a)) {
            Some(a) => Err(format!("address {a} is refused")),
            None => Ok(()),
        }
    }

    fn check_upstream(&self, host: &str) -> Result<(), String> {
        if self.upstream_allowed.contains(&host) { Ok(()) } else { Err(format!("proxy {host} is not allowed")) }
    }
}

/// A server that counts connections and answers `ok`.
async fn server() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            });
        }
    });
    (port, hits)
}

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

fn sender_with(egress: Fixed, cfg: NetConfig) -> (Sender, Arc<Fixed>) {
    let net = Network::new();
    net.set(cfg).unwrap();
    let egress = Arc::new(egress);
    net.egress_handle().set(Some(egress.clone()));
    (Sender::new(false).unwrap().with_network(net), egress)
}

async fn refused(s: &Sender, ep: &Endpoint) -> String {
    match s.send(ep, GET, "GET", None).await {
        Ok(r) => panic!("sent, status {}", r.head.status),
        Err(e) => {
            let m = format!("{e:#}");
            assert!(m.contains("refused before connecting"), "{m}");
            m
        }
    }
}

#[tokio::test]
async fn a_literal_address_in_the_floor_is_refused_and_nothing_connects() {
    let (port, hits) = server().await;
    let (s, _) = sender_with(Fixed::new(&["127.0.0.1"]), NetConfig::default());
    let m = refused(&s, &Endpoint::new("http", "127.0.0.1", port)).await;
    assert!(m.contains("127.0.0.1"), "{m}");
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the server never saw a connection");
}

#[tokio::test]
async fn a_name_is_resolved_once_and_every_address_is_checked() {
    let (port, hits) = server().await;
    // `localhost` resolves to 127.0.0.1 and usually ::1: one denied address among them refuses the name.
    let (s, e) = sender_with(Fixed::new(&["127.0.0.1", "::1"]), NetConfig::default());
    refused(&s, &Endpoint::new("http", "localhost", port)).await;
    assert_eq!(e.addr_checks.load(Ordering::SeqCst), 1, "one resolution, one check");
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_hostname_override_and_a_pinned_address_do_not_get_around_it() {
    let (port, hits) = server().await;
    let cfg = NetConfig {
        hosts: vec![HostOverride { host: "app.test".into(), address: "127.0.0.1".parse().unwrap() }],
        ..Default::default()
    };
    let (s, _) = sender_with(Fixed::new(&["127.0.0.1"]), cfg);
    refused(&s, &Endpoint::new("http", "app.test", port)).await;
    // Transparent mode pins the address the client was really going to.
    let pinned = Endpoint::new("http", "other.test", port).with_pin(Some("127.0.0.1".parse().unwrap()));
    refused(&s, &pinned).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn ipv4_mapped_addresses_are_checked_as_ipv4() {
    let (port, hits) = server().await;
    let (s, _) = sender_with(Fixed::new(&["127.0.0.1"]), NetConfig::default());
    refused(&s, &Endpoint::new("http", "::ffff:127.0.0.1", port)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn host_names_are_refused_before_any_lookup() {
    let (s, e) =
        sender_with(Fixed { denied_hosts: vec!["metadata.internal"], ..Fixed::new(&[]) }, NetConfig::default());
    let m = refused(&s, &Endpoint::new("http", "metadata.internal", 80)).await;
    assert!(m.contains("metadata.internal"), "{m}");
    assert_eq!(e.addr_checks.load(Ordering::SeqCst), 0, "no lookup was made");
}

#[tokio::test]
async fn the_callers_check_cannot_lift_it() {
    let (port, hits) = server().await;
    let (s, _) = sender_with(Fixed::new(&["127.0.0.1"]), NetConfig::default());
    let allow_all = |_: &[IpAddr]| Ok(());
    let r = s.send(&Endpoint::new("http", "127.0.0.1", port), GET, "GET", Some(&allow_all)).await;
    assert!(format!("{:#}", r.err().expect("refused")).contains("refused before connecting"));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
    // And the caller's own refusal still applies where the floor allows.
    let (s, _) = sender_with(Fixed::new(&[]), NetConfig::default());
    let deny_all = |_: &[IpAddr]| Err("no".to_string());
    assert!(s.send(&Endpoint::new("http", "127.0.0.1", port), GET, "GET", Some(&deny_all)).await.is_err());
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_upstream_proxy_must_be_allowed_and_its_address_is_checked_too() {
    let (target_port, target_hits) = server().await;
    let (proxy_port, proxy_hits) = server().await;
    let via = format!("http://127.0.0.1:{proxy_port}");
    let cfg = || NetConfig {
        upstream_rules: vec![UpstreamRule { via: via.clone(), ..Default::default() }],
        ..Default::default()
    };
    // Not on the allow-list.
    let (s, _) = sender_with(Fixed::new(&[]), cfg());
    let m = refused(&s, &Endpoint::new("http", "203.0.113.9", target_port)).await;
    assert!(m.contains("proxy 127.0.0.1 is not allowed"), "{m}");
    // Allowed by name, but the proxy sits at a refused address.
    let (s, _) = sender_with(Fixed { upstream_allowed: vec!["127.0.0.1"], ..Fixed::new(&["127.0.0.1"]) }, cfg());
    let m = refused(&s, &Endpoint::new("http", "203.0.113.9", target_port)).await;
    assert!(m.contains("127.0.0.1"), "{m}");
    // The target's own address is checked as well when it goes through a proxy.
    let (s, _) = sender_with(Fixed { upstream_allowed: vec!["127.0.0.1"], ..Fixed::new(&["203.0.113.9"]) }, cfg());
    let m = refused(&s, &Endpoint::new("http", "203.0.113.9", target_port)).await;
    assert!(m.contains("203.0.113.9"), "{m}");
    assert_eq!((target_hits.load(Ordering::SeqCst), proxy_hits.load(Ordering::SeqCst)), (0, 0));
}

#[tokio::test]
async fn allowed_addresses_connect_and_the_bytes_are_unchanged() {
    let (port, hits) = server().await;
    // A floor that refuses other things only: loopback is fine here.
    let (s, e) = sender_with(Fixed::new(&["169.254.169.254", "203.0.113.7"]), NetConfig::default());
    let r = s.send(&Endpoint::new("http", "127.0.0.1", port), GET, "GET", None).await.unwrap();
    assert_eq!(r.head.status, 200);
    assert!(r.raw.ends_with(b"\r\n\r\nok"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(e.addr_checks.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn an_inactive_floor_or_none_changes_nothing() {
    let (port, hits) = server().await;
    let (s, e) = sender_with(Fixed { active: false, ..Fixed::new(&["127.0.0.1"]) }, NetConfig::default());
    assert_eq!(s.send(&Endpoint::new("http", "127.0.0.1", port), GET, "GET", None).await.unwrap().head.status, 200);
    assert_eq!(e.addr_checks.load(Ordering::SeqCst), 0, "an inactive floor is not even asked");
    let plain = Sender::new(false).unwrap();
    assert_eq!(plain.send(&Endpoint::new("http", "127.0.0.1", port), GET, "GET", None).await.unwrap().head.status, 200);
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn tunnels_and_streams_are_held_to_it_too() {
    let (port, hits) = server().await;
    let (s, _) = sender_with(Fixed::new(&["127.0.0.1"]), NetConfig::default());
    for r in [
        s.connect_tunnel("127.0.0.1", port, None).await.err(),
        s.connect_stream(&Endpoint::new("tcp", "127.0.0.1", port), &[], None).await.err(),
        s.connect(&Endpoint::new("http", "127.0.0.1", port), None).await.err(),
    ] {
        assert!(format!("{:#}", r.expect("refused")).contains("refused before connecting"));
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_floor_attached_through_the_senders_own_network_holds_its_connections() {
    // A plain sender whose floor is attached afterwards through `sender.network()` (what a service does to the
    // senders it owns): the connect path must ask that same floor. It once read a separate handle, so the floor was
    // checked only at the policy gate, before a second DNS lookup at connect (a rebinding gap).
    let (port, hits) = server().await;
    let s = Sender::new(false).unwrap();
    s.network().egress_handle().set(Some(Arc::new(Fixed::new(&["127.0.0.1"]))));
    refused(&s, &Endpoint::new("http", "127.0.0.1", port)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_sender_given_only_the_handle_is_held_to_it() {
    let (port, hits) = server().await;
    let net = Network::new();
    net.egress_handle().set(Some(Arc::new(Fixed::new(&["127.0.0.1"]))));
    // Not the network's other settings: a separate sender sharing the floor (the assistant's).
    let s = Sender::new(false).unwrap().with_egress(net.egress_handle());
    refused(&s, &Endpoint::new("http", "127.0.0.1", port)).await;
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}
