//! An in-process harness: a real `pm-oastd` server on loopback ports (port 0), an administrator's `Store` on the same
//! directory (the console's authority), and plain clients for each protocol. DNS queries are built and read with
//! `pm_tools::dns`, the I/O-free resolver of the workspace. Nothing here needs root or leaves the machine.
#![allow(dead_code)]

use std::net::{Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use pm_oast::ids::{IdKey, generate};
use pm_oastd::store::Store;
use pm_oastd::{Clock, Config, DnsConfig, Enrollment, Limits, Server};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

pub const ZONE: &str = "oast.test";

/// A throwaway directory.
pub struct Dir(PathBuf);

impl Dir {
    pub fn new() -> Dir {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let p = std::env::temp_dir().join(format!(
            "pm-oastd-it-{}-{}",
            std::process::id(),
            N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let _ = std::fs::remove_dir_all(&p);
        Dir(p)
    }

    pub fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A project the harness made, with the secrets an enrolled client holds.
pub struct Proj {
    pub name: String,
    pub kid: u16,
    pub token: String,
    pub token_id: i64,
    pub key: IdKey,
}

pub struct Env {
    pub dir: Dir,
    pub admin: Store,
    pub server: Server,
    pub clock: Clock,
}

/// Limits for tests: the defaults, except that one loopback source may store plenty a minute and fail to
/// authenticate plenty of times (the tests that look at either set their own).
pub fn test_limits() -> Limits {
    Limits { per_source_per_min: 100_000, auth_failures_per_min: 1_000_000, ..Limits::default() }
}

impl Env {
    pub async fn start() -> Env {
        Env::start_with(test_limits()).await
    }

    pub async fn start_with(limits: Limits) -> Env {
        let dir = Dir::new();
        // A manual clock, a second into some minute: nothing that is counted per minute can be split by a boundary.
        let real = pm_core::now_ms();
        let clock = Clock::manual(real - real % 60_000 + 1_000);
        let mut cfg = Config::new(dir.path());
        cfg.api = "127.0.0.1:0".parse().unwrap();
        cfg.http = Some("127.0.0.1:0".parse().unwrap());
        cfg.dns = Some(DnsConfig {
            listen: "127.0.0.1:0".parse().unwrap(),
            zone: ZONE.into(),
            ns: vec![format!("ns1.{ZONE}")],
            v4: Some(Ipv4Addr::LOCALHOST),
            v6: None,
        });
        cfg.limits = Some(limits);
        cfg.clock = clock.clone();
        let server = Server::start(cfg).await.expect("the server starts");
        let admin = Store::open(dir.path()).unwrap();
        Env { dir, admin, server, clock }
    }

    pub fn now(&self) -> i64 {
        self.clock.now_ms()
    }

    /// Adds a project and a token (as the console does) and enrolls from the printed string, as a client would.
    pub async fn project(&mut self, name: &str) -> Proj {
        let now = self.now();
        let p = self.admin.project_add(name, now).unwrap();
        let t = self.admin.token_create(name, "test", None, now).unwrap();
        let text = self.admin.enrollment(&t, &format!("http://{}", self.server.api_addr), None).encode();
        let e = Enrollment::parse(&text).expect("the enrollment parses");
        self.server.refresh().await.unwrap();
        let key = IdKey::from_bytes(&e.id_key_bytes().expect("a key"));
        Proj { name: name.into(), kid: p.kid, token: e.token, token_id: t.id, key }
    }

    pub fn id(&self, p: &Proj) -> String {
        generate(&p.key, p.kid, self.now()).unwrap()
    }

    pub fn dns(&self) -> SocketAddr {
        self.server.dns_addr.unwrap()
    }

    pub fn http(&self) -> SocketAddr {
        self.server.http_addr.unwrap()
    }

    pub fn api(&self) -> SocketAddr {
        self.server.api_addr
    }

    /// Everything queued so far has been handled by the writer.
    pub async fn drain(&self) {
        self.server.drain().await.unwrap();
    }

    pub async fn get(&self, p: &Proj, path: &str) -> Resp {
        api_token(self.api(), "GET", path, &p.token, None).await
    }

    /// All interactions of the project, as the API shows them.
    pub async fn list(&self, p: &Proj) -> Vec<Value> {
        let r = self.get(p, "/v1/interactions?since=0&limit=500").await;
        assert_eq!(r.status, 200, "{}", r.body);
        r.json()["interactions"].as_array().unwrap().clone()
    }
}

// ---- clients --------------------------------------------------------------------------------------------------

const IO: Duration = Duration::from_secs(10);

#[derive(Debug, Clone)]
pub struct Resp {
    pub status: u16,
    pub head: String,
    pub body: String,
    pub raw: Vec<u8>,
}

impl Resp {
    pub fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }
}

fn parse_response(raw: Vec<u8>) -> Resp {
    let text = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Resp { status, head: head.to_string(), body: body.to_string(), raw }
}

/// Sends `bytes` to a TCP address and reads until the server closes.
pub async fn tcp_exchange(addr: SocketAddr, bytes: &[u8]) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let _ = s.write_all(bytes).await;
    let mut out = Vec::new();
    let _ = timeout(IO, s.read_to_end(&mut out)).await.expect("the server closes the connection");
    out
}

pub async fn http_raw(addr: SocketAddr, request: &str) -> Resp {
    parse_response(tcp_exchange(addr, request.as_bytes()).await)
}

pub async fn http_get(addr: SocketAddr, path: &str, host: &str) -> Resp {
    http_raw(addr, &format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")).await
}

pub async fn api(addr: SocketAddr, method: &str, path: &str, auth: Option<&str>, body: Option<&str>) -> Resp {
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: oast-api\r\n");
    if let Some(a) = auth {
        req.push_str(&format!("Authorization: {a}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    if let Some(b) = body {
        req.push_str(b);
    }
    http_raw(addr, &req).await
}

pub async fn api_token(addr: SocketAddr, method: &str, path: &str, token: &str, body: Option<&str>) -> Resp {
    api(addr, method, path, Some(&format!("Bearer {token}")), body).await
}

/// A DNS query over UDP; `None` when the server sends nothing (within a short wait).
pub async fn dns_udp(addr: SocketAddr, name: &str, qtype: u16) -> Option<pm_tools::dns::Answer> {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    sock.send_to(&pm_tools::dns::query(0x1234, name, qtype).unwrap(), addr).await.unwrap();
    let mut buf = [0u8; 2048];
    let (n, _) = timeout(Duration::from_millis(1500), sock.recv_from(&mut buf)).await.ok()?.ok()?;
    pm_tools::dns::parse(&buf[..n])
}

/// A DNS query over TCP (2-byte length framing).
pub async fn dns_tcp(addr: SocketAddr, name: &str, qtype: u16) -> Option<pm_tools::dns::Answer> {
    let q = pm_tools::dns::query(0x4321, name, qtype).unwrap();
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut framed = (q.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(&q);
    s.write_all(&framed).await.unwrap();
    let mut len = [0u8; 2];
    timeout(IO, s.read_exact(&mut len)).await.ok()?.ok()?;
    let mut body = vec![0u8; usize::from(u16::from_be_bytes(len))];
    timeout(IO, s.read_exact(&mut body)).await.ok()?.ok()?;
    pm_tools::dns::parse(&body)
}

pub const TYPE_A: u16 = 1;
pub const TYPE_TXT: u16 = 16;

/// Polls `f` until it is true, for at most ten seconds (never a fixed sleep as synchronisation).
pub async fn eventually<F, Fut>(what: &str, mut f: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..1000 {
        if f().await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("gave up waiting for: {what}");
}
