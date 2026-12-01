//! The callback listeners: DNS over UDP and TCP, and HTTP (ADR-0024 section 4). They answer the same whatever the path
//! or Host and never serve API routes. Each callback is verified by the hub's key ring before anything is queued.
//!
//! Limits here: HTTP and DNS over TCP take 1,024 connections in all and 32 per source address (above that the
//! connection is closed at once, nothing queues); a connection reads for at most 30 seconds in all and waits at most
//! 10 seconds for the next bytes; DNS answers go through response rate limiting.

use std::future::Future;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pm_oast::dns_tcp::{self, TcpReader};
use pm_oast::dns_zone::Zone;
use pm_oast::http_reader::{Capture, HttpReader, Step};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout};

use crate::hub::{Callback, Hub};
use crate::limits::{ConnGuard, ConnLimits};

/// A connection may take this long in all to deliver its request.
pub const TOTAL_READ: Duration = Duration::from_secs(30);
/// The longest wait for the next bytes.
pub const IDLE_READ: Duration = Duration::from_secs(10);
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
const DRAIN_TIME: Duration = Duration::from_secs(2);
const DRAIN_BYTES: usize = 256 * 1024;

/// The same answer to every request: no reflection of input, fixed headers.
pub const HTTP_ANSWER: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: 2\r\nCache-Control: no-store\r\nX-Content-Type-Options: nosniff\r\nConnection: close\r\n\r\nok";

/// Accepts connections under `limits` and runs `handler` for each; above the caps a connection is closed at once.
/// Returns when `stop` changes.
pub(crate) async fn accept_loop<F, Fut>(
    listener: TcpListener,
    hub: Arc<Hub>,
    limits: Arc<ConnLimits>,
    mut stop: watch::Receiver<bool>,
    handler: F,
) where
    F: Fn(Arc<Hub>, TcpStream, SocketAddr, ConnGuard) -> Fut,
    Fut: Future<Output = ()> + Send + 'static,
{
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            accepted = listener.accept() => {
                while tasks.try_join_next().is_some() {}
                let (stream, peer) = match accepted {
                    Ok(x) => x,
                    Err(_) => {
                        // Out of descriptors or a reset while accepting: back off a moment, never spin.
                        tokio::time::sleep(Duration::from_millis(20)).await;
                        continue;
                    }
                };
                let Some(guard) = limits.enter(peer.ip()) else {
                    let c = &hub.shared.counters;
                    c.add(&c.conns_refused);
                    drop(stream);
                    continue;
                };
                tasks.spawn(handler(hub.clone(), stream, peer, guard));
            }
        }
    }
    tasks.abort_all();
}

/// Reads one HTTP request (head, and a body up to the reader's cap) within the time limits.
pub(crate) async fn read_capture(stream: &mut TcpStream) -> Capture {
    let mut reader = HttpReader::new();
    let mut buf = [0u8; 4096];
    let deadline = Instant::now() + TOTAL_READ;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        match timeout(left.min(IDLE_READ), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                if reader.feed(&buf[..n]) == Step::Done {
                    break;
                }
            }
            _ => break,
        }
    }
    reader.finish()
}

/// Writes `bytes`, closes our side, then reads and discards what the client is still sending (a little, for a moment):
/// closing a socket with unread input resets the connection, and the client may then lose the answer. Errors do not
/// matter: the client may be gone.
pub(crate) async fn write_close(stream: &mut TcpStream, bytes: &[u8]) {
    let _ = timeout(WRITE_TIMEOUT, async {
        let _ = stream.write_all(bytes).await;
        let _ = stream.shutdown().await;
    })
    .await;
    let mut sink = [0u8; 4096];
    let mut left = DRAIN_BYTES;
    let _ = timeout(DRAIN_TIME, async {
        while left > 0 {
            match stream.read(&mut sink).await {
                Ok(n) if n > 0 => left = left.saturating_sub(n),
                _ => break,
            }
        }
    })
    .await;
}

// ---- HTTP -----------------------------------------------------------------------------------------------------

/// The labels an HTTP request may carry an id in: path segments (and the parts of a segment between dots, for
/// `<id>.png`), then the labels of the Host header.
fn http_candidates(c: &Capture) -> Vec<String> {
    let mut out = Vec::new();
    let Some(head) = &c.head else { return out };
    let target = head.target.split(['?', '#']).next().unwrap_or("");
    let path = match target.split_once("://") {
        Some((_, rest)) => rest.find('/').map_or("", |i| &rest[i..]),
        None => target,
    };
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        out.push(seg.to_string());
        if seg.contains('.') {
            out.extend(seg.split('.').map(str::to_string));
        }
    }
    if let Some(host) = c.host().and_then(|h| std::str::from_utf8(h).ok()) {
        let host = host.trim();
        let host = if host.starts_with('[') { host } else { host.rsplit_once(':').map_or(host, |(h, _)| h) };
        out.extend(host.split('.').map(str::to_string));
    }
    out
}

async fn http_conn(hub: Arc<Hub>, mut stream: TcpStream, peer: SocketAddr, _guard: ConnGuard) {
    let c = &hub.shared.counters;
    c.add(&c.http_requests);
    let capture = read_capture(&mut stream).await;
    let cands = http_candidates(&capture);
    let id = hub.find_id(cands.iter().map(String::as_str));
    let (name, detail) = capture
        .head
        .as_ref()
        .map(|h| (h.target.chars().take(2048).collect::<String>(), h.method.chars().take(32).collect::<String>()))
        .unwrap_or_default();
    hub.callback(Callback { protocol: "http", remote: peer, id, name, detail, raw: &capture.raw });
    write_close(&mut stream, HTTP_ANSWER).await;
}

/// Serves HTTP callbacks on `listener` until `stop` changes.
pub async fn serve_http(listener: TcpListener, hub: Arc<Hub>, stop: watch::Receiver<bool>) {
    let limits = ConnLimits::new(hub.limits().max_conns, hub.limits().conns_per_source);
    accept_loop(listener, hub, limits, stop, http_conn).await;
}

// ---- DNS ------------------------------------------------------------------------------------------------------

/// The question section of `packet` as sent (names are never compressed there; the zone has already accepted it).
fn question_bytes(packet: &[u8]) -> &[u8] {
    let mut i = 12;
    while let Some(&l) = packet.get(i) {
        i += 1 + usize::from(l);
        if l == 0 {
            break;
        }
    }
    packet.get(12..(i + 4).min(packet.len())).unwrap_or(&[])
}

/// One query packet, from either transport: the answer to send (if any), and the callback it may be.
fn handle_dns(hub: &Hub, zone: &Zone, packet: &[u8], peer: SocketAddr, protocol: &'static str) -> Option<Vec<u8>> {
    let c = &hub.shared.counters;
    c.add(&c.dns_queries);
    if !hub.rrl_allow(peer.ip()) {
        c.add(&c.dns_rrl_dropped);
        return None;
    }
    let resp = zone.respond(packet, &|_| Vec::new())?;
    if let Some(q) = &resp.query
        && zone.below(&q.name).is_some_and(|rest| !rest.is_empty())
    {
        let reg = hub.registry();
        let id = zone.find_id(&q.name, &reg.keys, hub.now_ms(), hub.limits().window).map(|h| h.id);
        hub.callback(Callback {
            protocol,
            remote: peer,
            id,
            name: q.name.clone(),
            detail: pm_oast::dns::type_name(q.qtype),
            raw: question_bytes(packet),
        });
    }
    Some(resp.bytes)
}

/// Serves DNS over UDP until `stop` changes.
pub async fn serve_dns_udp(sock: UdpSocket, hub: Arc<Hub>, zone: Arc<Zone>, mut stop: watch::Receiver<bool>) {
    let mut buf = [0u8; 2048];
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            r = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = r else { continue };
                if let Some(out) = handle_dns(&hub, &zone, &buf[..n], peer, "dns") {
                    let _ = sock.send_to(&out, peer).await;
                }
            }
        }
    }
}

async fn dns_tcp_conn(hub: Arc<Hub>, zone: Arc<Zone>, mut stream: TcpStream, peer: SocketAddr, _guard: ConnGuard) {
    let mut reader = TcpReader::new();
    let mut buf = [0u8; 1024];
    let deadline = Instant::now() + TOTAL_READ;
    loop {
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return;
        }
        match timeout(left.min(dns_tcp::IDLE), stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => {
                if reader.feed(&buf[..n]).is_err() {
                    return;
                }
            }
            _ => return,
        }
        loop {
            match reader.next_message() {
                Ok(Some(msg)) => {
                    if let Some(out) = handle_dns(&hub, &zone, &msg, peer, "dns-tcp")
                        && let Some(framed) = dns_tcp::frame(&out)
                        && timeout(WRITE_TIMEOUT, stream.write_all(&framed)).await.is_err()
                    {
                        return;
                    }
                }
                Ok(None) => break,
                Err(_) => return,
            }
        }
    }
}

/// Serves DNS over TCP on `listener` until `stop` changes.
pub async fn serve_dns_tcp(listener: TcpListener, hub: Arc<Hub>, zone: Arc<Zone>, stop: watch::Receiver<bool>) {
    let limits = ConnLimits::new(hub.limits().max_conns, hub.limits().conns_per_source);
    accept_loop(listener, hub, limits, stop, move |h, s, p, g| dns_tcp_conn(h, zone.clone(), s, p, g)).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_question_is_cut_out_of_the_packet() {
        // header (12) + 3"abc"0 + type + class
        let mut p = vec![0u8; 12];
        p.extend_from_slice(&[3, b'a', b'b', b'c', 0, 0, 1, 0, 1]);
        p.extend_from_slice(&[0, 0, 41]); // trailing EDNS bytes are not part of the question
        assert_eq!(question_bytes(&p), &p[12..21]);
        assert_eq!(question_bytes(&[0u8; 5]), &[] as &[u8]);
    }
}
