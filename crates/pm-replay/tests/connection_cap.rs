//! The server's cap on outbound connections (ADR-0023 section 1, `max_outbound_connections`): an `Egress` on the
//! network hands out a slot per connection, a connection holds it for as long as it lives, and a connection over the cap
//! is refused before anything is dialled.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use pm_replay::{ConnectionSlot, Egress, Endpoint, Network, Sender};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const GET: &[u8] = b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";

/// A cap on connections open at once, with no floor of its own.
struct Cap {
    max: usize,
    open: Arc<AtomicUsize>,
}

struct Held(Arc<AtomicUsize>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Egress for Cap {
    fn active(&self) -> bool {
        true
    }

    fn check_host(&self, _: &str) -> Result<(), String> {
        Ok(())
    }

    fn check_addrs(&self, _: &[IpAddr]) -> Result<(), String> {
        Ok(())
    }

    fn check_upstream(&self, _: &str) -> Result<(), String> {
        Ok(())
    }

    fn open_connection(&self) -> Result<Option<ConnectionSlot>, String> {
        if self.open.fetch_add(1, Ordering::SeqCst) >= self.max {
            self.open.fetch_sub(1, Ordering::SeqCst);
            return Err(format!("the limit of {} connections at once is reached", self.max));
        }
        Ok(Some(Box::new(Held(self.open.clone()))))
    }
}

/// A server that answers `ok`.
async fn answering() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            });
        }
    });
    port
}

#[tokio::test]
async fn the_connection_cap_holds_a_slot_for_as_long_as_the_connection_lives() {
    let answering = answering().await;
    // A server that accepts and never answers: the request stays open and holds its slot.
    let silent = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let silent_port = silent.local_addr().unwrap().port();
    let accepted = Arc::new(AtomicUsize::new(0));
    let seen = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = silent.accept().await {
            seen.fetch_add(1, Ordering::SeqCst);
            held.push(s);
        }
    });
    let open = Arc::new(AtomicUsize::new(0));
    let net = Network::new();
    net.egress_handle().set(Some(Arc::new(Cap { max: 1, open: open.clone() })));
    let sender = Arc::new(Sender::new(false).unwrap().with_network(net));
    let stuck = {
        let s = sender.clone();
        tokio::spawn(async move { s.send(&Endpoint::new("http", "127.0.0.1", silent_port), GET, "GET", None).await })
    };
    while accepted.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(open.load(Ordering::SeqCst), 1);
    let Err(err) = sender.send(&Endpoint::new("http", "127.0.0.1", answering), GET, "GET", None).await else {
        panic!("a connection over the cap was made");
    };
    let m = format!("{err:#}");
    assert!(m.contains("refused before connecting") && m.contains("limit of 1 connections"), "{m}");
    // The stuck request goes away, and its connection with it: the slot is free again.
    stuck.abort();
    let _ = stuck.await;
    let mut sent = None;
    for _ in 0..100 {
        match sender.send(&Endpoint::new("http", "127.0.0.1", answering), GET, "GET", None).await {
            Ok(r) => {
                sent = Some(r.head.status);
                break;
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
        }
    }
    assert_eq!(sent, Some(200));
    assert_eq!(open.load(Ordering::SeqCst), 0, "every slot was given back");
}
