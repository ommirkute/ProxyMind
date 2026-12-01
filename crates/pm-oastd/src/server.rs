//! Starts the listeners and the one writer, and stops them.
//!
//! The writer is a thread that owns the only connection that writes at run time (ADR-0017 style): it takes
//! [`Command`]s from a bounded queue, so a flood costs counters, not memory or disk. Besides it there are four tasks:
//! the listeners, a refresher (a project suspended or a token revoked on the console takes effect within a second),
//! an hourly purge and a ten-second save of the counters.

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result};
use pm_oast::dns_zone::{Zone, ZoneConfig};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinHandle;

use crate::config::{Config, DnsConfig};
use crate::hub::{Command, Hub, PublicInfo, Shared};
use crate::limits::CounterSnapshot;
use crate::store::{Refusal, Stage, Store, bail_unless_loopback};
use crate::{api, listeners};

/// A running callback server.
pub struct Server {
    pub hub: Arc<Hub>,
    pub api_addr: SocketAddr,
    pub http_addr: Option<SocketAddr>,
    /// The DNS address (UDP and TCP share it).
    pub dns_addr: Option<SocketAddr>,
    stop: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    writer: Option<std::thread::JoinHandle<()>>,
}

/// UDP and TCP on one port. With port 0 a port that is free for both is looked for.
async fn bind_dns(listen: SocketAddr) -> Result<(UdpSocket, TcpListener)> {
    let mut last = None;
    for _ in 0..if listen.port() == 0 { 32 } else { 1 } {
        let udp = UdpSocket::bind(listen).await.with_context(|| format!("binding DNS (UDP) on {listen}"))?;
        let addr = udp.local_addr()?;
        match TcpListener::bind(addr).await {
            Ok(tcp) => return Ok((udp, tcp)),
            Err(e) => last = Some((addr, e)),
        }
    }
    let (addr, e) = last.expect("one attempt was made");
    Err(e).with_context(|| format!("binding DNS (TCP) on {addr}"))
}

fn build_zone(d: &DnsConfig, now_ms: i64) -> Result<Zone> {
    Ok(Zone::new(ZoneConfig {
        name: d.zone.clone(),
        ns: d.ns.clone(),
        v4: d.v4,
        v6: d.v6,
        serial: (now_ms / 1000) as u32,
    })?)
}

impl Server {
    pub async fn start(cfg: Config) -> Result<Server> {
        bail_unless_loopback(cfg.api)?;
        let reader = Store::open(&cfg.dir)?;
        let writer_store = Store::open(&cfg.dir)?;
        let limits = match &cfg.limits {
            Some(l) => l.clone(),
            None => reader.load_limits()?,
        };
        let shared = Shared::new(cfg.clock.clone(), limits.clone(), reader.load_dropped()?);
        let zone = cfg.dns.as_ref().map(|d| build_zone(d, cfg.clock.now_ms())).transpose()?.map(Arc::new);

        let api_listener =
            TcpListener::bind(cfg.api).await.with_context(|| format!("binding the API on {}", cfg.api))?;
        let http_listener = match cfg.http {
            Some(a) => Some(TcpListener::bind(a).await.with_context(|| format!("binding HTTP on {a}"))?),
            None => None,
        };
        let dns = match &cfg.dns {
            Some(d) => Some(bind_dns(d.listen).await?),
            None => None,
        };
        let api_addr = api_listener.local_addr()?;
        let http_addr = http_listener.as_ref().map(TcpListener::local_addr).transpose()?;
        let dns_addr = dns.as_ref().map(|(u, _)| u.local_addr()).transpose()?;

        let info = PublicInfo {
            zone: zone.as_ref().map(|z| z.name().to_string()),
            http_url: cfg.http_public_url.clone().or_else(|| http_addr.map(|a| format!("http://{a}"))),
            dns: dns_addr.is_some(),
        };
        let (tx, rx) = mpsc::channel(limits.queue_capacity.max(1));
        let hub = Arc::new(Hub::new(reader, tx, shared.clone(), info)?);
        let writer = std::thread::Builder::new()
            .name("oast-writer".into())
            .spawn(move || writer_loop(writer_store, rx, shared))
            .context("starting the writer")?;

        let (stop, stop_rx) = watch::channel(false);
        let mut tasks = vec![tokio::spawn(api::serve_api(api_listener, hub.clone(), stop_rx.clone()))];
        if let Some(l) = http_listener {
            tasks.push(tokio::spawn(listeners::serve_http(l, hub.clone(), stop_rx.clone())));
        }
        if let (Some((udp, tcp)), Some(zone)) = (dns, zone) {
            tasks.push(tokio::spawn(listeners::serve_dns_udp(udp, hub.clone(), zone.clone(), stop_rx.clone())));
            tasks.push(tokio::spawn(listeners::serve_dns_tcp(tcp, hub.clone(), zone, stop_rx.clone())));
        }
        tasks.push(tokio::spawn(housekeeping(hub.clone(), stop_rx)));
        Ok(Server { hub, api_addr, http_addr, dns_addr, stop, tasks, writer: Some(writer) })
    }

    /// Re-reads projects and tokens now (the server does it every second by itself).
    pub async fn refresh(&self) -> Result<bool> {
        let hub = self.hub.clone();
        tokio::task::spawn_blocking(move || hub.refresh()).await?
    }

    /// Runs the retention purge now; returns the number of interactions removed.
    pub async fn purge_now(&self) -> Result<usize> {
        let (reply, rx) = oneshot::channel();
        self.hub
            .commands()
            .send(Command::Purge { reply: Some(reply) })
            .await
            .map_err(|_| anyhow::anyhow!("stopped"))?;
        Ok(rx.await?)
    }

    /// Saves the counters now (for `status`).
    pub async fn flush(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.hub
            .commands()
            .send(Command::Flush { reply: Some(reply) })
            .await
            .map_err(|_| anyhow::anyhow!("stopped"))?;
        Ok(rx.await?)
    }

    /// Waits until the writer has handled everything queued before this call.
    pub async fn drain(&self) -> Result<()> {
        self.flush().await
    }

    pub fn counters(&self) -> CounterSnapshot {
        self.hub.shared.counters.snapshot()
    }

    /// Stops the listeners, saves the counters and ends the writer.
    pub async fn shutdown(mut self) {
        let _ = self.stop.send(true);
        for t in self.tasks.drain(..) {
            let _ = t.await;
        }
        let _ = self.hub.commands().send(Command::Stop).await;
        if let Some(w) = self.writer.take() {
            let _ = tokio::task::spawn_blocking(move || w.join()).await;
        }
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

async fn housekeeping(hub: Arc<Hub>, mut stop: watch::Receiver<bool>) {
    let mut refresh = tokio::time::interval(Duration::from_secs(1));
    let mut flush = tokio::time::interval(Duration::from_secs(10));
    let mut purge = tokio::time::interval(Duration::from_secs(3600));
    // The first tick of an interval is immediate; nothing to purge or flush at start.
    purge.tick().await;
    flush.tick().await;
    loop {
        tokio::select! {
            _ = stop.changed() => break,
            _ = refresh.tick() => {
                let h = hub.clone();
                if let Ok(Err(e)) = tokio::task::spawn_blocking(move || h.refresh()).await {
                    tracing::warn!("oast: could not re-read projects: {e}");
                }
            }
            _ = flush.tick() => { let _ = hub.commands().try_send(Command::Flush { reply: None }); }
            _ = purge.tick() => { let _ = hub.commands().try_send(Command::Purge { reply: None }); }
        }
    }
}

fn writer_loop(mut store: Store, mut rx: mpsc::Receiver<Command>, shared: Arc<Shared>) {
    let c = &shared.counters;
    let flush = |store: &mut Store| {
        let dropped = shared.dropped.lock().unwrap_or_else(|e| e.into_inner()).clone();
        if let Err(e) = store.save_counters(&c.snapshot().pairs(), &dropped, shared.clock.now_ms()) {
            tracing::warn!("oast: could not save counters: {e}");
        }
    };
    while let Some(cmd) = rx.blocking_recv() {
        let now = shared.clock.now_ms();
        match cmd {
            Command::Store(s) => match store.store_interaction(&s, &shared.limits) {
                Ok(Stage::Stored { .. }) => {
                    c.add(&c.stored);
                    shared.storage_full.store(false, Ordering::Relaxed);
                    shared.changed.send_modify(|v| *v += 1);
                }
                Ok(Stage::Folded) => c.add(&c.folded),
                Ok(Stage::Refused(r)) => {
                    let counter = match r {
                        Refusal::Gone => &c.invalid,
                        Refusal::Suspended => &c.dropped_suspended,
                        Refusal::StorageFull => {
                            shared.storage_full.store(true, Ordering::Relaxed);
                            &c.dropped_storage_full
                        }
                        Refusal::IdCap => &c.dropped_id_cap,
                        Refusal::ProjectCap => &c.dropped_project_cap,
                        Refusal::IdsPerDay => &c.dropped_ids_per_day,
                    };
                    c.add(counter);
                    if !matches!(r, Refusal::Gone | Refusal::Suspended) {
                        shared.note_dropped(s.kid);
                    }
                }
                Err(e) => tracing::warn!("oast: could not store an interaction: {e}"),
            },
            Command::Ack { project, through, reply } => match store.ack(project, through, now) {
                Ok(n) => {
                    let _ = reply.send(n);
                }
                // The reply is dropped: the API answers 503 and the client acknowledges again.
                Err(e) => tracing::warn!("oast: could not acknowledge: {e}"),
            },
            Command::Purge { reply } => {
                let n = store.purge(now, &shared.limits).unwrap_or_else(|e| {
                    tracing::warn!("oast: purge failed: {e}");
                    0
                });
                if let Ok(bytes) = store.db_bytes() {
                    shared.storage_full.store(bytes >= shared.limits.max_db_bytes, Ordering::Relaxed);
                }
                if let Some(r) = reply {
                    let _ = r.send(n);
                }
            }
            Command::Touch { token } => {
                let _ = store.touch_token(token, now);
            }
            Command::Flush { reply } => {
                flush(&mut store);
                if let Some(r) = reply {
                    let _ = r.send(());
                }
            }
            Command::Stop => break,
        }
    }
    flush(&mut store);
}
