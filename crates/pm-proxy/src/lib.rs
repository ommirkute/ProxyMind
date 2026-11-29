//! The intercepting proxy.
//!
//! HTTP/1.1 and HTTP/2 to browsers, CONNECT with TLS interception,
//! WebSocket relaying, match-and-replace rules, an intercept queue, and
//! recording of every exchange.
//!
//! Responses stream to the browser as they arrive (server-sent events,
//! long downloads, long polling) unless something needs the whole message
//! first: a response rule or the intercept queue. History keeps the first
//! [`RECORD_CAP`] bytes of a response.

mod capture;
mod h2_server;
pub mod intercept;
pub mod listeners;
pub mod presets;
pub mod rewrite;
pub mod setup_page;
mod stream_rec;
pub mod transparent;
mod ws_relay;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use pm_core::now_ms;
use pm_http::{BodyKind, RequestHead, ResponseHead};
use pm_plugin::hooks::{
    HookEngine, MAX_MESSAGE as HOOK_MAX, Target as HookTarget, content_type as message_content_type,
};
use pm_plugin::v2::HookKind;
use pm_replay::{AfterResponse, Conn, Endpoint, Io, Sender};

pub use capture::{HANDSHAKE_TIMEOUT as SOCKS5_HANDSHAKE_TIMEOUT, RawStats, SocksLogin};
use intercept::{Decision, Kind};
pub use intercept::{InterceptQueue, InterceptSettings, QueueChange, QueueObserver};
pub use listeners::{ListenerConfig, ListenerKind, ListenerStatus, Listeners, Redirect};
pub use pm_core::allow::{Admit, AllowList, ClientFilter};
pub use pm_store::NewExchange as RecordedExchange;
use pm_store::{NewExchange, NewWsMessage, Store, StoreHandle, StreamOp, WsTarget};
use pm_tls::CertAuthority;
pub use rewrite::{Rewriter, Rule as RewriteRule};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
pub use transparent::{OriginalDst, SystemOriginalDst};

/// How long the proxy waits for a response head (long polling can be slow).
pub(crate) const HEAD_TIMEOUT: Duration = Duration::from_secs(300);
/// How long a streaming response may go quiet.
pub(crate) const BODY_IDLE: Duration = Duration::from_secs(300);
/// Bytes of a response kept in history; the rest still reaches the browser.
pub const RECORD_CAP: usize = 64 << 20;

/// Records waiting for the writer thread at most.
const RECORD_QUEUE: usize = 4096;
/// The most records one `spawn_shared` transaction holds.
const BATCH_MAX: usize = 256;
/// How long the shared writer keeps draining the queue into one transaction.
const BATCH_WINDOW: Duration = Duration::from_millis(20);

enum Record {
    Exchange(Box<NewExchange>, Option<u64>),
    Ws(u64, NewWsMessage),
    WsDone(u64),
    /// A change to a raw stream's rows (roadmap 2.6); the key names the stream.
    Stream(StreamOp),
    /// A barrier: acknowledged once every record queued before it has been written ([`Recorder::flush`]).
    Flush(std::sync::mpsc::SyncSender<()>),
}

/// Counters shared by every clone of a [`Recorder`].
#[derive(Default)]
struct RecorderStats {
    /// Records the writer thread has handled (committed, or failed and logged).
    written: std::sync::atomic::AtomicU64,
    /// Write transactions the writer thread has run (`spawn_shared`: one per drained batch).
    batches: std::sync::atomic::AtomicU64,
    /// Records that could not be queued because the writer thread is gone.
    lost: std::sync::atomic::AtomicU64,
    /// Records dropped because the project's file cannot grow (its storage quota, or a disk below the server's
    /// watermark: ADR-0023). Reads and deletes still work; recording resumes by itself when room is made.
    dropped_full: std::sync::atomic::AtomicU64,
    /// Set while a full-storage episode has been logged, so the log gets one line, not one per record.
    full_logged: std::sync::atomic::AtomicBool,
}

/// Decides whether an exchange goes into history (e.g. in scope only).
pub type RecordFilter = Arc<dyn Fn(&NewExchange) -> bool + Send + Sync>;

/// Sends finished exchanges to a dedicated writer thread, so the proxy
/// doesn't wait on the database. The queue is bounded: if the disk falls
/// far behind, the proxy waits rather than holding traffic in memory.
#[derive(Clone)]
pub struct Recorder {
    tx: std::sync::mpsc::SyncSender<Record>,
    next_key: Arc<std::sync::atomic::AtomicU64>,
    filter: Arc<parking_lot::RwLock<Option<RecordFilter>>>,
    stats: Arc<RecorderStats>,
}

impl Recorder {
    /// Starts the writer thread on its own connection, one transaction per record. For a process without a
    /// `Service`; with one, use [`Recorder::spawn_shared`]. It runs until every `Recorder` is dropped.
    pub fn spawn(mut store: Store) -> (Self, std::thread::JoinHandle<()>) {
        use std::sync::atomic::Ordering::Relaxed;
        let (tx, rx) = std::sync::mpsc::sync_channel::<Record>(RECORD_QUEUE);
        let stats = Arc::new(RecorderStats::default());
        let st = stats.clone();
        let handle = std::thread::spawn(move || {
            // Upgraded exchanges by key, so their WebSocket messages can be
            // linked to the row id. Records arrive in order on one thread.
            let mut ids = std::collections::HashMap::<u64, i64>::new();
            let mut stream_ids = std::collections::HashMap::<u64, i64>::new();
            for rec in rx {
                let r = match rec {
                    Record::Stream(op) => store.apply_stream_ops(&mut stream_ids, vec![op]).map(drop),
                    Record::Exchange(ex, key) => store.insert_exchange(&ex).map(|id| {
                        if let Some(k) = key {
                            ids.insert(k, id);
                        }
                    }),
                    Record::Ws(key, mut m) => match ids.get(&key) {
                        Some(&id) => {
                            m.exchange_id = id;
                            store.insert_ws_message(&m).map(drop)
                        }
                        None => Ok(()),
                    },
                    Record::WsDone(key) => {
                        ids.remove(&key);
                        Ok(())
                    }
                    Record::Flush(ack) => {
                        let _ = ack.send(());
                        Ok(())
                    }
                };
                if let Err(e) = r {
                    tracing::error!(error = %e, "failed to record traffic");
                }
                st.written.fetch_add(1, Relaxed);
                st.batches.fetch_add(1, Relaxed);
            }
        });
        (Self { tx, next_key: Arc::default(), filter: Arc::default(), stats }, handle)
    }

    /// Starts the writer thread on the process's shared write connection (ADR-0017), so recording, the full-text
    /// indexer and `Service` writes take turns on one lock instead of fighting over SQLite's. The thread blocks for
    /// a record, then drains what else is queued (up to 256 records or 20 ms, never waiting for more) and writes it
    /// all in ONE transaction, in arrival order. A WebSocket message goes in after its exchange (it may be in the
    /// same batch). If a batch fails, its records are retried one by one so a single bad row costs one row.
    /// The queue is as bounded as in [`Recorder::spawn`]: a full queue makes senders wait.
    ///
    /// The thread keeps `handle` alive until every `Recorder` clone is dropped.
    pub fn spawn_shared(handle: Arc<StoreHandle>) -> (Self, std::thread::JoinHandle<()>) {
        let (tx, rx) = std::sync::mpsc::sync_channel::<Record>(RECORD_QUEUE);
        let stats = Arc::new(RecorderStats::default());
        let st = stats.clone();
        let join = std::thread::Builder::new()
            .name("recorder".into())
            .spawn(move || {
                let mut ids = std::collections::HashMap::<u64, i64>::new();
                let mut stream_ids = std::collections::HashMap::<u64, i64>::new();
                let mut batch = Vec::with_capacity(BATCH_MAX);
                while let Ok(first) = rx.recv() {
                    batch.push(first);
                    let deadline = Instant::now() + BATCH_WINDOW;
                    while batch.len() < BATCH_MAX && Instant::now() < deadline {
                        match rx.try_recv() {
                            Ok(r) => batch.push(r),
                            Err(_) => break,
                        }
                    }
                    let n = batch.len() as u64;
                    let acks: Vec<_> = batch
                        .iter()
                        .filter_map(|r| if let Record::Flush(a) = r { Some(a.clone()) } else { None })
                        .collect();
                    write_batch(&handle, &st, &mut ids, &mut stream_ids, std::mem::take(&mut batch));
                    for a in acks {
                        let _ = a.send(());
                    }
                    st.written.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
                    st.batches.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
            })
            .expect("spawning the recorder thread");
        (Self { tx, next_key: Arc::default(), filter: Arc::default(), stats }, join)
    }

    /// Waits until every record queued before this call has been written (committed, or failed and logged), for at
    /// most `timeout`. Returns false on a timeout or when the writer thread is gone. Blocks the calling thread: call
    /// it from a blocking context (`spawn_blocking`).
    pub fn flush(&self, timeout: Duration) -> bool {
        let (ack, done) = std::sync::mpsc::sync_channel::<()>(1);
        // A full queue makes this wait like any sender does; the timeout covers the acknowledgement only.
        if self.tx.send(Record::Flush(ack)).is_err() {
            return false;
        }
        done.recv_timeout(timeout).is_ok()
    }

    /// Records the writer thread has handled so far (stored, or failed and logged).
    pub fn written_records(&self) -> u64 {
        self.stats.written.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Write transactions the writer thread has run: with `spawn_shared`, one per drained batch.
    pub fn write_batches(&self) -> u64 {
        self.stats.batches.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Records that could not be queued because the writer thread has exited (it panicked). Zero in normal use.
    pub fn lost_records(&self) -> u64 {
        self.stats.lost.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Records dropped because the project is at its storage quota (or the server's disk is below its watermark).
    pub fn dropped_for_storage(&self) -> u64 {
        self.stats.dropped_full.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Queues a record, waiting while the queue is full (never dropping for load). Fails only when the writer
    /// thread is gone: that is counted and logged once, not silently ignored.
    fn send(&self, rec: Record) {
        if self.tx.send(rec).is_err() && self.stats.lost.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 0 {
            tracing::error!("the recorder's writer thread has stopped; traffic is no longer being recorded");
        }
    }

    /// Sets (or removes) the filter for every clone of this recorder.
    pub fn set_filter(&self, f: Option<RecordFilter>) {
        *self.filter.write() = f;
    }

    fn keep(&self, ex: &NewExchange) -> bool {
        self.filter.read().as_ref().is_none_or(|f| f(ex))
    }

    pub fn record(&self, ex: NewExchange) {
        if self.keep(&ex) {
            self.send(Record::Exchange(Box::new(ex), None));
        }
    }

    /// Records an upgraded exchange; the key links its WebSocket messages
    /// (which are dropped too when the exchange isn't kept).
    fn record_upgrade(&self, ex: NewExchange) -> u64 {
        let key = self.next_key.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if self.keep(&ex) {
            self.send(Record::Exchange(Box::new(ex), Some(key)));
        }
        key
    }

    fn record_ws(&self, key: u64, m: NewWsMessage) {
        self.send(Record::Ws(key, m));
    }

    fn ws_done(&self, key: u64) {
        self.send(Record::WsDone(key));
    }
}

/// Writes drained records through the shared handle in one transaction, then updates the key -> row id map.
/// Records are never reordered: exchanges go in arrival order, and each WebSocket message is resolved against the
/// exchange it follows (in this batch or an earlier one).
fn write_batch(
    handle: &StoreHandle,
    stats: &RecorderStats,
    ids: &mut std::collections::HashMap<u64, i64>,
    stream_ids: &mut std::collections::HashMap<u64, i64>,
    records: Vec<Record>,
) {
    use std::collections::{HashMap, HashSet};
    let mut exchanges: Vec<NewExchange> = Vec::new();
    let mut keys: Vec<Option<u64>> = Vec::new();
    let mut ws: Vec<(WsTarget, NewWsMessage)> = Vec::new();
    let mut pending = HashMap::<u64, usize>::new();
    let mut done = HashSet::<u64>::new();
    let mut stream_ops: Vec<StreamOp> = Vec::new();
    for rec in records {
        match rec {
            Record::Stream(op) => stream_ops.push(op),
            Record::Exchange(ex, key) => {
                if let Some(k) = key {
                    pending.insert(k, exchanges.len());
                }
                exchanges.push(*ex);
                keys.push(key);
            }
            Record::Ws(key, m) => {
                if done.contains(&key) {
                    // The socket is over; nothing may follow (the unbatched path drops these too).
                } else if let Some(&i) = pending.get(&key) {
                    ws.push((WsTarget::InBatch(i), m));
                } else if let Some(&id) = ids.get(&key) {
                    ws.push((WsTarget::Exchange(id), m));
                } // else: its exchange wasn't kept (filtered out), so the message isn't either
            }
            Record::WsDone(key) => {
                pending.remove(&key);
                done.insert(key);
            }
            // Acknowledged by the writer loop once this batch is written.
            Record::Flush(_) => {}
        }
    }
    let mut row_ids: Vec<Option<i64>> = vec![None; exchanges.len()];
    match handle.write(|s| s.insert_batch(&exchanges, &ws)) {
        Ok(new_ids) => {
            row_ids = new_ids.into_iter().map(Some).collect();
            stats.full_logged.store(false, std::sync::atomic::Ordering::Relaxed);
        }
        // A project whose file cannot grow: drop what was queued, count it, and say so once. The records are not
        // retried one by one (each would fail the same way) and recording resumes when room is made.
        Err(e) if pm_store::is_storage_full(&e) => {
            let n = (exchanges.len() + ws.len()) as u64;
            stats.dropped_full.fetch_add(n, std::sync::atomic::Ordering::Relaxed);
            if !stats.full_logged.swap(true, std::sync::atomic::Ordering::Relaxed) {
                tracing::warn!("the project's storage is full: traffic is not being recorded until room is made");
            }
        }
        Err(e) if exchanges.len() + ws.len() <= 1 => tracing::error!(error = %e, "failed to record traffic"),
        Err(e) => {
            // Nothing was stored (one transaction). Find the bad record by writing one at a time.
            tracing::warn!(error = %e, "batch write failed; retrying its records one by one");
            for (i, ex) in exchanges.iter().enumerate() {
                let own: Vec<(WsTarget, NewWsMessage)> = ws
                    .iter()
                    .filter(|(t, _)| *t == WsTarget::InBatch(i))
                    .map(|(_, m)| (WsTarget::InBatch(0), m.clone()))
                    .collect();
                match handle.write(|s| s.insert_batch(std::slice::from_ref(ex), &own)) {
                    Ok(v) => row_ids[i] = v.first().copied(),
                    Err(e) => tracing::error!(error = %e, "failed to record traffic"),
                }
            }
            for (t, m) in &ws {
                if let WsTarget::Exchange(id) = *t {
                    let m = NewWsMessage { exchange_id: id, ..m.clone() };
                    if let Err(e) = handle.write(|s| s.insert_ws_message(&m)) {
                        tracing::error!(error = %e, "failed to record traffic");
                    }
                }
            }
        }
    }
    if !stream_ops.is_empty() {
        // Stream rows are independent of exchanges; one transaction for the batch's stream changes, in order.
        let mut work = stream_ids.clone();
        match handle.write(|s| s.apply_stream_ops(&mut work, stream_ops.clone())) {
            Ok(_) => *stream_ids = work,
            Err(e) => {
                tracing::warn!(error = %e, "batch write of streams failed; retrying its records one by one");
                for op in stream_ops {
                    if let Err(e) = handle.write(|s| s.apply_stream_ops(stream_ids, vec![op])) {
                        tracing::error!(error = %e, "failed to record a stream");
                    }
                }
            }
        }
    }
    for (key, id) in keys.iter().zip(&row_ids) {
        if let (Some(k), Some(id)) = (key, id)
            && !done.contains(k)
        {
            ids.insert(*k, *id);
        }
    }
    for k in done {
        ids.remove(&k);
    }
}

/// The address a client reached the proxy on. Requests that would connect
/// straight back to it (a transparent-mode Host pointing at ProxyMind)
/// are refused instead of looping forever.
#[derive(Debug, Clone, Copy)]
pub(crate) struct SelfAddr {
    ip: std::net::IpAddr,
    port: u16,
}

impl SelfAddr {
    fn of(tcp: &TcpStream) -> Option<Self> {
        tcp.local_addr().ok().map(|a| Self { ip: a.ip(), port: a.port() })
    }

    fn check(&self, ips: &[std::net::IpAddr], port: u16) -> std::result::Result<(), String> {
        let me = |ip: &std::net::IpAddr| {
            *ip == self.ip || ip.is_unspecified() || (ip.is_loopback() && self.ip.is_loopback())
        };
        if port == self.port && ips.iter().any(me) {
            return Err(format!("that is ProxyMind itself ({}:{}); refusing a request loop", self.ip, self.port));
        }
        Ok(())
    }
}

/// Per-connection context: the listener's address and its redirect, if any.
#[derive(Clone, Default)]
pub(crate) struct Ctx {
    me: Option<SelfAddr>,
    /// The IP address of the client on this connection (no port).
    peer: Option<std::net::IpAddr>,
    redirect: Option<Redirect>,
    /// Where the client was really going, when the connection was redirected by the OS (transparent mode) or a
    /// SOCKS5 request gave an IP address: requests are named by their Host header or TLS server name, but still
    /// connect to this address and port.
    orig: Option<SocketAddr>,
    pin: Option<std::net::IpAddr>,
}

impl Ctx {
    /// The address to connect to instead of resolving the target's name (not when a redirect picks the target).
    pub(crate) fn pin(&self) -> Option<std::net::IpAddr> {
        if self.redirect.is_some() { None } else { self.pin }
    }
}

const DROPPED_MSG: &str = "Request dropped in ProxyMind's intercept queue.";

pub struct ProxyConfig {
    pub listen: SocketAddr,
    /// Verify upstream TLS certificates. Off by default for pentesting.
    pub verify_upstream: bool,
}

pub struct Proxy {
    ca: Arc<CertAuthority>,
    sender: Sender,
    recorder: Recorder,
    hooks: Hooks,
    /// Non-HTTP streams relayed without recording (SOCKS5 and transparent capture).
    raw: capture::RawCounters,
}

/// Optional user controls over live traffic.
#[derive(Default, Clone)]
pub struct Hooks {
    /// Match-and-replace rules, applied first.
    pub rewrite: Option<Arc<Rewriter>>,
    /// The intercept queue; a human sees messages after the rules ran.
    pub intercept: Option<Arc<InterceptQueue>>,
    /// Shared network settings (upstream proxy, client certificates).
    pub network: Option<pm_replay::Network>,
    /// Offer HTTP/2 to browsers on intercepted TLS connections.
    pub http2: bool,
    /// Plugin traffic hooks (ADR-0020): run after the rules and before the intercept queue.
    pub plugin_hooks: Option<Arc<HookEngine>>,
}

impl Proxy {
    pub fn new(ca: Arc<CertAuthority>, recorder: Recorder, verify_upstream: bool) -> Result<Arc<Self>> {
        Self::with_hooks(ca, recorder, verify_upstream, Hooks::default())
    }

    pub fn with_hooks(
        ca: Arc<CertAuthority>,
        recorder: Recorder,
        verify_upstream: bool,
        hooks: Hooks,
    ) -> Result<Arc<Self>> {
        let mut sender = Sender::new(verify_upstream)?.with_timeouts(Duration::from_secs(15), HEAD_TIMEOUT);
        if let Some(n) = &hooks.network {
            sender = sender.with_network(n.clone());
        }
        Ok(Arc::new(Self { ca, sender, recorder, hooks, raw: capture::RawCounters::default() }))
    }

    /// Accepts connections until the task is cancelled.
    pub async fn run(self: Arc<Self>, listener: TcpListener) -> Result<()> {
        self.run_with(listener, Arc::default()).await
    }

    /// Like [`Proxy::run`], sending every request to the listener's redirect
    /// target while one is set (it can change while running).
    pub async fn run_with(
        self: Arc<Self>,
        listener: TcpListener,
        redirect: Arc<parking_lot::RwLock<Option<Redirect>>>,
    ) -> Result<()> {
        self.run_filtered(listener, redirect, ClientFilter::default()).await
    }

    /// [`Proxy::run_with`] that disconnects clients the filter does not admit, at accept, before a byte is read
    /// or written (threat model F-4). The filter's list can change while the listener runs.
    pub async fn run_filtered(
        self: Arc<Self>,
        listener: TcpListener,
        redirect: Arc<parking_lot::RwLock<Option<Redirect>>>,
        filter: ClientFilter,
    ) -> Result<()> {
        self.run_mode(listener, capture::Accept::Http, redirect, filter).await
    }

    pub(crate) async fn handle_client(self: Arc<Self>, tcp: TcpStream, ctx: Ctx) -> Result<()> {
        tcp.set_nodelay(true)?;
        // Transparent mode: a TLS handshake straight away (no CONNECT) from a
        // client sent here by DNS or a port redirect.
        let mut first = [0u8; 1];
        if tcp.peek(&mut first).await? == 0 {
            return Ok(());
        }
        if first[0] == 0x16 {
            return self.serve_transparent_tls(tcp, ctx).await;
        }
        let mut client = Conn::new(tcp);
        let Some(head_raw) = client.read_head().await? else { return Ok(()) };
        let head = pm_http::parse_request_head(&head_raw)?;

        if !head.method.eq_ignore_ascii_case("CONNECT") {
            return self.serve_http(client, "http", None, Some(head_raw), ctx).await;
        }

        let (host, port) = pm_http::split_host_port(&head.target, 443).ok_or_else(|| anyhow!("bad CONNECT target"))?;
        client.io.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
        if !client.buf.is_empty() {
            bail!("client sent data before the CONNECT tunnel was ready");
        }
        let tcp = client.io;
        if self.passthrough(&host) {
            let (to_host, to_port) = ctx.redirect.as_ref().map_or((host, port), |r| (r.host.clone(), r.port));
            return self.tunnel(tcp, &to_host, to_port, &ctx).await;
        }

        // The first bytes decide: a TLS handshake is intercepted, an HTTP/1.x request (e.g. WebSockets on port 80)
        // is read, and anything else (a protocol where the server speaks first, SSH, a database, a custom
        // protocol) is relayed and recorded as a raw stream.
        self.serve_flow(tcp, host, port, ctx, false).await
    }

    /// Whether TLS to this host is passed through without interception.
    pub(crate) fn passthrough(&self, host: &str) -> bool {
        // ProxyMind's own setup page is never tunnelled anywhere.
        !setup_page::is_setup_host(host) && self.sender.network().passthrough(host)
    }

    /// Passes bytes both ways between the client and `host:port`, untouched
    /// and unrecorded (TLS pass-through).
    pub(crate) async fn tunnel(&self, mut client: TcpStream, host: &str, port: u16, ctx: &Ctx) -> Result<()> {
        let guard = self.loop_guard(&ctx.me, host, port);
        let check = guard.as_ref().map(|g| g as pm_replay::AddrCheck<'_>);
        let ep = Endpoint::new("tcp", host, port).with_pin(ctx.pin());
        let mut upstream = self.sender.connect_tunnel_to(&ep, check).await?;
        tracing::debug!(host, port, "TLS pass-through");
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        Ok(())
    }

    /// The certificate (and ALPN) ProxyMind presents for a host.
    pub(crate) fn tls_config(&self, host: &str) -> Result<Arc<pm_tls::ServerConfig>> {
        let mut cfg = self.ca.server_config(host)?;
        // The setup page is answered by the HTTP/1.1 path, which is where it is looked for.
        if self.hooks.http2 && !setup_page::is_setup_host(host) {
            let mut c = (*cfg).clone();
            c.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
            cfg = Arc::new(c);
        }
        Ok(cfg)
    }

    /// TLS without CONNECT: the server name (SNI) picks the certificate;
    /// requests go to their Host header (default port 443).
    async fn serve_transparent_tls(self: Arc<Self>, tcp: TcpStream, ctx: Ctx) -> Result<()> {
        // A redirected connection knows its port; otherwise requests go to the default HTTPS port.
        let default_port = ctx.orig.map_or(443, |o| o.port());
        // Peek at the ClientHello for pass-through hosts (the bytes stay
        // unread for the tunnel or the TLS acceptor).
        if !self.sender.network().config().tls_passthrough.is_empty()
            && let Some(sni) = peek_sni(&tcp).await
            && self.passthrough(&sni)
        {
            let (host, port) = ctx.redirect.as_ref().map_or((sni, default_port), |r| (r.host.clone(), r.port));
            return self.tunnel(tcp, &host, port, &ctx).await;
        }
        let start =
            pm_tls::LazyConfigAcceptor::new(pm_tls::Acceptor::default(), tcp).await.context("reading the TLS hello")?;
        let sni = match (start.client_hello().server_name(), ctx.orig) {
            (Some(n), _) => n.to_string(),
            // No server name: a redirected connection still says where it was going.
            (None, Some(o)) => o.ip().to_string(),
            (None, None) => bail!("transparent HTTPS needs the client to send a server name (SNI)"),
        };
        self.serve_tls_client(start, sni.clone(), (sni, default_port), None, ctx).await
    }

    /// Checks resolved addresses against ProxyMind's own (direct connections only).
    pub(crate) fn loop_guard<'a>(
        &self,
        me: &'a Option<SelfAddr>,
        host: &str,
        port: u16,
    ) -> Option<impl Fn(&[std::net::IpAddr]) -> std::result::Result<(), String> + Sync + 'a> {
        let me = (*me)?;
        self.sender.goes_direct(host).then_some(move |ips: &[std::net::IpAddr]| me.check(ips, port))
    }

    /// Match-and-replace rules, then the intercept queue, where a human may
    /// forward, edit or drop the request. Returns the request to send with
    /// its method and path, and what changed it (the request as received and
    /// the rules or edits that changed it); None if it was dropped.
    async fn before_send(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        request: Vec<u8>,
        method: &str,
        path: &str,
    ) -> std::result::Result<(Vec<u8>, String, String, Edits), String> {
        let mut edited = None;
        let mut changes = Vec::new();
        if let Some(r) = &self.hooks.rewrite
            && let Some(done) = r.rewrite_request(scheme, host, port, path, &request)
        {
            changes.extend(done.names.into_iter().map(|name| change("request", "rule", name)));
            edited = Some(done.bytes);
        }
        if let Some(h) = self.hooks.plugin_hooks.as_ref().filter(|h| h.wants(HookKind::Request)) {
            let t = HookTarget { scheme, host, port, method, path };
            let run = h.run(HookKind::Request, &t, edited.as_deref().unwrap_or(&request)).await;
            changes.extend(hook_changes("request", run.notes));
            if let Some(b) = run.block {
                return Err(if b.dropped {
                    format!("Request dropped by plugin hook {}.", b.name)
                } else {
                    format!("Request blocked: plugin hook {} failed ({}).", b.name, b.why)
                });
            }
            if let Some(bytes) = run.bytes {
                edited = Some(bytes);
            }
        }
        if let Some(q) = &self.hooks.intercept {
            let current = edited.as_deref().unwrap_or(&request);
            match q.hold(Kind::Request, scheme, host, port, method, path, current).await {
                Decision::Forward(None) => {}
                Decision::Forward(Some(e)) => {
                    if e != current {
                        changes.push(change("request", "intercept", INTERCEPT_LABEL.into()));
                    }
                    edited = Some(e);
                }
                Decision::Drop => return Err(DROPPED_MSG.to_string()),
            }
        }
        let Some(edited) = edited else {
            let edits = Edits { original: None, changes };
            return Ok((request, method.to_string(), path.to_string(), edits));
        };
        let (mut method, mut path) = (method.to_string(), path.to_string());
        if let Ok(Some(end)) = pm_http::find_head_end(&edited)
            && let Ok(h) = pm_http::parse_request_head(&edited[..end])
        {
            path =
                pm_http::split_absolute_target(&h.target).map_or_else(|| h.target.clone(), |(_, _, p)| p.to_string());
            method = h.method;
        }
        // Edits that end where they began (a human put it back) leave nothing to record.
        // (a hook that was bypassed or failed still leaves its note).
        let edits = if edited == request {
            Edits { original: None, changes: changes.into_iter().filter(is_note).collect() }
        } else {
            Edits { original: Some(request), changes }
        };
        Ok((edited, method, path, edits))
    }

    /// Rules and the intercept queue for a response. `Some(edit)`: forward
    /// it (`edit.bytes` is what to send instead of the original, if it
    /// changed); None: dropped.
    async fn before_respond(
        &self,
        scheme: &str,
        host: &str,
        port: u16,
        method: &str,
        path: &str,
        raw: &[u8],
    ) -> Option<ResponseEdit> {
        let mut to_client = None;
        let mut changes = Vec::new();
        if let Some(r) = &self.hooks.rewrite
            && let Some(done) = r.rewrite_response(scheme, host, port, path, raw)
        {
            changes.extend(done.names.into_iter().map(|name| change("response", "rule", name)));
            to_client = Some(done.bytes);
        }
        if let Some(h) = self.hooks.plugin_hooks.as_ref().filter(|h| h.wants(HookKind::Response)) {
            let t = HookTarget { scheme, host, port, method, path };
            let current = to_client.as_deref().unwrap_or(raw);
            if message_content_type(current).as_deref() == Some("text/event-stream") {
                changes.extend(hook_changes(
                    "response",
                    h.skipped(HookKind::Response, &t, current, "streamed (server-sent events) responses bypass hooks"),
                ));
            } else {
                let run = h.run(HookKind::Response, &t, current).await;
                changes.extend(hook_changes("response", run.notes));
                if let Some(b) = run.block {
                    let why = format!("ProxyMind blocked this response: plugin hook {} failed ({}).", b.name, b.why);
                    changes.retain(is_note);
                    return Some(ResponseEdit { bytes: None, changes, blocked: Some(why) });
                }
                if let Some(bytes) = run.bytes {
                    to_client = Some(bytes);
                }
            }
        }
        if let Some(q) = &self.hooks.intercept {
            let current = to_client.as_deref().unwrap_or(raw);
            match q.hold(Kind::Response, scheme, host, port, method, path, current).await {
                Decision::Forward(None) => {}
                Decision::Forward(Some(edited)) => {
                    if edited != current {
                        changes.push(change("response", "intercept", INTERCEPT_LABEL.into()));
                    }
                    to_client = Some(edited);
                }
                Decision::Drop => return None,
            }
        }
        // Edits that end where they began leave nothing to record (except a hook's bypass or failure notes).
        if to_client.as_deref() == Some(raw) || !changes.iter().any(|c| !is_note(c)) {
            changes.retain(is_note);
            return Some(ResponseEdit { bytes: None, changes, blocked: None });
        }
        Some(ResponseEdit { bytes: to_client, changes, blocked: None })
    }

    /// Serves requests on one client connection until it closes.
    async fn serve_http<S: Io + 'static>(
        &self,
        mut client: Conn<S>,
        scheme: &str,
        tunnel_target: Option<(String, u16)>,
        mut first_head: Option<Vec<u8>>,
        ctx: Ctx,
    ) -> Result<()> {
        loop {
            let head_raw = match first_head.take() {
                Some(h) => h,
                None => match client.read_head().await? {
                    Some(h) => h,
                    None => return Ok(()),
                },
            };
            let head = pm_http::parse_request_head(&head_raw)?;
            let mut target = resolve_target(&head, &head_raw, scheme, tunnel_target.as_ref(), ctx.orig)?;
            // A request that names its own target (absolute-form) is not tied to where the client was going.
            let pin = if pm_http::split_absolute_target(&head.target).is_some() { None } else { ctx.pin() };
            // ProxyMind's own setup page (the reserved host, or this listener's own address): answered here,
            // never forwarded, never recorded, and not touched by rules or the intercept queue.
            if setup_page::is_local(&target.host, target.port, ctx.me) {
                let kind = head.body_kind()?;
                client.read_body(kind).await?;
                let resp = setup_page::respond(&self.ca, &head.method, &target.path, ctx.me);
                client.io.write_all(&resp).await?;
                client.io.flush().await?;
                if head.wants_close() {
                    let _ = client.io.shutdown().await;
                    return Ok(());
                }
                continue;
            }
            if let Some(r) = &ctx.redirect {
                target.host.clone_from(&r.host);
                target.port = r.port;
                if r.force_tls {
                    target.scheme = "https".into();
                }
            }
            // A client that asked to wait for 100 Continue would wait for
            // the full body to reach the server first; answer it ourselves.
            let kind = head.body_kind()?;
            if head.version == "HTTP/1.1"
                && kind != BodyKind::None
                && pm_http::header(&head.headers, "expect")
                    .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case(b"100-continue"))
            {
                client.io.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await?;
                client.io.flush().await?;
            }
            let body = client.read_body(kind).await?;
            let mut request = target.head_raw.clone();
            request.extend_from_slice(&body);

            let (mut request, method, path, edits) = match self
                .before_send(&target.scheme, &target.host, target.port, request, &head.method, &target.path)
                .await
            {
                Ok(r) => r,
                Err(msg) => {
                    let resp = format!(
                        "HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                        msg.len()
                    );
                    let _ = client.io.write_all(resp.as_bytes()).await;
                    let _ = client.io.shutdown().await;
                    return Ok(());
                }
            };

            // WebSocket interception: open without compression so messages
            // can be edited (only while the user has it turned on).
            let mut ws_hold = None;
            if let Some(q) = &self.hooks.intercept
                && pm_http::header(&head.headers, "upgrade")
                    .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case(b"websocket"))
                && q.wants_websocket(&target.scheme, &target.host, target.port, &path)
            {
                request = pm_http::remove_header(&request, "sec-websocket-extensions");
                ws_hold = Some(ws_relay::WsHold {
                    queue: q.clone(),
                    scheme: target.scheme.clone(),
                    host: target.host.clone(),
                    port: target.port,
                    path: path.clone(),
                });
            }

            let started = Instant::now();
            let ep = Endpoint::new(&target.scheme, &target.host, target.port).with_pin(pin);
            let guard = self.loop_guard(&ctx.me, &target.host, target.port);
            let check = guard.as_ref().map(|g| g as pm_replay::AddrCheck<'_>);
            let mut record = NewExchange {
                client_addr: ctx.peer.map(|ip| ip.to_string()),
                ts_ms: now_ms(),
                duration_ms: None,
                source: "proxy".into(),
                actor_id: "human:local".into(),
                scheme: target.scheme.clone(),
                host: target.host.clone(),
                port: target.port,
                method: method.clone(),
                path: path.clone(),
                status: None,
                request,
                response: None,
                error: None,
                identity: None,
                hypothesis_id: None,
                ..Default::default()
            };
            edits.note_on(&mut record);

            let buffered = pm_http::h3text::is_multiplexed_request(&record.request)
                || self.buffers_response(&target.scheme, &target.host, target.port, &path);
            if !buffered {
                let start =
                    match self.sender.send_start_pooled(&ep, &record.request, &method, check, HEAD_TIMEOUT).await {
                        Ok(start) => start,
                        Err(e) => return self.bad_gateway(client, &target.host, target.port, record, started, e).await,
                    };
                if let Some(sent) = &start.sent {
                    record.request.clone_from(sent);
                }
                record.status = Some(start.head.status);
                // A response hook needs the whole message: hold it back (up to 8 MB) while one matches.
                let hook_target = HookTarget {
                    scheme: &target.scheme,
                    host: &target.host,
                    port: target.port,
                    method: &method,
                    path: &path,
                };
                let mut holding = false;
                if let Some(h) = self.hooks.plugin_hooks.as_ref().filter(|h| h.wants(HookKind::Response))
                    && h.may_apply(HookKind::Response, &hook_target, &start.raw_head)
                {
                    let why = if start.head.status == 101 {
                        Some("WebSocket and other upgraded connections bypass hooks")
                    } else if message_content_type(&start.raw_head).as_deref() == Some("text/event-stream") {
                        Some("streamed (server-sent events) responses bypass hooks")
                    } else {
                        match start.head.body_kind(&method) {
                            Ok(BodyKind::UntilClose) => Some("streamed responses bypass hooks"),
                            Ok(BodyKind::ContentLength(n)) if n > HOOK_MAX as u64 => Some("message over 8 MB"),
                            _ => None,
                        }
                    };
                    match why {
                        Some(why) => record.changes.extend(hook_changes(
                            "response",
                            h.skipped(HookKind::Response, &hook_target, &start.raw_head, why),
                        )),
                        None => holding = true,
                    }
                }
                if !holding {
                    client.io.write_all(&start.raw_head).await?;
                }
                if start.head.status == 101 {
                    client.io.flush().await?;
                    record.duration_ms = Some(started.elapsed().as_millis() as i64);
                    record.response = Some(start.raw_head);
                    return self.finish_upgrade(client, start.conn, &start.head, record, ws_hold).await;
                }
                let server_close = start.head.wants_close();
                let (mut up, mut body) = (start.conn, start.body);
                let mut capture = start.raw_head;
                let (mut client_gone, mut failed, mut truncated) = (false, false, false);
                loop {
                    let piece = match up.body_chunk(&mut body, BODY_IDLE).await {
                        Ok(Some(p)) => p,
                        Ok(None) => break,
                        Err(e) => {
                            record.error = Some(format!("{e:#}"));
                            failed = true;
                            break;
                        }
                    };
                    let room = RECORD_CAP.saturating_sub(capture.len());
                    truncated |= piece.len() > room;
                    capture.extend_from_slice(&piece[..piece.len().min(room)]);
                    if holding {
                        if capture.len() <= HOOK_MAX {
                            continue;
                        }
                        // Too big for a hook after all: send what was held and stream the rest.
                        holding = false;
                        if let Some(h) = &self.hooks.plugin_hooks {
                            record.changes.extend(hook_changes(
                                "response",
                                h.skipped(HookKind::Response, &hook_target, &capture, "message over 8 MB"),
                            ));
                        }
                        if client.io.write_all(&capture).await.is_err() || client.io.flush().await.is_err() {
                            client_gone = true;
                            break;
                        }
                        continue;
                    }
                    if client.io.write_all(&piece).await.is_err() || client.io.flush().await.is_err() {
                        client_gone = true;
                        break;
                    }
                }
                let mut hook_edit = None;
                if holding {
                    let complete = !failed && !client_gone && body.is_complete();
                    let hooks = self.hooks.plugin_hooks.as_ref().filter(|_| complete);
                    let edit = match hooks {
                        Some(h) => {
                            let run = h.run(HookKind::Response, &hook_target, &capture).await;
                            Some(ResponseEdit::from_run(run, &capture))
                        }
                        None => None,
                    };
                    if let Some(msg) = edit.as_ref().and_then(|e| e.blocked.clone()) {
                        record.duration_ms = Some(started.elapsed().as_millis() as i64);
                        record.response = Some(capture);
                        if let Some(e) = edit {
                            e.note_on(&mut record);
                        }
                        let resp = format!(
                            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                            msg.len()
                        );
                        let _ = client.io.write_all(resp.as_bytes()).await;
                        let _ = client.io.shutdown().await;
                        self.recorder.record(record);
                        return Ok(());
                    }
                    let out = edit.as_ref().and_then(|e| e.bytes.as_deref()).unwrap_or(&capture);
                    if client.io.write_all(out).await.is_err() || client.io.flush().await.is_err() {
                        client_gone = true;
                    }
                    hook_edit = edit;
                }
                if record.error.is_none() {
                    record.error = body.cut_short.clone();
                }
                if truncated {
                    let note = format!(
                        "history keeps the first {} MB of this response ({} body bytes in all)",
                        RECORD_CAP >> 20,
                        body.read
                    );
                    record.error = Some(record.error.map_or(note.clone(), |e| format!("{e}; {note}")));
                }
                if client_gone && record.error.is_none() {
                    record.error = Some(format!("the browser closed the connection after {} body bytes", body.read));
                }
                record.duration_ms = Some(started.elapsed().as_millis() as i64);
                record.response = Some(capture);
                if let Some(edit) = hook_edit {
                    edit.note_on(&mut record);
                }
                self.recorder.record(record);
                // A complete response leaves the server connection reusable.
                if !client_gone && !failed && !server_close && body.is_complete() && body.kind() != BodyKind::UntilClose
                {
                    self.sender.release(&ep, up);
                }
                let close = client_gone
                    || failed
                    || head.wants_close()
                    || body.kind() == BodyKind::UntilClose
                    || body.cut_short.is_some()
                    || server_close;
                if close {
                    let _ = client.io.shutdown().await;
                    return Ok(());
                }
                continue;
            }

            let result = self.sender.send(&ep, &record.request, &method, check).await;
            record.duration_ms = Some(started.elapsed().as_millis() as i64);
            match result {
                Ok(resp) => {
                    if let Some(sent) = &resp.sent {
                        record.request = sent.clone();
                    }
                    // Rules and intercept apply to responses too. The project
                    // keeps the server's response, and the copy the browser got beside it.
                    let upgraded = matches!(resp.conn, AfterResponse::Upgraded(_));
                    let mut to_client = None;
                    let mut edit = None;
                    if !upgraded {
                        match self
                            .before_respond(&target.scheme, &target.host, target.port, &method, &path, &resp.raw)
                            .await
                        {
                            Some(e) if e.blocked.is_some() => {
                                let msg = e.blocked.clone().unwrap_or_default();
                                record.status = Some(resp.head.status);
                                record.response = Some(resp.raw);
                                e.note_on(&mut record);
                                self.recorder.record(record);
                                let resp = format!(
                                    "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
                                    msg.len()
                                );
                                let _ = client.io.write_all(resp.as_bytes()).await;
                                let _ = client.io.shutdown().await;
                                return Ok(());
                            }
                            Some(e) => {
                                to_client.clone_from(&e.bytes);
                                edit = Some(e);
                            }
                            None => {
                                record.status = Some(resp.head.status);
                                record.response = Some(resp.raw);
                                self.recorder.record(record);
                                let _ = client.io.shutdown().await;
                                return Ok(());
                            }
                        }
                    }
                    // An HTTP/1.1 client can't read an HTTP/2 or HTTP/3 response (the
                    // request was edited to that version in the intercept queue).
                    if pm_http::h3text::is_multiplexed_response(to_client.as_deref().unwrap_or(&resp.raw)) {
                        to_client = pm_http::h2text::to_http1_response(to_client.as_deref().unwrap_or(&resp.raw));
                    }
                    client.io.write_all(to_client.as_deref().unwrap_or(&resp.raw)).await?;
                    client.io.flush().await?;
                    let close = head.wants_close()
                        || resp.head.wants_close()
                        || matches!(resp.conn, AfterResponse::ClosedAfterBody);
                    record.status = Some(resp.head.status);
                    record.error = resp.cut_short.clone();
                    record.response = Some(resp.raw);
                    if let Some(edit) = edit {
                        edit.note_on(&mut record);
                    }
                    if let AfterResponse::Upgraded(up) = resp.conn {
                        return self.finish_upgrade(client, up, &resp.head, record, ws_hold).await;
                    }
                    self.recorder.record(record);
                    if close {
                        let _ = client.io.shutdown().await;
                        return Ok(());
                    }
                }
                Err(e) => return self.bad_gateway(client, &target.host, target.port, record, started, e).await,
            }
        }
    }

    /// Whether a response must be read whole before the browser gets it:
    /// a response rule may change it, or the intercept queue holds it.
    pub(crate) fn buffers_response(&self, scheme: &str, host: &str, port: u16, path: &str) -> bool {
        self.hooks.rewrite.as_ref().is_some_and(|r| r.has_response_rules())
            || self.hooks.intercept.as_ref().is_some_and(|q| q.wants(Kind::Response, scheme, host, port, path))
    }

    /// Tells the browser the target couldn't be reached, and records why.
    async fn bad_gateway<S: Io + 'static>(
        &self,
        mut client: Conn<S>,
        host: &str,
        port: u16,
        mut record: NewExchange,
        started: Instant,
        e: anyhow::Error,
    ) -> Result<()> {
        let msg = format!("ProxyMind could not reach {host}:{port}: {e:#}");
        tracing::warn!("{msg}");
        let resp = format!(
            "HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{msg}",
            msg.len()
        );
        let _ = client.io.write_all(resp.as_bytes()).await;
        let _ = client.io.shutdown().await;
        record.duration_ms = Some(started.elapsed().as_millis() as i64);
        record.error = Some(format!("{e:#}"));
        self.recorder.record(record);
        Ok(())
    }

    /// After `101 Switching Protocols`: relay WebSocket messages (logging
    /// each one), or pass any other protocol through byte for byte.
    async fn finish_upgrade<S: Io + 'static>(
        &self,
        mut client: Conn<S>,
        mut up: Conn<Box<dyn Io>>,
        head: &ResponseHead,
        record: NewExchange,
        ws_hold: Option<ws_relay::WsHold>,
    ) -> Result<()> {
        let is_ws = pm_http::header(&head.headers, "upgrade")
            .is_some_and(|v| v.trim_ascii().eq_ignore_ascii_case(b"websocket"));
        if is_ws {
            let deflate = ws_relay::Deflate::from_response(&head.headers);
            let key = self.recorder.record_upgrade(record);
            let recorder = self.recorder.clone();
            ws_relay::relay(client.io, client.buf, up.io, up.buf, deflate, ws_hold, recorder, key).await;
            return Ok(());
        }
        self.recorder.record(record);
        if !up.buf.is_empty() {
            client.io.write_all(&up.buf).await?;
        }
        if !client.buf.is_empty() {
            up.io.write_all(&client.buf).await?;
        }
        let _ = tokio::io::copy_bidirectional(&mut client.io, &mut up.io).await;
        Ok(())
    }
}

/// The server name from a ClientHello the client has sent, without reading it.
async fn peek_sni(tcp: &TcpStream) -> Option<String> {
    let mut buf = vec![0u8; 16 * 1024 + 5];
    let deadline = Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let n = tcp.peek(&mut buf).await.ok()?;
        match pm_tls::peek_client_hello(&buf[..n]) {
            pm_tls::Hello::Sni(name) => return name,
            pm_tls::Hello::NotHello => return None,
            pm_tls::Hello::Incomplete if n == buf.len() || Instant::now() > deadline => return None,
            pm_tls::Hello::Incomplete => tokio::time::sleep(std::time::Duration::from_millis(10)).await,
        }
    }
}

/// The label of a change made by hand in the intercept queue.
const INTERCEPT_LABEL: &str = "intercept editor";

fn change(phase: &str, by: &str, name: String) -> pm_store::Change {
    pm_store::Change { phase: phase.into(), by: by.into(), name, note: None }
}

/// Hook notes as `changes` entries (`by: "hook"`).
fn hook_changes(phase: &str, notes: Vec<pm_plugin::hooks::Note>) -> Vec<pm_store::Change> {
    notes
        .into_iter()
        .map(|n| pm_store::Change { phase: phase.into(), by: "hook".into(), name: n.name, note: n.note })
        .collect()
}

/// A hook entry that only says the hook was bypassed or failed: the message was not changed.
fn is_note(c: &pm_store::Change) -> bool {
    c.by == "hook" && c.note.as_deref().is_some_and(|n| n.starts_with("bypassed:") || n.starts_with("failed:"))
}

/// What rules or the intercept queue did to a request before it was sent.
#[derive(Default)]
pub(crate) struct Edits {
    /// The request as received, when it was changed.
    original: Option<Vec<u8>>,
    changes: Vec<pm_store::Change>,
}

impl Edits {
    /// Notes them on the record, which holds the request as sent to the server.
    fn note_on(self, record: &mut NewExchange) {
        record.request_original = self.original;
        record.changes.extend(self.changes);
    }
}

/// What rules or the intercept queue did to a response before the client got it.
pub(crate) struct ResponseEdit {
    /// What the client gets instead of the server's response; None when it is unchanged.
    bytes: Option<Vec<u8>>,
    changes: Vec<pm_store::Change>,
    /// A hook failed with `on_error: drop`: answer the client with a 502 saying this instead of the response.
    blocked: Option<String>,
}

impl ResponseEdit {
    /// What response hooks did to `raw` (when no rule or intercept step ran before them).
    fn from_run(run: pm_plugin::hooks::Run, raw: &[u8]) -> ResponseEdit {
        let mut changes = hook_changes("response", run.notes);
        let blocked = run.block.map(|b| {
            changes.retain(is_note);
            format!("ProxyMind blocked this response: plugin hook {} failed ({}).", b.name, b.why)
        });
        let bytes = run.bytes.filter(|b| b != raw && blocked.is_none());
        if bytes.is_none() {
            changes.retain(is_note);
        }
        ResponseEdit { bytes, changes, blocked }
    }

    /// Notes the change on the record, whose `response` keeps the server's bytes: the copy the client got goes
    /// next to it.
    fn note_on(self, record: &mut NewExchange) {
        if let Some(sent) = self.bytes.filter(|_| self.changes.iter().any(|c| !is_note(c))) {
            record.response_delivered = Some(sent);
        }
        record.changes.extend(self.changes);
    }
}

/// Where a request goes, and the head bytes to send there.
struct Target {
    scheme: String,
    host: String,
    port: u16,
    path: String,
    head_raw: Vec<u8>,
}

fn resolve_target(
    head: &RequestHead,
    head_raw: &[u8],
    tunnel_scheme: &str,
    tunnel_target: Option<&(String, u16)>,
    orig: Option<SocketAddr>,
) -> Result<Target> {
    // Absolute-form (`GET http://host/path`): sent by browsers to a plain
    // HTTP proxy. Servers expect origin-form, so rewrite only the target.
    if let Some((scheme, authority, path)) = pm_http::split_absolute_target(&head.target) {
        let default_port = if scheme.eq_ignore_ascii_case("https") { 443 } else { 80 };
        let (host, port) =
            pm_http::split_host_port(authority, default_port).ok_or_else(|| anyhow!("bad host in target"))?;
        let head_raw = pm_http::replace_request_target(head_raw, path).ok_or_else(|| anyhow!("bad request line"))?;
        return Ok(Target { scheme: scheme.to_ascii_lowercase(), host, port, path: path.to_string(), head_raw });
    }
    // Origin-form inside a CONNECT tunnel: the tunnel says where it goes.
    if let Some((host, port)) = tunnel_target {
        return Ok(Target {
            scheme: tunnel_scheme.to_string(),
            host: host.clone(),
            port: *port,
            path: head.target.clone(),
            head_raw: head_raw.to_vec(),
        });
    }
    // Origin-form without a tunnel (transparent proxying): use the Host header. A redirected connection also
    // knows where it was going: that port wins, and the address stands in for a missing Host header.
    let default_port = orig.map_or(if tunnel_scheme == "https" { 443 } else { 80 }, |o| o.port());
    let (host, port) = match pm_http::header(&head.headers, "host") {
        Some(h) => {
            let (host, port) = pm_http::split_host_port(std::str::from_utf8(h)?.trim(), default_port)
                .ok_or_else(|| anyhow!("bad Host header"))?;
            (host, orig.map_or(port, |o| o.port()))
        }
        None => match orig {
            Some(o) => (o.ip().to_string(), o.port()),
            None => bail!("request has no Host header"),
        },
    };
    Ok(Target { scheme: tunnel_scheme.into(), host, port, path: head.target.clone(), head_raw: head_raw.to_vec() })
}

#[cfg(test)]
mod recorder_tests {
    use super::*;

    fn exchange(i: usize) -> NewExchange {
        NewExchange {
            client_addr: None,
            ts_ms: i as i64,
            duration_ms: Some(1),
            source: "proxy".into(),
            actor_id: "human:local".into(),
            scheme: "http".into(),
            host: "rec.test".into(),
            port: 80,
            method: "GET".into(),
            path: format!("/{i}"),
            status: Some(200),
            // Not valid UTF-8, and not trimmed or normalised anywhere on the way.
            request: [format!("GET /{i} HTTP/1.1\r\nHost: rec.test\r\n\r\n").into_bytes(), vec![0, 255, 13, 10]]
                .concat(),
            response: Some(
                [b"HTTP/1.1 200 OK\r\n\r\n".to_vec(), format!("body {i}").into_bytes(), vec![0, 254]].concat(),
            ),
            error: None,
            identity: None,
            hypothesis_id: None,
            ..Default::default()
        }
    }

    fn project(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("pm-recorder-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        (dir.join("p.pmproj"), dir)
    }

    #[test]
    fn shared_recorder_writes_every_record_in_order_in_batches() {
        const N: usize = 5000;
        let (path, dir) = project("order");
        let handle = Arc::new(StoreHandle::new(Store::open(&path).unwrap()));
        let (rec, join) = Recorder::spawn_shared(handle.clone());
        // Two producers, so records interleave, but each producer's own order must hold.
        let producers: Vec<_> = (0..2)
            .map(|p| {
                let rec = rec.clone();
                std::thread::spawn(move || {
                    for i in (p..N).step_by(2) {
                        rec.record(exchange(i));
                    }
                })
            })
            .collect();
        for p in producers {
            p.join().unwrap();
        }
        let stats = rec.stats.clone();
        drop(rec);
        join.join().unwrap(); // drains the queue before returning
        assert_eq!(stats.lost.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(stats.written.load(std::sync::atomic::Ordering::Relaxed), N as u64);
        let batches = stats.batches.load(std::sync::atomic::Ordering::Relaxed);
        assert!(batches >= 1 && batches < N as u64 / 4, "records were batched: {batches} transactions for {N}");

        let rows = handle.read(|s| {
            assert_eq!(s.count_exchanges().unwrap(), N as i64);
            (1..=N as i64).map(|id| s.get_exchange(id).unwrap().unwrap()).collect::<Vec<_>>()
        });
        assert_eq!(rows.len(), N, "nothing lost");
        for p in 0..2usize {
            let mine: Vec<usize> = rows.iter().map(|r| r.summary.ts_ms as usize).filter(|t| t % 2 == p).collect();
            assert_eq!(mine, (p..N).step_by(2).collect::<Vec<_>>(), "producer {p}'s records stay in order");
        }
        for r in &rows {
            let want = exchange(r.summary.ts_ms as usize);
            assert_eq!(r.request, want.request, "request bytes exactly as recorded");
            assert_eq!(r.response, want.response, "response bytes exactly as recorded");
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn shared_recorder_links_websocket_messages_across_and_within_batches() {
        let (path, dir) = project("ws");
        let handle = Arc::new(StoreHandle::new(Store::open(&path).unwrap()));
        let reported = Arc::new(parking_lot::Mutex::new(Vec::<Vec<i64>>::new()));
        let log = reported.clone();
        handle.set_on_ws_messages(Box::new(move |rows| log.lock().push(rows.iter().map(|r| r.exchange_id).collect())));
        let (rec, join) = Recorder::spawn_shared(handle.clone());
        let msg = |tag: u8| NewWsMessage {
            exchange_id: -1,
            ts_ms: tag as i64,
            from_client: true,
            opcode: 1,
            len: 1,
            payload: vec![tag],
            truncated: false,
            compressed: false,
        };
        // Two sockets whose messages interleave, with plain exchanges between them; some arrive in a batch with
        // their exchange, some after it was committed (the sleep forces a batch boundary).
        let a = rec.record_upgrade(exchange(0));
        rec.record_ws(a, msg(1));
        rec.record(exchange(1));
        let b = rec.record_upgrade(exchange(2));
        rec.record_ws(b, msg(2));
        rec.record_ws(a, msg(3));
        while rec.written_records() < 6 {
            std::thread::sleep(Duration::from_millis(5));
        }
        rec.record_ws(b, msg(4));
        rec.record_ws(a, msg(5));
        rec.ws_done(a);
        rec.record_ws(a, msg(99)); // after done: its key is gone, so it is dropped
        let filtered = rec.record_upgrade(exchange(3));
        rec.set_filter(Some(Arc::new(|_| false)));
        let dropped = rec.record_upgrade(exchange(4)); // filtered out
        rec.record_ws(dropped, msg(98));
        rec.ws_done(b);
        let _ = filtered;
        drop(rec);
        join.join().unwrap();
        handle.read(|s| {
            let all = s.search_exchanges(&pm_store::HistoryFilter::default()).unwrap();
            assert_eq!(all.len(), 4, "the filtered exchange is not stored");
            let id_of = |ts: i64| all.iter().find(|r| r.ts_ms == ts).unwrap().id;
            let payloads = |id: i64| -> Vec<u8> {
                s.ws_messages(id, None, 100).unwrap().iter().flat_map(|m| m.payload.clone()).collect()
            };
            assert_eq!(payloads(id_of(0)), [1, 3, 5]);
            assert_eq!(payloads(id_of(2)), [2, 4]);
            assert!(payloads(id_of(1)).is_empty() && payloads(id_of(3)).is_empty());
            // Seven messages were stored in several batches; each batch reports an exchange at most once.
            let batches = reported.lock();
            assert!(batches.iter().all(|b| b.len() == b.iter().collect::<std::collections::HashSet<_>>().len()));
            let flat: std::collections::HashSet<i64> = batches.iter().flatten().copied().collect();
            assert_eq!(flat, [id_of(0), id_of(2)].into_iter().collect());
        });
        let _ = std::fs::remove_dir_all(dir);
    }
}
