//! Where the project server listens and how it answers (ADR-0022, "Transport for the project server").
//!
//! * [`plan`] is the **pure decision** made before anything is bound: which combinations of listen address, TLS and
//!   reverse proxy are allowed, and what the public origin, the allowed host names and the allowed origins are. The
//!   CLI calls it and refuses to start on an error; nothing else decides this.
//! * [`TlsListener`] wraps a TCP listener so that `axum::serve` gets established TLS connections. Handshakes run in
//!   their own tasks with a timeout, so a client that stalls or fails a handshake never blocks or ends the accept loop.
//! * [`serve_app`] serves the router with the peer address attached to every request (`ConnectInfo`), over TLS or not,
//!   under [`ConnectionLimits`]: a header-read time, an idle time for keep-alive connections and a write-progress time (F-37).

use std::convert::Infallible;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use axum::Router;
use axum::extract::ConnectInfo;
use axum::serve::{Listener, ListenerExt};
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use hyper_util::server::conn::auto::Builder;
use pm_core::allow::{Admit, ClientFilter};
use pm_tls::ServerConfig;
use pm_tls::TlsAcceptor;
use pm_tls::server::ServerTlsStream;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc};
use tokio::task::JoinHandle;
use tower_service::Service;

/// How the server gets its TLS certificate (or that it has none).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsKind {
    /// Plain HTTP: loopback only.
    None,
    /// The operator's certificate and key (`--tls-cert`, `--tls-key`).
    Own,
    /// A self-signed certificate that clients pin (`--tls-self-signed`).
    SelfSigned,
}

/// What the operator asked for.
#[derive(Debug, Clone)]
pub struct ListenInput<'a> {
    pub listen: SocketAddr,
    pub tls: TlsKind,
    /// A reverse proxy terminates TLS in front of this server.
    pub behind_proxy: bool,
    /// The proxy's addresses; `X-Forwarded-*` are believed only from these peers.
    pub trusted_proxies: &'a [IpAddr],
    /// `--public-url`: the address people type, e.g. `https://pm.example.com`.
    pub public_url: Option<&'a str>,
    /// `--allowed-host`: more `Host` names to answer to.
    pub extra_hosts: &'a [String],
}

/// What the server will do, decided once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ListenPlan {
    pub tls: TlsKind,
    pub behind_proxy: bool,
    pub trusted_proxies: Vec<IpAddr>,
    /// The main origin (`https://pm.example.com`, no path), for printed URLs.
    pub public_origin: String,
    /// Every `Origin` a browser may send on a state-changing request (normalised).
    pub allowed_origins: Vec<String>,
    /// Lower-case `Host` names (no port, no brackets) the server answers to.
    pub allowed_hosts: Vec<String>,
    /// Send `Strict-Transport-Security` (when the request came in over TLS): an own certificate or a proxy, never a
    /// self-signed one.
    pub hsts: bool,
}

/// Why a combination is refused. Each message says what to change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ListenError {
    PlainBeyondLoopback(SocketAddr),
    TlsAndProxy,
    ProxyNotPrivate(SocketAddr),
    NoTrustedProxy,
    TrustedWithoutProxy,
    PublicUrlRequired,
    BadPublicUrl(String),
    PublicUrlNotHttps,
    PublicUrlNotPlain,
}

impl std::fmt::Display for ListenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::PlainBeyondLoopback(a) => write!(
                f,
                "refusing to listen on {a} without TLS: use --tls-cert and --tls-key, --tls-self-signed, or \
                 --behind-proxy behind a reverse proxy that terminates TLS (plain HTTP is for loopback only)"
            ),
            Self::TlsAndProxy => f.write_str(
                "--behind-proxy means the proxy terminates TLS; do not combine it with --tls-cert or --tls-self-signed",
            ),
            Self::ProxyNotPrivate(a) => write!(
                f,
                "--behind-proxy must listen on a loopback or private address (the proxy reaches it there), not {a}"
            ),
            Self::NoTrustedProxy => f.write_str(
                "--behind-proxy needs --trusted-proxy <IP> (the reverse proxy's address); forwarded headers are \
                 believed only from it",
            ),
            Self::TrustedWithoutProxy => f.write_str("--trusted-proxy only makes sense with --behind-proxy"),
            Self::PublicUrlRequired => f.write_str(
                "--public-url is required here: browsers must send an Origin that matches it (for example \
                 --public-url https://pm.example.com)",
            ),
            Self::BadPublicUrl(why) => write!(f, "--public-url is not usable: {why}"),
            Self::PublicUrlNotHttps => {
                f.write_str("--public-url must be https when the server uses TLS or sits behind a TLS proxy")
            }
            Self::PublicUrlNotPlain => f.write_str("--public-url must be http when the server listens without TLS"),
        }
    }
}

impl std::error::Error for ListenError {}

/// `https://Host:443/` -> `https://host`: the form an `Origin` header has. `None` when it is not an http(s) origin.
pub fn normalise_origin(text: &str) -> Option<String> {
    let url = url::Url::parse(text.trim()).ok()?;
    if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() || !url.username().is_empty() {
        return None;
    }
    Some(url.origin().ascii_serialization())
}

fn is_private(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
        IpAddr::V6(v6) => {
            v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

fn host_of(url: &url::Url) -> String {
    url.host_str().unwrap_or_default().trim_matches(['[', ']']).to_ascii_lowercase()
}

/// The decision. Pure: no sockets, no files.
pub fn plan(input: &ListenInput<'_>) -> Result<ListenPlan, ListenError> {
    let ListenInput { listen, tls, behind_proxy, trusted_proxies, public_url, extra_hosts } = input.clone();
    let loopback = listen.ip().to_canonical().is_loopback();
    if behind_proxy && tls != TlsKind::None {
        return Err(ListenError::TlsAndProxy);
    }
    if behind_proxy {
        if listen.ip().is_unspecified() || !is_private(listen.ip()) {
            return Err(ListenError::ProxyNotPrivate(listen));
        }
        if trusted_proxies.is_empty() {
            return Err(ListenError::NoTrustedProxy);
        }
        // Browsers reach the server through the proxy's name, which only the operator knows.
        if public_url.is_none() {
            return Err(ListenError::PublicUrlRequired);
        }
    } else {
        if !trusted_proxies.is_empty() {
            return Err(ListenError::TrustedWithoutProxy);
        }
        if tls == TlsKind::None && !loopback {
            return Err(ListenError::PlainBeyondLoopback(listen));
        }
    }
    let secure = behind_proxy || tls != TlsKind::None;
    let scheme = if secure { "https" } else { "http" };

    let (public_origin, mut allowed_origins, mut allowed_hosts) = match public_url {
        Some(text) => {
            let url = url::Url::parse(text).map_err(|e| ListenError::BadPublicUrl(e.to_string()))?;
            let origin =
                normalise_origin(text).ok_or_else(|| ListenError::BadPublicUrl("not an http(s) address".into()))?;
            if !matches!(url.path(), "" | "/") || url.query().is_some() || url.fragment().is_some() {
                return Err(ListenError::BadPublicUrl(
                    "give the address without a path, e.g. https://pm.example.com".into(),
                ));
            }
            match (url.scheme(), secure) {
                ("http", true) => return Err(ListenError::PublicUrlNotHttps),
                ("https", false) => return Err(ListenError::PublicUrlNotPlain),
                _ => {}
            }
            (origin.clone(), vec![origin], vec![host_of(&url)])
        }
        None => {
            if !loopback {
                return Err(ListenError::PublicUrlRequired);
            }
            let port = listen.port();
            let origins: Vec<String> = ["127.0.0.1", "localhost", "[::1]"]
                .iter()
                .filter_map(|h| normalise_origin(&format!("{scheme}://{h}:{port}")))
                .collect();
            let main = if listen.ip().is_ipv6() {
                format!("{scheme}://[::1]:{port}")
            } else {
                format!("{scheme}://127.0.0.1:{port}")
            };
            let main = normalise_origin(&main).unwrap_or(main);
            (main, origins, vec!["localhost".into(), "127.0.0.1".into(), "::1".into()])
        }
    };
    // A browser that reaches the server by another allowed name sends that name in `Origin`; same scheme and port as
    // the public origin.
    let public_port = url::Url::parse(&public_origin).ok().and_then(|u| u.port_or_known_default());
    for h in extra_hosts {
        let h = h.trim().trim_matches(['[', ']']).to_ascii_lowercase();
        if !h.is_empty() && !allowed_hosts.contains(&h) {
            let shown = if h.contains(':') { format!("[{h}]") } else { h.clone() };
            if let Some(o) = public_port.and_then(|port| normalise_origin(&format!("{scheme}://{shown}:{port}")))
                && !allowed_origins.contains(&o)
            {
                allowed_origins.push(o);
            }
            allowed_hosts.push(h);
        }
    }
    Ok(ListenPlan {
        tls,
        behind_proxy,
        trusted_proxies: trusted_proxies.iter().map(|i| i.to_canonical()).collect(),
        public_origin,
        allowed_origins,
        allowed_hosts,
        hsts: behind_proxy || tls == TlsKind::Own,
    })
}

impl ListenPlan {
    /// The relying party for passkeys (ADR-0022 step 7): the **host name of the public origin** is the RP id, and the
    /// origins a browser may report are the allowed origins whose host is that name (or a subdomain of it).
    ///
    /// A WebAuthn RP id must be a domain name, never an IP address, so a plan whose public origin is an IP address
    /// has no passkeys, with one exception: a loopback-only server started without `--public-url` offers
    /// `localhost` (browsers treat it as a secure context), so a first look works at `http://localhost:7777`.
    /// `Err` says why there is none and what to change.
    pub fn passkey_rp(&self) -> Result<pm_accounts::webauthn::RelyingParty, String> {
        use url::Host;
        let host_of = |origin: &str| -> Option<Host<String>> {
            url::Url::parse(origin).ok().and_then(|u| u.host().map(|h| h.to_owned()))
        };
        let id = match host_of(&self.public_origin) {
            Some(Host::Domain(d)) => d.to_ascii_lowercase(),
            _ => {
                let has_localhost = self
                    .allowed_origins
                    .iter()
                    .any(|o| matches!(host_of(o), Some(Host::Domain(d)) if d.eq_ignore_ascii_case("localhost")));
                if has_localhost {
                    "localhost".to_string()
                } else {
                    return Err("passkeys need a host name, not an IP address: start the server with --public-url \
                         https://<a host name>"
                        .into());
                }
            }
        };
        let origins: Vec<String> = self
            .allowed_origins
            .iter()
            .filter(|o| match host_of(o) {
                Some(Host::Domain(d)) => {
                    let d = d.to_ascii_lowercase();
                    d == id || d.ends_with(&format!(".{id}"))
                }
                _ => false,
            })
            .cloned()
            .collect();
        Ok(pm_accounts::webauthn::RelyingParty { id, name: "ProxyMind".into(), origins })
    }

    /// The names a self-signed certificate must cover: every allowed host, and the address bound when it is a
    /// specific one.
    pub fn certificate_names(&self, listen: SocketAddr) -> Vec<String> {
        let mut names = self.allowed_hosts.clone();
        if !listen.ip().is_unspecified() {
            let ip = listen.ip().to_string();
            if !names.contains(&ip) {
                names.push(ip);
            }
        }
        names
    }
}

// ---- the TLS listener ------------------------------------------------------------------------------------------

/// A handshake that has not finished after this long is dropped.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Handshakes in flight at once; further connections wait in the kernel's backlog until one finishes.
const MAX_HANDSHAKES: usize = 256;

/// Accepts TCP connections, completes their TLS handshakes in separate tasks and hands the established streams to
/// `axum::serve`. A failed or stalled handshake is logged at debug level and forgotten; the loop goes on.
pub struct TlsListener {
    rx: mpsc::Receiver<(ServerTlsStream<TcpStream>, SocketAddr)>,
    local: SocketAddr,
    task: JoinHandle<()>,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, config: Arc<ServerConfig>) -> io::Result<Self> {
        let local = tcp.local_addr()?;
        let (tx, rx) = mpsc::channel(64);
        let acceptor = TlsAcceptor::from(config);
        let permits = Arc::new(Semaphore::new(MAX_HANDSHAKES));
        let task = tokio::spawn(async move {
            loop {
                // Wait for a free handshake slot before taking the next connection.
                let Ok(permit) = permits.clone().acquire_owned().await else { return };
                let (stream, peer) = match tcp.accept().await {
                    Ok(x) => x,
                    Err(e) => {
                        if !matches!(
                            e.kind(),
                            io::ErrorKind::ConnectionAborted
                                | io::ErrorKind::ConnectionRefused
                                | io::ErrorKind::ConnectionReset
                        ) {
                            tracing::error!("accept error: {e}");
                            tokio::time::sleep(Duration::from_millis(200)).await;
                        }
                        continue;
                    }
                };
                let _ = stream.set_nodelay(true);
                let (acceptor, tx) = (acceptor.clone(), tx.clone());
                tokio::spawn(async move {
                    let _permit = permit;
                    match tokio::time::timeout(HANDSHAKE_TIMEOUT, acceptor.accept(stream)).await {
                        Ok(Ok(tls)) => {
                            let _ = tx.send((tls, peer)).await;
                        }
                        Ok(Err(e)) => tracing::debug!("TLS handshake with {peer} failed: {e}"),
                        Err(_) => tracing::debug!("TLS handshake with {peer} timed out"),
                    }
                });
            }
        });
        Ok(Self { rx, local, task })
    }
}

impl Drop for TlsListener {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Listener for TlsListener {
    type Io = ServerTlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(x) => x,
            // The accept task is gone (it only ends when the listener is dropped); never hand out anything again.
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local)
    }
}

// ---- the client allow-list ---------------------------------------------------------------------------------------

/// A plain TCP listener that drops clients its [`ClientFilter`] does not admit, at accept, before a byte is read or
/// written (threat model F-4). `proxymind ui` serves its API and UI on one when `--allow-client` is given or the bind
/// address is beyond loopback.
pub struct FilteredListener {
    tcp: TcpListener,
    filter: ClientFilter,
}

impl FilteredListener {
    pub fn new(tcp: TcpListener, filter: ClientFilter) -> Self {
        Self { tcp, filter }
    }
}

impl Listener for FilteredListener {
    type Io = TcpStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            match self.tcp.accept().await {
                Ok((stream, peer)) => {
                    if let Admit::Refused { log } = self.filter.admit(peer.ip().to_canonical()) {
                        if let Some(n) = log {
                            tracing::warn!(
                                listener = ?self.tcp.local_addr().ok(), client = %peer.ip().to_canonical(),
                                refused_since_last_log = n,
                                "connection refused: the client is not in the allowed clients"
                            );
                        }
                        drop(stream);
                        continue;
                    }
                    return (stream, peer);
                }
                Err(e) => {
                    if !matches!(
                        e.kind(),
                        io::ErrorKind::ConnectionAborted
                            | io::ErrorKind::ConnectionRefused
                            | io::ErrorKind::ConnectionReset
                    ) {
                        tracing::error!("accept error: {e}");
                        tokio::time::sleep(Duration::from_secs(1)).await;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

// ---- connection limits -------------------------------------------------------------------------------------------

/// Time limits on a connection, applied before any authentication (threat model F-37). `Duration::ZERO` switches a
/// limit off (for a server whose reverse proxy already enforces its own).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectionLimits {
    /// How long a connection may take to deliver the head of a request: from the moment it connects (or from the first
    /// byte of the next request on a kept-alive HTTP/1 connection) until the request line and headers are complete.
    /// A client that opens a connection and sends nothing, or sends the head slowly, is closed after this long.
    pub header_read: Duration,
    /// How long a connection with no request in flight may stay open (keep-alive), and how long a response may make
    /// no write progress because the client reads nothing. A request being handled, an event stream or a long
    /// download is never "idle": it counts as in flight until its response has been sent. A request body that stops
    /// arriving for this long fails the read.
    pub idle: Duration,
}

impl ConnectionLimits {
    pub const DEFAULT_HEADER_READ: Duration = Duration::from_secs(10);
    pub const DEFAULT_IDLE: Duration = Duration::from_secs(60);
    pub const NONE: Self = Self { header_read: Duration::ZERO, idle: Duration::ZERO };

    pub fn new(header_read: Duration, idle: Duration) -> Self {
        Self { header_read, idle }
    }

    fn tick(&self) -> Duration {
        let shortest = [self.header_read, self.idle].into_iter().filter(|d| !d.is_zero()).min();
        shortest.map_or(Duration::from_secs(1), |d| (d / 8).clamp(Duration::from_millis(10), Duration::from_secs(1)))
    }
}

impl Default for ConnectionLimits {
    fn default() -> Self {
        Self { header_read: Self::DEFAULT_HEADER_READ, idle: Self::DEFAULT_IDLE }
    }
}

/// What the watchdog of one connection knows: bytes read and written, requests in flight, when it last had none.
struct ConnState {
    start: std::time::Instant,
    in_flight: AtomicUsize,
    /// Milliseconds since `start` at which the connection last had no request in flight (0 at the start).
    quiet_since: AtomicU64,
    /// Milliseconds since `start`, plus one, of the first byte read while no request was in flight; 0 when none.
    partial_since: AtomicU64,
    /// Milliseconds since `start`, plus one, from which a write has been waiting; 0 when none is.
    write_blocked_since: AtomicU64,
    requests_seen: AtomicBool,
    http2: AtomicBool,
    first_read: AtomicBool,
}

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

impl ConnState {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            start: std::time::Instant::now(),
            in_flight: AtomicUsize::new(0),
            quiet_since: AtomicU64::new(0),
            partial_since: AtomicU64::new(0),
            write_blocked_since: AtomicU64::new(0),
            requests_seen: AtomicBool::new(false),
            http2: AtomicBool::new(false),
            first_read: AtomicBool::new(true),
        })
    }

    fn now(&self) -> u64 {
        u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn on_read(&self, bytes: &[u8]) {
        if self.first_read.swap(false, Ordering::Relaxed) {
            let n = bytes.len().min(H2_PREFACE.len());
            if bytes[..n] == H2_PREFACE[..n] {
                self.http2.store(true, Ordering::Relaxed);
            }
        }
        if self.in_flight.load(Ordering::Acquire) == 0 {
            let _ = self.partial_since.compare_exchange(0, self.now() + 1, Ordering::AcqRel, Ordering::Relaxed);
        }
    }

    fn enter(self: &Arc<Self>) -> InFlight {
        self.in_flight.fetch_add(1, Ordering::AcqRel);
        self.requests_seen.store(true, Ordering::Relaxed);
        self.partial_since.store(0, Ordering::Release);
        InFlight(self.clone())
    }

    /// Has the connection used up a limit?
    fn expired(&self, limits: &ConnectionLimits) -> bool {
        let now = self.now();
        let over = |since: u64, limit: Duration| {
            !limit.is_zero() && now.saturating_sub(since) >= u64::try_from(limit.as_millis()).unwrap_or(u64::MAX)
        };
        let blocked = self.write_blocked_since.load(Ordering::Acquire);
        if blocked != 0 && over(blocked - 1, limits.idle) {
            return true;
        }
        if self.in_flight.load(Ordering::Acquire) > 0 {
            return false;
        }
        let partial = self.partial_since.load(Ordering::Acquire);
        let h1_partial = partial != 0 && !self.http2.load(Ordering::Relaxed);
        if !self.requests_seen.load(Ordering::Relaxed) {
            // No request yet: the head must arrive within `header_read` of the connection, or of its first byte.
            return over(if h1_partial { partial - 1 } else { 0 }, limits.header_read);
        }
        // A kept-alive HTTP/1 connection that starts a request must finish its head within `header_read`.
        if h1_partial && over(partial - 1, limits.header_read) {
            return true;
        }
        over(self.quiet_since.load(Ordering::Acquire), limits.idle)
    }
}

/// A request in flight: ends when the response (body included) is finished or dropped.
struct InFlight(Arc<ConnState>);

impl Drop for InFlight {
    fn drop(&mut self) {
        if self.0.in_flight.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.0.quiet_since.store(self.0.now(), Ordering::Release);
        }
    }
}

/// A response body that keeps its request in flight until it is finished or dropped. It forwards the size, so a
/// response with a known length keeps its `Content-Length`.
struct Guarded {
    inner: axum::body::Body,
    _guard: InFlight,
}

impl HttpBody for Guarded {
    type Data = axum::body::Bytes;
    type Error = axum::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.inner).poll_frame(cx)
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

/// The connection's stream, reporting what moves through it to its [`ConnState`].
struct Watched<T> {
    inner: T,
    st: Arc<ConnState>,
}

impl<T: AsyncRead + Unpin> AsyncRead for Watched<T> {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let r = Pin::new(&mut self.inner).poll_read(cx, buf);
        if matches!(r, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.st.on_read(&buf.filled()[before..]);
        }
        r
    }
}

impl<T> Watched<T> {
    fn track_write<R>(&self, r: Poll<R>) -> Poll<R> {
        match &r {
            Poll::Pending => {
                let _ = self.st.write_blocked_since.compare_exchange(
                    0,
                    self.st.now() + 1,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                );
            }
            Poll::Ready(_) => self.st.write_blocked_since.store(0, Ordering::Release),
        }
        r
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for Watched<T> {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write(cx, buf);
        self.track_write(r)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        let r = Pin::new(&mut self.inner).poll_flush(cx);
        self.track_write(r)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let r = Pin::new(&mut self.inner).poll_write_vectored(cx, bufs);
        self.track_write(r)
    }

    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
}

/// Serves one connection until it ends or uses up a limit. The request body is cut when it stops arriving for
/// `limits.idle`, and the peer's address is attached to every request.
async fn serve_connection<Io>(io: Io, peer: SocketAddr, app: Router, limits: ConnectionLimits)
where
    Io: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let st = ConnState::new();
    let io = TokioIo::new(Watched { inner: io, st: st.clone() });
    let service_state = st.clone();
    let service = hyper::service::service_fn(move |req: hyper::Request<hyper::body::Incoming>| {
        let (mut app, st) = (app.clone(), service_state.clone());
        async move {
            let guard = st.enter();
            let mut req = req.map(axum::body::Body::new);
            req.extensions_mut().insert(ConnectInfo(peer));
            if !limits.idle.is_zero() && !HttpBody::is_end_stream(req.body()) {
                req = crate::server_mode::idle_limited(req, limits.idle);
            }
            let resp = match app.call(req).await {
                Ok(r) => r,
                Err(never) => match never {},
            };
            // The request stays in flight until its response body is dropped or finished (an event stream: until
            // it ends).
            let resp = resp.map(|body| axum::body::Body::new(Guarded { inner: body, _guard: guard }));
            Ok::<_, Infallible>(resp)
        }
    });
    let mut builder = Builder::new(TokioExecutor::new());
    builder.http2().timer(TokioTimer::new()).enable_connect_protocol();
    if !limits.idle.is_zero() {
        // Pings while a stream is open tell a vanished client from a quiet one.
        builder
            .http2()
            .keep_alive_interval(Some(limits.idle / 2))
            .keep_alive_timeout(limits.idle.min(Duration::from_secs(20)));
    }
    let conn = builder.serve_connection_with_upgrades(io, service);
    let watchdog = async {
        let tick = limits.tick();
        while !st.expired(&limits) {
            tokio::time::sleep(tick).await;
        }
    };
    tokio::select! {
        r = conn => {
            if let Err(e) = r {
                tracing::trace!("connection from {peer} ended: {e:#}");
            }
        }
        () = watchdog => tracing::debug!("connection from {peer} closed: it used up a time limit"),
    }
}

/// Serves `app` on `listener` until the future is dropped, with the peer's address on every request and the given
/// connection limits. The listener may wrap TLS or a client filter.
pub async fn serve_listener<L>(mut listener: L, app: Router, limits: ConnectionLimits) -> io::Result<()>
where
    L: Listener<Addr = SocketAddr>,
    L::Io: Unpin,
{
    loop {
        let (io, peer) = listener.accept().await;
        tokio::spawn(serve_connection(io, peer, app.clone(), limits));
    }
}

/// Serves `app` on `listener` with the default [`ConnectionLimits`], over TLS when `tls` is given. Every request
/// carries the peer's address (`ConnectInfo<SocketAddr>`), which server mode needs for throttling and for trusting a
/// proxy.
pub async fn serve_app(listener: TcpListener, app: Router, tls: Option<Arc<ServerConfig>>) -> io::Result<()> {
    serve_app_with(listener, app, tls, ConnectionLimits::default()).await
}

/// [`serve_app`] with explicit connection limits.
pub async fn serve_app_with(
    listener: TcpListener,
    app: Router,
    tls: Option<Arc<ServerConfig>>,
    limits: ConnectionLimits,
) -> io::Result<()> {
    match tls {
        None => serve_listener(listener, app, limits).await,
        Some(cfg) => serve_listener(TlsListener::new(listener, cfg)?.tap_io(|_| {}), app, limits).await,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sa(s: &str) -> SocketAddr {
        s.parse().unwrap()
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn input<'a>(
        listen: &str,
        tls: TlsKind,
        proxy: bool,
        trusted: &'a [IpAddr],
        url: Option<&'a str>,
    ) -> ListenInput<'a> {
        ListenInput {
            listen: sa(listen),
            tls,
            behind_proxy: proxy,
            trusted_proxies: trusted,
            public_url: url,
            extra_hosts: &[],
        }
    }

    #[tokio::test]
    async fn a_client_outside_the_list_is_closed_without_a_byte() {
        use pm_core::allow::AllowList;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let filter = ClientFilter::new(AllowList::parse(&["127.0.0.2"]).unwrap());
        let app = Router::new().route("/", axum::routing::get(|| async { "served" }));
        let server = tokio::spawn(axum::serve(FilteredListener::new(tcp, filter.clone()), app).into_future());
        let ask = |mut c: TcpStream| async move {
            let _ = c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
            let mut out = Vec::new();
            let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
            String::from_utf8_lossy(&out).into_owned()
        };
        assert_eq!(ask(TcpStream::connect(("127.0.0.1", port)).await.unwrap()).await, "");
        assert_eq!(filter.refused(), 1);
        // Where the system has a second loopback address, that client is served.
        if let Ok(sock) = tokio::net::TcpSocket::new_v4()
            && sock.bind("127.0.0.2:0".parse().unwrap()).is_ok()
            && let Ok(c) = sock.connect(sa(&format!("127.0.0.1:{port}"))).await
        {
            let text = ask(c).await;
            assert!(text.starts_with("HTTP/1.1 200") && text.ends_with("served"), "{text}");
            assert_eq!(filter.refused(), 1);
        }
        server.abort();
    }

    // ---- connection limits (F-37) ----

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A server on a free loopback port with a plain route, a slow route and an event stream that is silent for a
    /// while between its events.
    async fn limited(limits: ConnectionLimits) -> (u16, JoinHandle<io::Result<()>>) {
        use axum::response::sse::{Event, Sse};
        let app = Router::new()
            .route("/", axum::routing::get(|| async { "ok" }))
            .route(
                "/slow",
                axum::routing::get(|| async {
                    tokio::time::sleep(Duration::from_millis(900)).await;
                    "slow"
                }),
            )
            .route(
                "/events",
                axum::routing::get(|| async {
                    let stream = futures_util::stream::unfold(0u32, |n| async move {
                        if n == 3 {
                            return None;
                        }
                        // Silent for longer than the idle limit, then one event.
                        tokio::time::sleep(Duration::from_millis(700)).await;
                        Some((Ok::<_, Infallible>(Event::default().data(format!("event {n}"))), n + 1))
                    });
                    Sse::new(stream)
                }),
            );
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        (port, tokio::spawn(serve_app_with(tcp, app, None, limits)))
    }

    /// Reads until the peer closes (or `within` passes) and says how long that took and what arrived.
    async fn read_until_closed(c: &mut TcpStream, within: Duration) -> (Option<Duration>, String) {
        use tokio::io::AsyncReadExt;
        let t = std::time::Instant::now();
        let mut out = Vec::new();
        let closed = tokio::time::timeout(within, async {
            let mut buf = [0u8; 4096];
            loop {
                match c.read(&mut buf).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                }
            }
        })
        .await
        .is_ok();
        (closed.then(|| t.elapsed()), String::from_utf8_lossy(&out).into_owned())
    }

    #[test]
    fn the_default_limits_are_ten_seconds_for_the_head_and_a_minute_idle() {
        let d = ConnectionLimits::default();
        assert_eq!((d.header_read, d.idle), (Duration::from_secs(10), Duration::from_secs(60)));
    }

    #[tokio::test]
    async fn a_client_that_sends_a_partial_head_is_disconnected_within_the_bound() {
        use tokio::io::AsyncWriteExt;
        let (port, server) = limited(ConnectionLimits::new(ms(400), Duration::from_secs(60))).await;
        // One client sends half a head and goes quiet.
        let mut quiet = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        quiet.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n").await.unwrap();
        // Another keeps dribbling bytes, which must not extend the bound.
        let mut dribbler = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        dribbler.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nX-Slow: ").await.unwrap();
        let dribble = tokio::spawn(async move {
            for _ in 0..30 {
                tokio::time::sleep(ms(100)).await;
                if dribbler.write_all(b"a").await.is_err() {
                    break;
                }
            }
            dribbler
        });
        let (closed, text) = read_until_closed(&mut quiet, Duration::from_secs(5)).await;
        let took = closed.expect("the connection with a partial head must be closed");
        assert!(took >= ms(300) && took < Duration::from_secs(3), "closed after {took:?}");
        assert!(!text.contains("200 OK"), "{text}");
        let mut dribbler = dribble.await.unwrap();
        let (closed, _) = read_until_closed(&mut dribbler, Duration::from_secs(3)).await;
        assert!(closed.is_some(), "the dribbling client was not cut");
        server.abort();
    }

    #[tokio::test]
    async fn a_client_that_connects_and_sends_nothing_is_disconnected() {
        let (port, server) = limited(ConnectionLimits::new(ms(300), Duration::from_secs(60))).await;
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (closed, text) = read_until_closed(&mut c, Duration::from_secs(5)).await;
        let took = closed.expect("a silent connection must be closed");
        assert!(took < Duration::from_secs(3) && text.is_empty(), "{took:?} {text:?}");
        server.abort();
    }

    #[tokio::test]
    async fn with_no_limits_a_partial_head_stays_open() {
        use tokio::io::AsyncWriteExt;
        // The control: what every listener did before the limits existed.
        let (port, server) = limited(ConnectionLimits::NONE).await;
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n").await.unwrap();
        let (closed, _) = read_until_closed(&mut c, Duration::from_millis(1500)).await;
        assert!(closed.is_none(), "an unlimited server kept the connection");
        server.abort();
    }

    #[tokio::test]
    async fn an_idle_keep_alive_connection_is_closed_after_the_idle_time() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let (port, server) = limited(ConnectionLimits::new(Duration::from_secs(30), ms(500))).await;
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await.unwrap();
        let mut buf = [0u8; 512];
        let n = tokio::time::timeout(Duration::from_secs(3), c.read(&mut buf)).await.unwrap().unwrap();
        assert!(String::from_utf8_lossy(&buf[..n]).starts_with("HTTP/1.1 200"), "answered once");
        // The connection stays up for a while, then goes.
        let (closed, _) = read_until_closed(&mut c, Duration::from_secs(5)).await;
        let took = closed.expect("the idle connection must be closed");
        assert!(took >= ms(300) && took < Duration::from_secs(4), "closed after {took:?}");
        // A new connection still works.
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let (_, text) = read_until_closed(&mut c, Duration::from_secs(3)).await;
        assert!(text.starts_with("HTTP/1.1 200") && text.ends_with("ok"), "{text}");
        // The response keeps its length: the in-flight guard does not turn it into a chunked one.
        assert!(text.to_ascii_lowercase().contains("content-length: 2") && !text.contains("chunked"), "{text}");
        server.abort();
    }

    #[tokio::test]
    async fn an_event_stream_and_a_slow_handler_outlive_the_idle_time() {
        use tokio::io::AsyncWriteExt;
        // Idle 300 ms; the stream is silent for 700 ms between events and lasts 2.1 s, the handler takes 0.9 s.
        let (port, server) = limited(ConnectionLimits::new(Duration::from_secs(5), ms(300))).await;
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(b"GET /events HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let (closed, text) = read_until_closed(&mut c, Duration::from_secs(8)).await;
        let took = closed.expect("the stream ends by itself");
        assert!(took >= Duration::from_millis(2000), "the stream was cut after {took:?}");
        for n in 0..3 {
            assert!(text.contains(&format!("event {n}")), "event {n} missing: {text}");
        }
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(b"GET /slow HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await.unwrap();
        let (_, text) = read_until_closed(&mut c, Duration::from_secs(5)).await;
        assert!(text.ends_with("slow"), "{text}");
        server.abort();
    }

    #[tokio::test]
    async fn a_request_body_that_stops_arriving_is_cut() {
        use tokio::io::AsyncWriteExt;
        let app = Router::new().route(
            "/echo",
            axum::routing::post(|body: axum::body::Bytes| async move { format!("got {}", body.len()) }),
        );
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = tcp.local_addr().unwrap().port();
        let limits = ConnectionLimits::new(Duration::from_secs(5), ms(400));
        let server = tokio::spawn(serve_app_with(tcp, app, None, limits));
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        c.write_all(b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 100\r\n\r\nabc").await.unwrap();
        let (closed, text) = read_until_closed(&mut c, Duration::from_secs(5)).await;
        assert!(closed.is_some_and(|d| d < Duration::from_secs(3)), "{closed:?} {text}");
        assert!(!text.contains("got 3"), "{text}");
        server.abort();
    }

    #[test]
    fn passkey_rp_follows_the_public_host_name() {
        let own = |url: &str| {
            plan(&ListenInput {
                listen: "0.0.0.0:443".parse().unwrap(),
                tls: TlsKind::Own,
                behind_proxy: false,
                trusted_proxies: &[],
                public_url: Some(url),
                extra_hosts: &["pm.internal".to_string(), "sub.pm.example.com".to_string()],
            })
            .unwrap()
        };
        let rp = own("https://PM.Example.com:8443").passkey_rp().unwrap();
        assert_eq!(rp.id, "pm.example.com");
        // Only origins on that name or below it can have produced the id's hash.
        assert_eq!(
            rp.origins,
            vec!["https://pm.example.com:8443".to_string(), "https://sub.pm.example.com:8443".to_string()]
        );
        // An IP address is no RP id.
        let err = own("https://10.0.0.5").passkey_rp().unwrap_err();
        assert!(err.contains("host name"), "{err}");
        // Loopback without a public URL offers localhost; an IP public URL on loopback does not.
        let lo = plan(&ListenInput {
            listen: "127.0.0.1:7777".parse().unwrap(),
            tls: TlsKind::None,
            behind_proxy: false,
            trusted_proxies: &[],
            public_url: None,
            extra_hosts: &[],
        })
        .unwrap();
        let rp = lo.passkey_rp().unwrap();
        assert_eq!(rp.id, "localhost");
        assert_eq!(rp.origins, vec!["http://localhost:7777".to_string()]);
        let named = plan(&ListenInput {
            listen: "127.0.0.1:7777".parse().unwrap(),
            tls: TlsKind::None,
            behind_proxy: false,
            trusted_proxies: &[],
            public_url: Some("http://localhost:7777"),
            extra_hosts: &[],
        })
        .unwrap();
        assert_eq!(named.passkey_rp().unwrap().id, "localhost");
    }

    #[test]
    fn plain_http_is_for_loopback_only() {
        for listen in ["127.0.0.1:7777", "[::1]:7777", "127.0.0.2:1"] {
            let p = plan(&input(listen, TlsKind::None, false, &[], None)).unwrap();
            assert!(!p.hsts && p.public_origin.starts_with("http://"), "{listen}: {p:?}");
        }
        for listen in ["0.0.0.0:7777", "192.168.1.10:7777", "10.0.0.5:80", "[::]:7777", "203.0.113.9:7777"] {
            assert_eq!(
                plan(&input(listen, TlsKind::None, false, &[], Some("http://pm.example.com"))).unwrap_err(),
                ListenError::PlainBeyondLoopback(sa(listen)),
                "{listen}"
            );
        }
        // Even with a public URL and an allowed host: no TLS, no listening beyond loopback.
        let msg = plan(&input("0.0.0.0:80", TlsKind::None, false, &[], None)).unwrap_err().to_string();
        assert!(msg.contains("without TLS") && msg.contains("--behind-proxy"), "{msg}");
    }

    #[test]
    fn tls_allows_any_address_but_needs_the_public_url_beyond_loopback() {
        let url = "https://pm.example.com";
        for kind in [TlsKind::Own, TlsKind::SelfSigned] {
            let p = plan(&input("0.0.0.0:443", kind, false, &[], Some(url))).unwrap();
            assert_eq!(p.public_origin, "https://pm.example.com");
            assert_eq!(p.allowed_origins, vec!["https://pm.example.com".to_string()]);
            assert_eq!(p.allowed_hosts, vec!["pm.example.com".to_string()]);
            assert_eq!(p.hsts, kind == TlsKind::Own, "HSTS only for a certificate that is not self-signed");
            assert_eq!(
                plan(&input("0.0.0.0:443", kind, false, &[], None)).unwrap_err(),
                ListenError::PublicUrlRequired
            );
        }
        // Loopback with TLS needs no URL; the origins are the loopback names with https.
        let p = plan(&input("127.0.0.1:8443", TlsKind::SelfSigned, false, &[], None)).unwrap();
        assert!(p.allowed_origins.contains(&"https://localhost:8443".to_string()));
        assert!(p.allowed_origins.contains(&"https://127.0.0.1:8443".to_string()));
        assert!(p.allowed_origins.contains(&"https://[::1]:8443".to_string()));
    }

    #[test]
    fn behind_proxy_rules() {
        let proxy = [ip("127.0.0.1")];
        let url = Some("https://pm.example.com");
        let p = plan(&input("127.0.0.1:7777", TlsKind::None, true, &proxy, url)).unwrap();
        assert!(p.hsts && p.behind_proxy && p.trusted_proxies == vec![ip("127.0.0.1")]);
        // A private address is fine (the proxy is another machine on the LAN).
        plan(&input("10.0.0.5:7777", TlsKind::None, true, &[ip("10.0.0.2")], url)).unwrap();
        plan(&input("[fd00::5]:7777", TlsKind::None, true, &[ip("fd00::2")], url)).unwrap();
        // Not a public address, not all interfaces.
        for listen in ["0.0.0.0:7777", "203.0.113.9:7777", "[::]:7777"] {
            assert_eq!(
                plan(&input(listen, TlsKind::None, true, &proxy, url)).unwrap_err(),
                ListenError::ProxyNotPrivate(sa(listen)),
                "{listen}"
            );
        }
        assert_eq!(
            plan(&input("127.0.0.1:7777", TlsKind::None, true, &[], url)).unwrap_err(),
            ListenError::NoTrustedProxy
        );
        assert_eq!(
            plan(&input("127.0.0.1:7777", TlsKind::Own, true, &proxy, url)).unwrap_err(),
            ListenError::TlsAndProxy
        );
        assert_eq!(
            plan(&input("127.0.0.1:7777", TlsKind::None, false, &proxy, None)).unwrap_err(),
            ListenError::TrustedWithoutProxy
        );
        assert_eq!(
            plan(&input("127.0.0.1:7777", TlsKind::None, true, &proxy, None)).unwrap_err(),
            ListenError::PublicUrlRequired
        );
        // The proxy terminates TLS, so the public URL is https.
        assert_eq!(
            plan(&input("127.0.0.1:7777", TlsKind::None, true, &proxy, Some("http://pm.example.com"))).unwrap_err(),
            ListenError::PublicUrlNotHttps
        );
    }

    #[test]
    fn public_url_checks_and_allowed_hosts() {
        let bad = |u: &str| plan(&input("127.0.0.1:7777", TlsKind::None, false, &[], Some(u))).unwrap_err();
        assert!(matches!(bad("not a url"), ListenError::BadPublicUrl(_)));
        assert!(matches!(bad("ftp://x.example"), ListenError::BadPublicUrl(_)));
        assert!(matches!(bad("http://x.example/ui"), ListenError::BadPublicUrl(_)));
        assert!(matches!(bad("http://x.example/?a=1"), ListenError::BadPublicUrl(_)));
        assert_eq!(bad("https://x.example"), ListenError::PublicUrlNotPlain);
        let mut i = input("127.0.0.1:7777", TlsKind::None, false, &[], Some("http://localhost:7777/"));
        let extra = ["Alias.Example".to_string(), "alias.example".to_string(), "[::1]".to_string()];
        i.extra_hosts = &extra;
        let p = plan(&i).unwrap();
        assert_eq!(p.public_origin, "http://localhost:7777");
        assert_eq!(p.allowed_hosts, vec!["localhost", "alias.example", "::1"]);
        assert_eq!(p.allowed_origins, vec!["http://localhost:7777", "http://alias.example:7777", "http://[::1]:7777"]);
        // Default ports are dropped from the origin, as browsers send it.
        let p = plan(&input("0.0.0.0:443", TlsKind::Own, false, &[], Some("https://PM.example.com:443"))).unwrap();
        assert_eq!(p.public_origin, "https://pm.example.com");
    }

    #[test]
    fn origins_are_normalised() {
        assert_eq!(normalise_origin("HTTPS://Example.com:443").as_deref(), Some("https://example.com"));
        assert_eq!(normalise_origin("http://example.com:8080").as_deref(), Some("http://example.com:8080"));
        assert_eq!(normalise_origin("null"), None);
        assert_eq!(normalise_origin("file:///etc/passwd"), None);
        assert_eq!(normalise_origin("https://user@example.com"), None);
    }

    #[test]
    fn certificate_names_include_the_bound_address() {
        let p = plan(&input("0.0.0.0:443", TlsKind::SelfSigned, false, &[], Some("https://pm.example.com"))).unwrap();
        assert_eq!(p.certificate_names(sa("0.0.0.0:443")), vec!["pm.example.com"]);
        assert_eq!(p.certificate_names(sa("192.0.2.7:443")), vec!["pm.example.com", "192.0.2.7"]);
    }
}
