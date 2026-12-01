//! Capture sync, the tester's side (ADR-0023 step 7, owner answer 6): replicate the local project to a project server.
//!
//! The tester's machine keeps intercepting, with its own CA, rules, intercept queue and hooks; the local project file is
//! the buffer. This reads what the local project has that the server has not been given (`exchanges.id > cursor`,
//! likewise WebSocket messages and ended streams), builds the upload frames (`capture_frame`: the raw bytes of every
//! request and response, as recorded, never through JSON or UTF-8), and posts them to `POST /capture` with a
//! `pm3_capture_` token. **Nothing is normalised on the way**: what the server stores is what was recorded here.
//!
//! * **Cursors are local settings** of the local project (`capture_sync:<server>#<project>`), moved only when the server
//!   answered; a killed upload, an offline hour or a server restart just means the next push starts at the cursor, and the
//!   server's origin table drops what it already has. The local project is the offline buffer: nothing else is kept.
//! * **The instance id** (`capture_instance`) names this local project to the server. It is made once, so a retry is
//!   recognised; copying the project file copies it (documented: run one of the copies against a different server
//!   project, or start a new project).
//! * **Filtering.** With `in_scope_only` (the default) the client leaves out what its own rules of engagement call out of
//!   scope, so the tester's personal browsing never leaves the machine; the server filters again against *its* rules.
//! * **Backoff.** The background task (`ui`, the desktop app) looks every couple of seconds, waits a moment after the
//!   last new row (debounce), pushes in batches of about 30 MiB, and after an error waits 2 s, 4 s, ... up to 5 minutes.
//!   The error and its time are kept for the Setup page. `proxymind capture push` does one round and reports.
//! * **Config** is `<home>/capture.json` (0600; refused when others can read it): server, project id, token and, for a
//!   self-signed server, its pin. Written by `proxymind capture set`. A server that does not verify is never talked to
//!   with weaker checks, and `http://` is accepted for loopback addresses only.
//!
//! A server never runs this (it is a hosted `Service`): the capture upload is how traffic reaches a server.

use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, bail};
use pm_policy::Target;
use pm_store::{Exchange, StreamRow};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::access::Perm;
use crate::capture_frame::{self, ChunkHeader, ExchangeHeader, StreamHeader, WsHeader};
use crate::runtime::CancelToken;
use crate::{Result, Service, ServiceError};

/// How much one upload request carries, about: the server's batch limit is 32 MiB, so a request stays under it.
pub const BATCH_TARGET: u64 = 30 << 20;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(600);
const MAX_ANSWER: usize = 4 << 20;
/// A stream still open this long after it started is taken to have been cut off by a crash, and goes as it is.
const OPEN_STREAM_GRACE_MS: i64 = 24 * 3_600_000;
/// Rows read from the local project per round, before the size limit cuts the batch.
const ROUND_ROWS: usize = 1000;
/// The longest the background task waits after an error.
const MAX_BACKOFF: Duration = Duration::from_secs(300);

// ---- the configuration file -------------------------------------------------------------------------------------------

/// Where uploads go, and as whom. Secret: it holds a token.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct CaptureConfig {
    /// `https://host[:port]` (or `http://` for a loopback address), no path.
    pub server: String,
    /// The server project's id: the token's own.
    pub project: String,
    /// The `pm3_capture_…` token. Secret.
    pub token: String,
    /// `sha256:<base64>` of the server certificate's public key, for a self-signed certificate; `None` verifies against
    /// the public roots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    /// Leave out what this machine's own rules of engagement call out of scope (default true).
    #[serde(default = "yes")]
    pub in_scope_only: bool,
    /// Switched off without forgetting the setup.
    #[serde(default = "yes")]
    pub enabled: bool,
    #[serde(default)]
    pub saved_at: i64,
}

fn yes() -> bool {
    true
}

/// `<home>/capture.json`.
pub fn config_path(home: &Path) -> PathBuf {
    home.join("capture.json")
}

/// The saved configuration, `None` when there is none. A file other users can read is refused (it holds a token).
pub fn load_config(home: &Path) -> anyhow::Result<Option<CaptureConfig>> {
    let path = config_path(home);
    match std::fs::metadata(&path) {
        Ok(_) => {
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let mode = std::fs::metadata(&path)?.permissions().mode();
                anyhow::ensure!(
                    mode & 0o077 == 0,
                    "{} is readable by other users (mode {:o}); chmod 600 it, and consider its token exposed",
                    path.display(),
                    mode & 0o777
                );
            }
            let text = std::fs::read_to_string(&path).with_context(|| format!("reading {}", path.display()))?;
            let cfg: CaptureConfig = serde_json::from_str(&text).with_context(|| {
                format!("{} is damaged: fix or remove it (`proxymind capture clear`)", path.display())
            })?;
            Ok(Some(cfg))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

/// Writes the configuration (0600, replaced atomically).
pub fn save_config(home: &Path, cfg: &CaptureConfig) -> anyhow::Result<()> {
    std::fs::create_dir_all(home).with_context(|| format!("creating {}", home.display()))?;
    let path = config_path(home);
    let tmp = path.with_extension("json.tmp");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&tmp).with_context(|| format!("writing {}", tmp.display()))?;
    std::io::Write::write_all(&mut file, serde_json::to_string_pretty(cfg)?.as_bytes())?;
    std::io::Write::write_all(&mut file, b"\n")?;
    file.sync_all()?;
    drop(file);
    std::fs::rename(&tmp, &path).with_context(|| format!("replacing {}", path.display()))?;
    Ok(())
}

/// Forgets the configuration. False when there was none.
pub fn clear_config(home: &Path) -> anyhow::Result<bool> {
    match std::fs::remove_file(config_path(home)) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

// ---- the server's address and the client ---------------------------------------------------------------------------------

/// A server address, taken apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Origin {
    /// `https://host[:port]`, lower case, default port left out: what is saved.
    pub origin: String,
    pub https: bool,
    pub host: String,
    pub port: u16,
    /// The `Host` header.
    pub host_header: String,
}

/// Accepts `https://host[:port]` (and `http://` for loopback addresses); refuses credentials, a path, a query.
pub fn normalise_origin(raw: &str) -> anyhow::Result<Origin> {
    let u = url::Url::parse(raw.trim()).with_context(|| format!("{raw:?} is not a URL like https://host:7777"))?;
    anyhow::ensure!(
        u.username().is_empty() && u.password().is_none() && u.query().is_none() && u.fragment().is_none(),
        "give the server's address only (https://host[:port]), without credentials, a query or a fragment"
    );
    anyhow::ensure!(
        matches!(u.path(), "" | "/"),
        "give the server's address only (https://host[:port]); ProxyMind adds /api/v1 itself"
    );
    let https = match u.scheme() {
        "https" => true,
        "http" => false,
        other => bail!("the scheme must be https (or http for a loopback address), not {other}"),
    };
    let (host, header_host) = match u.host().context("the URL has no host")? {
        url::Host::Domain(d) => (d.to_ascii_lowercase(), d.to_ascii_lowercase()),
        url::Host::Ipv4(a) => (a.to_string(), a.to_string()),
        url::Host::Ipv6(a) => (a.to_string(), format!("[{a}]")),
    };
    if !https {
        let loopback = host == "localhost" || host.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback());
        anyhow::ensure!(
            loopback,
            "http:// is accepted for loopback addresses only: a token must not travel in clear text; use https:// (and \
             --pin for a self-signed certificate)"
        );
    }
    let port = u.port_or_known_default().context("the URL has no port")?;
    let default = if https { 443 } else { 80 };
    let host_header = if port == default { header_host.clone() } else { format!("{header_host}:{port}") };
    let origin = format!("{}://{host_header}", u.scheme());
    Ok(Origin { origin, https, host, port, host_header })
}

/// Why a request did not get an answer.
#[derive(Debug)]
pub enum ClientError {
    /// The certificate did not verify, or the key does not match the pin. Never retried with weaker checks.
    Tls(String),
    Connect(String),
    Http(String),
}

impl std::fmt::Display for ClientError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ClientError::Tls(m) => write!(f, "TLS verification failed: {m}"),
            ClientError::Connect(m) => write!(f, "cannot reach the server: {m}"),
            ClientError::Http(m) => write!(f, "bad answer from the server: {m}"),
        }
    }
}

impl std::error::Error for ClientError {}

/// What the server answered.
#[derive(Debug, Clone)]
pub struct Answer {
    pub status: u16,
    pub retry_after: Option<u64>,
    pub body: Vec<u8>,
}

impl Answer {
    pub fn json(&self) -> Option<Value> {
        serde_json::from_slice(&self.body).ok()
    }

    /// The server's own words for an error, never the whole body.
    pub fn error_text(&self) -> String {
        match self.json() {
            Some(v) => {
                let msg = v.get("error").and_then(Value::as_str).unwrap_or("no message");
                match v.get("code").and_then(Value::as_str) {
                    Some(code) => format!("{msg} ({code})"),
                    None => msg.to_string(),
                }
            }
            None => String::from_utf8_lossy(&self.body).chars().take(200).collect(),
        }
    }
}

/// One server, one way of verifying it, one token. One request per connection (`Connection: close`).
pub struct CaptureClient {
    target: Origin,
    tls: Option<pm_tls::TlsConnector>,
    token: String,
}

impl CaptureClient {
    pub fn new(cfg: &CaptureConfig) -> anyhow::Result<Self> {
        let target = normalise_origin(&cfg.server)?;
        let tls = if target.https {
            let conf = match cfg.pin.as_deref() {
                Some(p) => {
                    let pin: pm_tls::server::Pin = p.parse().map_err(|e| anyhow::anyhow!("--pin: {e}"))?;
                    pm_tls::server::pin_client_config(pin, &[b"http/1.1"])?
                }
                None => pm_tls::upstream_client_config(true)?,
            };
            Some(pm_tls::TlsConnector::from(conf))
        } else {
            anyhow::ensure!(cfg.pin.is_none(), "a pin is for https:// servers");
            None
        };
        Ok(Self { target, tls, token: cfg.token.clone() })
    }

    /// One request; the answer is read whole.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> std::result::Result<Answer, ClientError> {
        match tokio::time::timeout(REQUEST_TIMEOUT, self.request_inner(method, path, content_type, body)).await {
            Ok(r) => r,
            Err(_) => Err(ClientError::Http("the server did not answer in time".into())),
        }
    }

    async fn request_inner(
        &self,
        method: &str,
        path: &str,
        content_type: Option<&str>,
        body: &[u8],
    ) -> std::result::Result<Answer, ClientError> {
        let t = &self.target;
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, tokio::net::TcpStream::connect((t.host.as_str(), t.port)))
            .await
            .map_err(|_| ClientError::Connect(format!("{} did not answer", t.origin)))?
            .map_err(|e| ClientError::Connect(format!("{}: {e}", t.origin)))?;
        // The token goes in the header only. The request text is built here and never logged.
        let mut head = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\nUser-Agent: proxymind/{}\r\n\
             Accept: application/json\r\nConnection: close\r\n",
            t.host_header,
            self.token,
            env!("CARGO_PKG_VERSION")
        );
        if method == "POST" || !body.is_empty() {
            head.push_str(&format!(
                "Content-Type: {}\r\nContent-Length: {}\r\n",
                content_type.unwrap_or("application/json"),
                body.len()
            ));
        }
        head.push_str("\r\n");
        match &self.tls {
            Some(connector) => {
                let name = pm_tls::server_name(&t.host).map_err(|e| ClientError::Connect(e.to_string()))?;
                let stream = connector.connect(name, tcp).await.map_err(|e| ClientError::Tls(tls_reason(&e)))?;
                exchange(stream, head.as_bytes(), body).await
            }
            None => exchange(tcp, head.as_bytes(), body).await,
        }
    }
}

fn tls_reason(e: &std::io::Error) -> String {
    let text = e.to_string();
    text.strip_prefix("unexpected error: ").map(str::to_string).unwrap_or(text)
}

async fn exchange<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    head: &[u8],
    body: &[u8],
) -> std::result::Result<Answer, ClientError> {
    let io = |e: std::io::Error| ClientError::Http(e.to_string());
    // A server may answer (a refusal, a limit) before it has read the whole body and close: its answer is still read.
    let wrote = async {
        s.write_all(head).await?;
        s.write_all(body).await?;
        s.flush().await
    }
    .await;
    let mut raw = Vec::new();
    let mut limited = (&mut s).take(MAX_ANSWER as u64 + 1);
    // A server that closes without a TLS close_notify is read as ended: the framing below decides if it was complete.
    let _ = limited.read_to_end(&mut raw).await;
    if raw.len() > MAX_ANSWER {
        return Err(ClientError::Http("the answer is too large".into()));
    }
    match parse_answer(&raw) {
        Ok(a) => Ok(a),
        Err(e) => Err(wrote.err().map_or(e, io)),
    }
}

/// Status, `Retry-After`, then the body by `Content-Length` or `chunked` (else what arrived before the close).
fn parse_answer(raw: &[u8]) -> std::result::Result<Answer, ClientError> {
    let bad = |m: &str| ClientError::Http(m.to_string());
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| bad("no complete answer"))?;
    let head = std::str::from_utf8(&raw[..end]).map_err(|_| bad("the answer's headers are not text"))?;
    let mut lines = head.split("\r\n");
    let status_line = lines.next().ok_or_else(|| bad("no status line"))?;
    let status: u16 =
        status_line.split(' ').nth(1).and_then(|s| s.parse().ok()).ok_or_else(|| bad("no status in the answer"))?;
    let (mut length, mut chunked, mut retry_after) = (None, false, None);
    for l in lines {
        if let Some((k, v)) = l.split_once(':') {
            if k.eq_ignore_ascii_case("content-length") {
                length = v.trim().parse::<usize>().ok();
            } else if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            } else if k.eq_ignore_ascii_case("retry-after") {
                retry_after = v.trim().parse::<u64>().ok();
            }
        }
    }
    let rest = &raw[end + 4..];
    let body = if status == 204 || status == 304 || (100..200).contains(&status) {
        Vec::new()
    } else if chunked {
        dechunk(rest).ok_or_else(|| bad("a chunked answer was cut short"))?
    } else if let Some(n) = length {
        if rest.len() < n {
            return Err(bad("the answer was cut short"));
        }
        rest[..n].to_vec()
    } else {
        rest.to_vec()
    };
    Ok(Answer { status, retry_after, body })
}

fn dechunk(mut data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let eol = data.windows(2).position(|w| w == b"\r\n")?;
        let size = usize::from_str_radix(std::str::from_utf8(&data[..eol]).ok()?.split(';').next()?.trim(), 16).ok()?;
        data = &data[eol + 2..];
        if size == 0 {
            return Some(out);
        }
        if data.len() < size + 2 {
            return None;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size + 2..];
    }
}

// ---- local state ------------------------------------------------------------------------------------------------------

/// Where the sync stands for one target (server and project), kept in the local project's settings.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq, JsonSchema)]
pub struct SyncState {
    /// The newest local exchange id handled (sent, or left out as out of scope).
    pub exchange: i64,
    pub ws_message: i64,
    pub stream: i64,
    /// When the server last answered a push.
    pub last_ok_ms: Option<i64>,
    pub last_error: Option<String>,
    pub last_error_ms: Option<i64>,
    /// Records the server stored (counts since the sync was set up for this target).
    pub uploaded: u64,
    /// Records left out here because they were out of this machine's scope.
    pub skipped_out_of_scope: u64,
    /// Records the server dropped as out of its scope.
    pub server_dropped: u64,
    /// Records the server refused.
    pub rejected: u64,
}

/// What is waiting to go.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq, JsonSchema)]
pub struct SyncQueue {
    pub exchanges: u64,
    pub ws_messages: u64,
    pub streams: u64,
}

impl SyncQueue {
    pub fn total(&self) -> u64 {
        self.exchanges + self.ws_messages + self.streams
    }
}

/// What `GET /capture/sync` and `proxymind capture status` show.
#[derive(Serialize, Clone, Debug, JsonSchema)]
pub struct CaptureSyncStatus {
    /// False on a project server (it receives captures, it does not send them) and where this process has no home folder.
    pub available: bool,
    /// This process is a project server: the Setup page shows its side of capture, not a sync.
    pub hosted: bool,
    pub configured: bool,
    pub enabled: bool,
    /// The server's address and the project, as saved (never the token).
    pub server: Option<String>,
    pub project: Option<String>,
    pub in_scope_only: bool,
    /// This local project's id as the server knows it.
    pub instance: Option<String>,
    pub queue: SyncQueue,
    pub state: SyncState,
    /// Why the status cannot be read, when it cannot (a damaged or world-readable config file).
    pub problem: Option<String>,
    /// The command that sets it up.
    pub setup_command: String,
}

pub(crate) const INSTANCE_KEY: &str = "capture_instance";

fn state_key(cfg: &CaptureConfig) -> String {
    let id = format!("{}#{}", cfg.server, cfg.project);
    let digest = ring::digest::digest(&ring::digest::SHA256, id.as_bytes());
    let hex: String = digest.as_ref().iter().take(8).map(|b| format!("{b:02x}")).collect();
    format!("capture_sync:{hex}")
}

/// `<home>/capture-machine`: this machine's capture id.
pub fn machine_id_path(home: &Path) -> PathBuf {
    home.join("capture-machine")
}

/// This machine's capture id: 16 random lower-case hex digits, made once in `<home>/capture-machine` (0600, beside
/// `capture.json`, never inside a project file, so a copied project file does not copy it) and kept. It survives
/// `proxymind capture clear` and a new token: it names the machine, not the setup.
pub fn machine_id(home: &Path) -> Result<String> {
    let path = machine_id_path(home);
    let valid = |s: &str| s.len() == 16 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    let read = || -> Result<Option<String>> {
        match std::fs::read_to_string(&path) {
            Ok(t) if valid(t.trim()) => Ok(Some(t.trim().to_string())),
            Ok(_) => Err(ServiceError::Invalid(format!(
                "{} is damaged: delete it to get a new machine id (the next upload starts as a new origin)",
                path.display()
            ))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(ServiceError::Invalid(format!("reading {}: {e}", path.display()))),
        }
    };
    if let Some(id) = read()? {
        return Ok(id);
    }
    use ring::rand::SecureRandom;
    let mut b = [0u8; 8];
    ring::rand::SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| ServiceError::Invalid("the system has no randomness for a machine id".into()))?;
    let id: String = b.iter().map(|x| format!("{x:02x}")).collect();
    std::fs::create_dir_all(home).map_err(|e| ServiceError::Invalid(format!("creating {}: {e}", home.display())))?;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    match options.open(&path) {
        Ok(mut f) => {
            std::io::Write::write_all(&mut f, format!("{id}\n").as_bytes())
                .and_then(|()| f.sync_all())
                .map_err(|e| ServiceError::Invalid(format!("writing {}: {e}", path.display())))?;
            Ok(id)
        }
        // Another process made it first: use theirs.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            read()?.ok_or_else(|| ServiceError::Invalid(format!("{} is empty", path.display())))
        }
        Err(e) => Err(ServiceError::Invalid(format!("writing {}: {e}", path.display()))),
    }
}

fn random_instance() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 16];
    // A system without randomness cannot make an id nobody else has: fall back to the clock rather than fail a sync.
    if ring::rand::SystemRandom::new().fill(&mut b).is_err() {
        b = (pm_core::now_ms() as u128).to_be_bytes();
    }
    format!("pmi-{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

/// Asks the server for this token's upload cursor (`GET /capture/cursor`, for one instance or all of them): proves the
/// address verifies (or the pin matches), the token is a live capture token and the project is the token's. The answer
/// is the server's JSON, or an error in words a person can act on. Needs no local project.
pub async fn check_server(cfg: &CaptureConfig, instance: Option<&str>) -> anyhow::Result<Value> {
    let client = CaptureClient::new(cfg)?;
    let query = instance.map(|i| format!("?instance={i}")).unwrap_or_default();
    let path = format!("/api/v1/projects/{}/capture/cursor{query}", cfg.project);
    let a = client.request("GET", &path, None, b"").await.map_err(|e| match e {
        ClientError::Tls(m) => anyhow::anyhow!(
            "TLS verification failed: {m}\nNothing was saved. For a self-signed server pass --pin sha256:… (the \
             server printed it at start); a pin that no longer matches means the server's key changed or this is \
             not the server you meant."
        ),
        other => anyhow::anyhow!("{other}"),
    })?;
    match a.status {
        200 => a.json().context("the server's answer was not JSON: is this a ProxyMind server?"),
        401 => bail!("the server refused the token: {}", a.error_text()),
        403 => bail!("that token may not upload captures: {} (make one with kind capture)", a.error_text()),
        404 => bail!("the server has no such project for this token: {}", a.error_text()),
        s => bail!("the server answered {s}: {}", a.error_text()),
    }
}

/// One round's counts.
#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct PushOutcome {
    pub batches: u64,
    /// Records the server stored.
    pub stored: u64,
    pub duplicates: u64,
    /// Records the server dropped as out of its scope.
    pub server_dropped: u64,
    pub rejected: u64,
    /// Records the server stored under values it worked out from the bytes that differ from this machine's.
    pub corrected: u64,
    /// Records left out here as out of this machine's scope.
    pub skipped_out_of_scope: u64,
    /// Still waiting after the round.
    pub queue: SyncQueue,
    /// Why the round stopped early, when it did.
    pub error: Option<String>,
    /// How long the server asked to wait (rate limit).
    pub retry_after_secs: Option<u64>,
    /// An error that waiting will not fix (a refused token, a wrong project): the background task backs off to the maximum.
    pub fatal: bool,
}

/// Options of [`Service::capture_push`].
#[derive(Debug, Clone)]
pub struct PushOptions {
    /// Most requests in one round.
    pub max_batches: usize,
    /// Request size to aim for.
    pub batch_bytes: u64,
}

impl Default for PushOptions {
    fn default() -> Self {
        Self { max_batches: 50, batch_bytes: BATCH_TARGET }
    }
}

struct Batch {
    body: Vec<u8>,
    frames: u64,
    exchange: i64,
    ws_message: i64,
    stream: i64,
    skipped: u64,
}

fn exchange_frame(instance: &str, ex: &Exchange) -> std::result::Result<Vec<u8>, String> {
    let s = &ex.summary;
    let h = ExchangeHeader {
        instance: instance.to_string(),
        local_id: s.id,
        ts_ms: s.ts_ms,
        duration_ms: s.duration_ms,
        source: s.source.clone(),
        client_addr: s.client_addr.clone(),
        scheme: s.scheme.clone(),
        host: s.host.clone(),
        port: s.port,
        method: s.method.clone(),
        path: s.path.clone(),
        status: s.status,
        error: s.error.clone(),
        changes: ex.changes.clone(),
    };
    capture_frame::encode_frame(
        "exchange",
        &h,
        &[
            Some(ex.request.as_slice()),
            ex.response.as_deref(),
            ex.request_original.as_deref(),
            ex.response_delivered.as_deref(),
        ],
    )
}

fn ws_frame(instance: &str, m: &pm_store::WsMessageRow) -> std::result::Result<Vec<u8>, String> {
    let h = WsHeader {
        instance: instance.to_string(),
        local_id: m.id,
        exchange_local_id: m.exchange_id,
        ts_ms: m.ts_ms,
        from_client: m.from_client,
        opcode: m.opcode,
        len: m.len,
        truncated: m.truncated,
        compressed: m.compressed,
    };
    capture_frame::encode_frame("ws_message", &h, &[Some(m.payload.as_slice())])
}

fn stream_frame(
    instance: &str,
    s: &StreamRow,
    chunks: &[pm_store::StreamChunkRow],
) -> std::result::Result<Vec<u8>, String> {
    let mut data = Vec::new();
    let mut meta = Vec::with_capacity(chunks.len());
    for c in chunks {
        data.extend_from_slice(&c.data);
        meta.push(ChunkHeader { ts_ms: c.ts_ms, to_server: c.to_server, len: c.len, stored_len: c.data.len() as u64 });
    }
    let h = StreamHeader {
        instance: instance.to_string(),
        local_id: s.id,
        start_ms: s.start_ms,
        end_ms: s.end_ms,
        host: s.host.clone(),
        port: s.port,
        tls: s.tls,
        sni: s.sni.clone(),
        alpn: s.alpn.clone(),
        bytes_to_server: s.bytes_to_server,
        bytes_to_client: s.bytes_to_client,
        truncated: s.truncated,
        ended: s.ended.clone().unwrap_or_else(|| "unknown".into()),
        error: s.error.clone(),
        chunks: meta,
    };
    capture_frame::encode_frame("stream", &h, &[Some(data.as_slice())])
}

impl Service {
    /// This local project's own id: made once, kept in the project file (and so copied with it).
    fn capture_project_instance(&self) -> Result<String> {
        let fresh = random_instance();
        Ok(self.store.write(|s| s.init_setting(INSTANCE_KEY, &fresh))?)
    }

    /// Tells this service which folder holds the machine's capture files (`capture.json`, `capture-machine`), for a
    /// process that does not start the background sync (`proxymind capture push`) and for tests. The first folder wins.
    pub fn use_capture_home(&self, home: &Path) {
        let _ = self.capture_home.set(home.to_path_buf());
    }

    /// The instance id uploads go under: the project's own id plus this machine's (F-35). Two copies of one project file
    /// on two machines, or in two homes, are two origins on the server, so neither loses rows to the other's local ids.
    /// Without a home folder (an embedded service) there is no machine to name and the plain project id is used, as
    /// before.
    pub fn capture_instance(&self) -> Result<String> {
        let project = self.capture_project_instance()?;
        match self.capture_home.get() {
            Some(home) => Ok(format!("{project}_{}", machine_id(home)?)),
            None => Ok(project),
        }
    }

    fn sync_state(&self, cfg: &CaptureConfig) -> SyncState {
        let key = state_key(cfg);
        self.store
            .read(|s| s.get_setting(&key))
            .ok()
            .flatten()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    fn save_sync_state(&self, cfg: &CaptureConfig, st: &SyncState) -> Result<()> {
        let key = state_key(cfg);
        let text = serde_json::to_string(st).map_err(|e| ServiceError::Invalid(e.to_string()))?;
        self.store.write(|s| s.set_setting(&key, &text))?;
        self.notify_capture_sync();
        Ok(())
    }

    /// Where the capture sync stands: configured or not, what waits, the last answer and the last error. Reads the
    /// configuration from `home` (the folder `capture.json` is in). Never holds the token.
    pub fn capture_sync_status_in(&self, home: Option<&Path>) -> CaptureSyncStatus {
        let setup_command =
            "proxymind capture set --server https://HOST --project PROJECT_ID --token-env CAPTURE_TOKEN".to_string();
        let mut out = CaptureSyncStatus {
            available: home.is_some() && !self.hosted(),
            hosted: self.hosted(),
            configured: false,
            enabled: false,
            server: None,
            project: None,
            in_scope_only: true,
            instance: None,
            queue: SyncQueue::default(),
            state: SyncState::default(),
            problem: None,
            setup_command,
        };
        let Some(home) = home.filter(|_| out.available) else { return out };
        let cfg = match load_config(home) {
            Ok(Some(c)) => c,
            Ok(None) => return out,
            Err(e) => {
                out.problem = Some(format!("{e:#}"));
                return out;
            }
        };
        out.configured = true;
        out.enabled = cfg.enabled;
        out.in_scope_only = cfg.in_scope_only;
        out.server = Some(cfg.server.clone());
        out.project = Some(cfg.project.clone());
        // The id as uploads use it: read only, so looking at the status makes no file (the first upload does).
        out.instance = self.store.read(|s| s.get_setting(INSTANCE_KEY)).ok().flatten().map(|project| {
            match self.capture_home.get().map(|h| std::fs::read_to_string(machine_id_path(h))) {
                Some(Ok(m)) => format!("{project}_{}", m.trim()),
                _ => project,
            }
        });
        out.state = self.sync_state(&cfg);
        if let Ok((e, w, s)) =
            self.store.read(|s| s.capture_queue(out.state.exchange, out.state.ws_message, out.state.stream))
        {
            out.queue = SyncQueue { exchanges: e, ws_messages: w, streams: s };
        }
        out
    }

    /// [`Service::capture_sync_status_in`] for the folder the background sync was started with, for the Setup page.
    pub fn capture_sync_status(&self, actor: &pm_policy::Actor) -> Result<CaptureSyncStatus> {
        self.require_actor(actor, Perm::ConfigRead)?;
        Ok(self.capture_sync_status_in(self.capture_home.get().map(PathBuf::as_path)))
    }

    /// Tells whoever watches the event stream (the Setup page) that the sync's status changed.
    fn notify_capture_sync(&self) {
        self.publish(crate::Event::ProjectNotice {
            what: "capture_sync".into(),
            message: "the capture sync's status changed".into(),
        });
    }

    /// Reads one batch of what the local project has past the cursors, as upload frames. Blocking.
    fn collect_batch(
        &self,
        cfg: &CaptureConfig,
        st: &SyncState,
        instance: &str,
        batch_bytes: u64,
    ) -> anyhow::Result<Batch> {
        let policy = self.policy.clone();
        let in_scope = move |scheme: &str, host: &str, port: u16, path: &str| -> bool {
            Target::from_parts(scheme, host, port, path).is_ok_and(|t| policy.roe_scope_check(&t).is_ok())
        };
        let cutoff = pm_core::now_ms() - OPEN_STREAM_GRACE_MS;
        self.store.read(|s| -> anyhow::Result<Batch> {
            let mut b = Batch {
                body: capture_frame::MAGIC.to_vec(),
                frames: 0,
                exchange: st.exchange,
                ws_message: st.ws_message,
                stream: st.stream,
                skipped: 0,
            };
            // Whether adding a frame keeps the request within the target: a frame larger than the target goes alone.
            let fits = |b: &Batch, frame: &[u8]| b.frames == 0 || (b.body.len() + frame.len()) as u64 <= batch_bytes;
            let mut full = false;
            // Exchanges first: a WebSocket message goes only after its exchange.
            for id in s.capture_exchange_ids_after(st.exchange, ROUND_ROWS)? {
                let Some(ex) = s.get_exchange(id)? else {
                    b.exchange = id;
                    continue;
                };
                let sm = &ex.summary;
                if cfg.in_scope_only && !in_scope(&sm.scheme, &sm.host, sm.port, &sm.path) {
                    b.skipped += 1;
                    b.exchange = id;
                    continue;
                }
                let frame = exchange_frame(instance, &ex).map_err(anyhow::Error::msg)?;
                if !fits(&b, &frame) {
                    full = true;
                    break;
                }
                b.body.extend_from_slice(&frame);
                b.frames += 1;
                b.exchange = id;
                if b.body.len() as u64 >= batch_bytes {
                    full = true;
                    break;
                }
            }
            if !full {
                let mut scoped: HashMap<i64, bool> = HashMap::new();
                for m in s.capture_ws_after(st.ws_message, b.exchange, ROUND_ROWS)? {
                    let ok = match scoped.get(&m.exchange_id) {
                        Some(v) => *v,
                        None => {
                            let v = !cfg.in_scope_only
                                || s.capture_local_target(m.exchange_id)?
                                    .is_none_or(|(sc, h, p, path)| in_scope(&sc, &h, p, &path));
                            scoped.insert(m.exchange_id, v);
                            v
                        }
                    };
                    if !ok {
                        b.skipped += 1;
                        b.ws_message = m.id;
                        continue;
                    }
                    let frame = ws_frame(instance, &m).map_err(anyhow::Error::msg)?;
                    if !fits(&b, &frame) {
                        full = true;
                        break;
                    }
                    b.body.extend_from_slice(&frame);
                    b.frames += 1;
                    b.ws_message = m.id;
                    if b.body.len() as u64 >= batch_bytes {
                        full = true;
                        break;
                    }
                }
            }
            if !full {
                for row in s.capture_streams_after(st.stream, cutoff, 200)? {
                    let scheme = if row.tls { "https" } else { "http" };
                    if cfg.in_scope_only && !in_scope(scheme, &row.host, row.port, "/") {
                        b.skipped += 1;
                        b.stream = row.id;
                        continue;
                    }
                    let mut chunks = Vec::new();
                    let mut after = None;
                    loop {
                        let page = s.stream_chunks(row.id, after, 5000, None)?;
                        let n = page.len();
                        after = page.last().map(|c| c.id);
                        chunks.extend(page);
                        if n < 5000 {
                            break;
                        }
                    }
                    let frame = stream_frame(instance, &row, &chunks).map_err(anyhow::Error::msg)?;
                    if !fits(&b, &frame) {
                        break;
                    }
                    b.body.extend_from_slice(&frame);
                    b.frames += 1;
                    b.stream = row.id;
                    if b.body.len() as u64 >= batch_bytes {
                        break;
                    }
                }
            }
            Ok(b)
        })
    }

    /// One round of pushing: batches of what is past the cursors, until nothing is left, `opts.max_batches` is reached, or
    /// something goes wrong. The cursors move only when the server answered; what it already has is skipped by it. Never
    /// returns an `Err` for a server or network problem: that is in [`PushOutcome::error`] (and in the local state, for
    /// the Setup page).
    pub async fn capture_push(self: &Arc<Self>, cfg: &CaptureConfig, opts: &PushOptions) -> Result<PushOutcome> {
        let client = CaptureClient::new(cfg).map_err(|e| ServiceError::Invalid(format!("{e:#}")))?;
        let instance = self.capture_instance()?;
        let mut st = self.sync_state(cfg);
        let mut out = PushOutcome::default();
        let path = format!("/api/v1/projects/{}/capture", cfg.project);
        for _ in 0..opts.max_batches.max(1) {
            let (svc, c2, st2, inst, bytes) =
                (self.clone(), cfg.clone(), st.clone(), instance.clone(), opts.batch_bytes);
            let batch = tokio::task::spawn_blocking(move || svc.collect_batch(&c2, &st2, &inst, bytes))
                .await
                .map_err(|e| ServiceError::Invalid(format!("reading the local project did not finish: {e}")))??;
            out.skipped_out_of_scope += batch.skipped;
            st.skipped_out_of_scope += batch.skipped;
            if batch.frames == 0 {
                // Nothing to send (all of it was out of scope, or nothing is waiting): the cursors may move.
                st.exchange = batch.exchange;
                st.ws_message = batch.ws_message;
                st.stream = batch.stream;
                if batch.skipped > 0 {
                    self.save_sync_state(cfg, &st)?;
                    continue;
                }
                break;
            }
            let answer = client.request("POST", &path, Some(capture_frame::CONTENT_TYPE), &batch.body).await;
            out.batches += 1;
            let now = pm_core::now_ms();
            let failure = match answer {
                Err(e) => Some((e.to_string(), None, matches!(e, ClientError::Tls(_)), None)),
                Ok(a) => {
                    let report = a.json();
                    // What the server handled counts even when it stopped early: its marks say how far it got.
                    if let Some(r) = &report {
                        for (k, field) in [
                            (&mut out.stored, "stored"),
                            (&mut out.duplicates, "duplicates"),
                            (&mut out.server_dropped, "dropped_out_of_scope"),
                            (&mut out.rejected, "rejected"),
                            (&mut out.corrected, "corrected"),
                        ] {
                            *k += r.get(field).and_then(Value::as_u64).unwrap_or(0);
                        }
                        st.uploaded += r.get("stored").and_then(Value::as_u64).unwrap_or(0);
                        st.server_dropped += r.get("dropped_out_of_scope").and_then(Value::as_u64).unwrap_or(0);
                        st.rejected += r.get("rejected").and_then(Value::as_u64).unwrap_or(0);
                    }
                    let complete = a.status == 200
                        && report.as_ref().and_then(|r| r.get("complete")).and_then(Value::as_bool) == Some(true);
                    if complete {
                        st.exchange = batch.exchange;
                        st.ws_message = batch.ws_message;
                        st.stream = batch.stream;
                        st.last_ok_ms = Some(now);
                        st.last_error = None;
                        st.last_error_ms = None;
                        None
                    } else {
                        // Records go in ascending order per kind, so what the server says it handled (up to what was sent)
                        // is done: the cursor follows it, and the next push starts after it.
                        if let Some(m) =
                            report.as_ref().and_then(|r| r.get("acked_through")).and_then(|a| a.get(&instance))
                        {
                            let acked = |k: &str| m.get(k).and_then(Value::as_i64).unwrap_or(0);
                            st.exchange = st.exchange.max(acked("exchange").min(batch.exchange));
                            st.ws_message = st.ws_message.max(acked("ws_message").min(batch.ws_message));
                            st.stream = st.stream.max(acked("stream").min(batch.stream));
                        }
                        let retry = a.retry_after.or_else(|| {
                            report.as_ref().and_then(|r| r.get("retry_after_secs")).and_then(Value::as_u64)
                        });
                        let why = match a.status {
                            200 => "the server did not handle the whole upload".to_string(),
                            429 => "the server's capture rate limit is reached".to_string(),
                            507 => "the server's project is full (its storage quota)".to_string(),
                            s => format!("the server answered {s}: {}", a.error_text()),
                        };
                        // A refused token or a wrong project or a full project will not mend by retrying soon.
                        let fatal = matches!(a.status, 400 | 401 | 403 | 404 | 413 | 507);
                        Some((why, retry, fatal, Some(a.status)))
                    }
                }
            };
            if let Some((why, retry, fatal, _status)) = failure {
                st.last_error = Some(why.clone());
                st.last_error_ms = Some(now);
                self.save_sync_state(cfg, &st)?;
                out.error = Some(why);
                out.retry_after_secs = retry;
                out.fatal = fatal;
                break;
            }
            self.save_sync_state(cfg, &st)?;
        }
        let q = self.store.read(|s| s.capture_queue(st.exchange, st.ws_message, st.stream)).unwrap_or_default();
        out.queue = SyncQueue { exchanges: q.0, ws_messages: q.1, streams: q.2 };
        Ok(out)
    }

    /// Asks the server where this token's uploads of this local project stand (also proves the token and the project
    /// are right). Returns the server's `acked_through` for this instance, or an error in words a person can act on.
    pub async fn capture_check(self: &Arc<Self>, cfg: &CaptureConfig) -> anyhow::Result<BTreeMap<String, i64>> {
        let instance = self.capture_instance()?;
        let v = check_server(cfg, Some(&instance)).await?;
        let m = v.get("instances").and_then(|i| i.get(&instance)).cloned().unwrap_or(Value::Null);
        let get = |k: &str| (k.to_string(), m.get(k).and_then(Value::as_i64).unwrap_or(0));
        Ok(BTreeMap::from([get("exchange"), get("ws_message"), get("stream")]))
    }

    /// Starts the sync as a task of its own, for a process that does not use [`Service::start_background`] (`proxymind
    /// proxy`). It ends when `cancel` does. Does nothing on a project server.
    pub fn spawn_capture_sync(
        self: &Arc<Self>,
        home: PathBuf,
        cancel: CancelToken,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if self.hosted() {
            return None;
        }
        let _ = self.capture_home.set(home.clone());
        Some(tokio::spawn(self.clone().run_capture_sync(home, cancel)))
    }

    /// The task that keeps the server current: every couple of seconds it looks, waits a moment after the last new row
    /// (debounce), pushes, and after an error waits 2 s, 4 s, ... up to 5 minutes. It reads `capture.json` each time, so
    /// `proxymind capture set` takes effect without a restart. Ends with the token.
    pub(crate) async fn run_capture_sync(self: Arc<Self>, home: PathBuf, cancel: CancelToken) {
        const TICK: Duration = Duration::from_secs(2);
        const QUIET: Duration = Duration::from_secs(1);
        let mut seen: Option<(u64, std::time::Instant)> = None;
        let mut first_seen: Option<std::time::Instant> = None;
        let mut failures = 0u32;
        let mut not_before = std::time::Instant::now();
        // The setup as the last look saw it: a change (from `proxymind capture set`, `off`, `clear`) is announced.
        let mut known: Option<Option<CaptureConfig>> = None;
        loop {
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                _ = tokio::time::sleep(TICK) => {}
            }
            if self.hosted() {
                continue;
            }
            let loaded = load_config(&home).ok().flatten();
            if known.as_ref().is_some_and(|k| *k != loaded) {
                self.notify_capture_sync();
            }
            known = Some(loaded);
            if std::time::Instant::now() < not_before {
                continue;
            }
            let cfg = match load_config(&home) {
                Ok(Some(c)) if c.enabled => c,
                _ => {
                    seen = None;
                    first_seen = None;
                    continue;
                }
            };
            let st = self.sync_state(&cfg);
            let Ok((e, w, s)) = self.store.read(|d| d.capture_queue(st.exchange, st.ws_message, st.stream)) else {
                continue;
            };
            let total = e + w + s;
            if total == 0 {
                seen = None;
                first_seen = None;
                failures = 0;
                continue;
            }
            // Debounce: while rows are still arriving, wait for a quiet moment, but never longer than five seconds.
            let now = std::time::Instant::now();
            let first = *first_seen.get_or_insert(now);
            match seen {
                Some((n, at)) if n == total && now.duration_since(at) >= QUIET => {}
                Some((n, _)) if n == total => continue,
                _ => {
                    seen = Some((total, now));
                    if now.duration_since(first) < Duration::from_secs(5) {
                        continue;
                    }
                }
            }
            let push_opts = PushOptions::default();
            let outcome = tokio::select! {
                biased;
                _ = cancel.cancelled() => return,
                r = self.capture_push(&cfg, &push_opts) => r,
            };
            seen = None;
            first_seen = None;
            let wait = match outcome {
                Ok(o) if o.error.is_none() => {
                    failures = 0;
                    Duration::ZERO
                }
                Ok(o) => {
                    failures = failures.saturating_add(1);
                    let backoff = Duration::from_secs(2u64.saturating_pow(failures.min(8))).min(MAX_BACKOFF);
                    let backoff = if o.fatal { MAX_BACKOFF } else { backoff };
                    o.retry_after_secs.map_or(backoff, |r| backoff.max(Duration::from_secs(r))).min(MAX_BACKOFF)
                }
                Err(e) => {
                    tracing::warn!("capture sync: {e}");
                    failures = failures.saturating_add(1);
                    Duration::from_secs(2u64.saturating_pow(failures.min(8))).min(MAX_BACKOFF)
                }
            };
            not_before = std::time::Instant::now() + wait;
        }
    }
}
