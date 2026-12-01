//! A project server with a catalogue, for the host and isolation tests (ADR-0023 step 3): real project files under a
//! temporary server home, a `ProjectHost`, the real router on a real socket, and accounts made directly.

#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use pm_accounts::{
    Accounts, ClientInfo, Clock, Config, HostLimits, ManualClock, NewTokenSpec, Role, ServerKey, TokenKind, User,
};
use pm_api::host::create_managed;
use pm_api::listen::{ListenInput, TlsKind, plan, serve_app};
use pm_api::{AppState, HostConfig, ProjectHost, ServerMode};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const PW: &str = "correct horse battery staple";

/// The scope of every test project: a closed port, so nothing here reaches a real target.
pub const ROE: &str = "version: 1\nscope:\n  include: [\"http://127.0.0.1:9/\"]\n";

pub struct TempDir(pub PathBuf);

impl TempDir {
    pub fn new(name: &str) -> Self {
        let mut b = [0u8; 6];
        ring_fill(&mut b);
        let p = std::env::temp_dir().join(format!(
            "pm-api-{name}-{}-{}",
            std::process::id(),
            b.iter().map(|x| format!("{x:02x}")).collect::<String>()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

fn ring_fill(b: &mut [u8]) {
    let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_nanos();
    for (i, x) in b.iter_mut().enumerate() {
        *x = ((t >> (i * 8)) & 0xff) as u8 ^ (i as u8).wrapping_mul(37);
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub enum Who {
    Session(String),
    Token(String),
    Nobody,
}

/// An answer read whole: status, headers (names lower-cased) and the body's bytes.
pub struct Raw {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Raw {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).to_string()
    }
}

pub struct Multi {
    pub port: u16,
    pub accounts: Arc<Accounts>,
    pub host: Arc<ProjectHost>,
    pub home: PathBuf,
    _dir: TempDir,
    pub admin: User,
    /// The accounts' clock (and the server's): advance it to age a sign-in past "fresh".
    pub clock: Arc<ManualClock>,
}

impl Multi {
    pub async fn start(limits: HostLimits) -> Self {
        Self::start_with(limits, |_| {}).await
    }

    pub async fn start_with(limits: HostLimits, tune: impl FnOnce(&mut HostConfig)) -> Self {
        let dir = TempDir::new("multi");
        let home = dir.0.join("server");
        std::fs::create_dir_all(&home).unwrap();
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let accounts = Arc::new(
            Accounts::open_in_memory(ServerKey::from_bytes([9; 32]), Config::insecure_for_tests(), clock.clone())
                .unwrap(),
        );
        let setup = accounts.create_setup_token().unwrap();
        let admin = accounts.bootstrap_owner(setup.token.expose(), "root", "Root", PW, &ClientInfo::default()).unwrap();
        let mut cfg = HostConfig::new(home.clone(), limits);
        tune(&mut cfg);
        let host = ProjectHost::new(accounts.clone(), cfg);
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let listen: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let plan = plan(&ListenInput {
            listen,
            tls: TlsKind::None,
            behind_proxy: false,
            trusted_proxies: &[],
            public_url: None,
            extra_hosts: &[],
        })
        .unwrap();
        let sm = ServerMode::multi(accounts.clone(), clock.clone() as Arc<dyn Clock>, plan);
        let state = AppState::for_host(host.clone(), sm).unwrap();
        tokio::spawn(async move { serve_app(listener, pm_api::router(state), None).await.unwrap() });
        Self { port, accounts, host, home, _dir: dir, admin, clock }
    }

    /// An account with no membership anywhere.
    pub fn user(&self, name: &str) -> User {
        let invite =
            self.accounts.create_invite(&self.admin.id, Role::Viewer, None, Duration::from_secs(3600)).unwrap();
        self.accounts.accept_invite(invite.token.expose(), name, name, PW, &ClientInfo::default()).unwrap()
    }

    /// A project owned by `owner`, with the given rules of engagement.
    pub fn project_with(&self, name: &str, owner: &User, roe: &str) -> String {
        create_managed(&self.accounts, &self.home, pm_accounts::CONSOLE, name, &owner.id, roe).unwrap().id
    }

    pub fn project(&self, name: &str, owner: &User) -> String {
        self.project_with(name, owner, ROE)
    }

    pub fn member(&self, project: &str, owner: &User, user: &User, role: Role) {
        self.accounts.set_membership(&owner.id, project, &user.id, role).unwrap();
    }

    pub fn token(&self, owner: &User, project: &str, name: &str, role: Role) -> String {
        let mut spec = NewTokenSpec::new(TokenKind::Agent, name);
        spec.role = role;
        self.accounts.create_token(&owner.id, &owner.id, project, &spec).unwrap().token.expose().to_string()
    }

    /// A capture token (ADR-0023 step 7): it may upload captured traffic to `project` and do nothing else.
    pub fn capture_token(&self, owner: &User, project: &str, name: &str) -> String {
        let spec = NewTokenSpec::new(TokenKind::Capture, name);
        self.accounts.create_token(&owner.id, &owner.id, project, &spec).unwrap().token.expose().to_string()
    }

    pub fn session_of(&self, user: &User) -> Who {
        Who::Session(
            self.accounts.create_session(&user.id, "test", &ClientInfo::default()).unwrap().id.expose().to_string(),
        )
    }

    /// One request. A session is created per call by the caller of [`Multi::session_of`]; here it is only sent.
    pub async fn call(&self, who: &Who, method: &str, path: &str, body: Option<&Value>) -> (u16, String) {
        self.call_for(who, method, path, body, Duration::from_secs(60), false).await
    }

    pub async fn call_for(
        &self,
        who: &Who,
        method: &str,
        path: &str,
        body: Option<&Value>,
        wait: Duration,
        stream: bool,
    ) -> (u16, String) {
        let mut headers = vec![
            ("Host".to_string(), format!("127.0.0.1:{}", self.port)),
            ("Connection".to_string(), "close".to_string()),
        ];
        match who {
            Who::Session(s) => {
                headers.push(("Cookie".into(), format!("pm_session={s}")));
                headers.push(("X-ProxyMind".into(), "1".into()));
                headers.push(("Origin".into(), format!("http://127.0.0.1:{}", self.port)));
            }
            Who::Token(t) => headers.push(("Authorization".into(), format!("Bearer {t}"))),
            Who::Nobody => {
                headers.push(("X-ProxyMind".into(), "1".into()));
                headers.push(("Origin".into(), format!("http://127.0.0.1:{}", self.port)));
            }
        }
        let body = body.map(Value::to_string).unwrap_or_default();
        let mut req = format!("{method} {path} HTTP/1.1\r\n");
        for (k, v) in &headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()));
        } else if method != "GET" {
            req.push_str("Content-Length: 0\r\n");
        }
        req.push_str("\r\n");
        req.push_str(&body);
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        // An event stream never ends: with `stream` the answer is whatever arrives within `wait`; without it, an
        // event-stream path still returns once the headers are in.
        let events = !stream && (path.ends_with("/events") || path.contains("/events?"));
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        let read = async {
            loop {
                match s.read(&mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if events && buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                }
            }
        };
        let _ = tokio::time::timeout(wait, read).await;
        let text = String::from_utf8_lossy(&buf).to_string();
        let status = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        (status, body)
    }

    /// Opens an event stream and keeps the connection: read it with [`Sse::read_until`], close it by dropping it.
    pub async fn open_stream(&self, who: &Who, path: &str) -> Sse {
        let mut req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n", self.port);
        match who {
            Who::Session(s) => {
                req.push_str(&format!("Cookie: pm_session={s}\r\nX-ProxyMind: 1\r\n"));
                req.push_str(&format!("Origin: http://127.0.0.1:{}\r\n", self.port));
            }
            Who::Token(t) => req.push_str(&format!("Authorization: Bearer {t}\r\n")),
            Who::Nobody => {
                req.push_str(&format!("X-ProxyMind: 1\r\nOrigin: http://127.0.0.1:{}\r\n", self.port));
            }
        }
        req.push_str("\r\n");
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        Sse { s, buf: Vec::new() }
    }

    /// One request whose answer is read whole as bytes, with its headers (names lower-cased): for downloads.
    pub async fn call_raw(&self, who: &Who, method: &str, path: &str, body: Option<&Value>) -> Raw {
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n", self.port);
        match who {
            Who::Session(s) => {
                req.push_str(&format!("Cookie: pm_session={s}\r\nX-ProxyMind: 1\r\n"));
                req.push_str(&format!("Origin: http://127.0.0.1:{}\r\n", self.port));
            }
            Who::Token(t) => req.push_str(&format!("Authorization: Bearer {t}\r\n")),
            Who::Nobody => {
                req.push_str(&format!("X-ProxyMind: 1\r\nOrigin: http://127.0.0.1:{}\r\n", self.port));
            }
        }
        let body = body.map(Value::to_string).unwrap_or_default();
        if body.is_empty() {
            req.push_str("Content-Length: 0\r\n");
        } else {
            req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(&body);
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(120), s.read_to_end(&mut buf)).await;
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").map_or(buf.len(), |i| i + 4);
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let headers = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        Raw { status, headers, body: buf[split..].to_vec() }
    }

    /// One request with raw bytes as its body (an upload), the answer read whole. `lie` sends a `Content-Length` that
    /// is not the body's length (a client that says one thing and sends another).
    pub async fn upload(&self, who: &Who, path: &str, body: &[u8], extra: &[(&str, &str)], lie: Option<usize>) -> Raw {
        let mut req = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n", self.port);
        match who {
            Who::Session(s) => {
                req.push_str(&format!("Cookie: pm_session={s}\r\nX-ProxyMind: 1\r\n"));
                req.push_str(&format!("Origin: http://127.0.0.1:{}\r\n", self.port));
            }
            Who::Token(t) => req.push_str(&format!("Authorization: Bearer {t}\r\n")),
            Who::Nobody => {
                req.push_str(&format!("X-ProxyMind: 1\r\nOrigin: http://127.0.0.1:{}\r\n", self.port));
            }
        }
        for (k, v) in extra {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        req.push_str(&format!(
            "Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            lie.unwrap_or(body.len())
        ));
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        // The server may answer (and close) before it has read everything: that is not an error here.
        let _ = s.write_all(body).await;
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(120), s.read_to_end(&mut buf)).await;
        let split = buf.windows(4).position(|w| w == b"\r\n\r\n").map_or(buf.len(), |i| i + 4);
        let head = String::from_utf8_lossy(&buf[..split]).to_string();
        let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let headers = head
            .lines()
            .skip(1)
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
            .collect();
        Raw { status, headers, body: buf[split..].to_vec() }
    }

    /// The `Service` of an open project (opens it, and lets go of it again).
    pub async fn service(&self, id: &str) -> Arc<pm_service::Service> {
        self.host.get(id).await.unwrap().service().clone()
    }
}

/// The `data` of each event of this name in the text of a stream, as JSON.
pub fn events_in(text: &str, name: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut current = "";
    for line in text.lines() {
        if let Some(n) = line.strip_prefix("event: ") {
            current = n.trim();
        } else if let Some(d) = line.strip_prefix("data: ")
            && current == name
            && let Ok(v) = serde_json::from_str::<Value>(d)
        {
            out.push(v);
        }
    }
    out
}

/// An open event stream (see [`Multi::open_stream`]): what has arrived so far, and a way to wait for more. Dropping it
/// closes the connection, which is what a closed browser tab does.
pub struct Sse {
    s: TcpStream,
    buf: Vec<u8>,
}

impl Sse {
    /// Reads until `done(everything so far)` is true or `wait` has passed; says which.
    pub async fn read_until(&mut self, done: impl Fn(&str) -> bool, wait: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + wait;
        let mut chunk = [0u8; 4096];
        loop {
            if done(&self.text()) {
                return true;
            }
            let left = deadline.saturating_duration_since(tokio::time::Instant::now());
            match tokio::time::timeout(left, self.s.read(&mut chunk)).await {
                Ok(Ok(n)) if n > 0 => self.buf.extend_from_slice(&chunk[..n]),
                _ => return done(&self.text()),
            }
        }
    }

    /// Everything received so far (the status line and headers included).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.buf).to_string()
    }

    pub fn status(&self) -> u16 {
        self.text().split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0)
    }

    /// The `data` of each event of this name received so far, as JSON.
    pub fn events(&self, name: &str) -> Vec<Value> {
        events_in(&self.text(), name)
    }

    /// The presence id the stream's `hello` event gave (`None` when it said `null` or has not come yet).
    pub fn presence_id(&self) -> Option<String> {
        self.events("hello").first()?["presence_id"].as_str().map(str::to_string)
    }

    /// Whether the `hello` event has come.
    pub fn has_hello(&self) -> bool {
        !self.events("hello").is_empty()
    }
}

/// A registered owner principal on a service, for seeding data directly.
pub fn seed_actor(svc: &pm_service::Service) -> pm_service::pm_policy::Actor {
    let actor = pm_service::pm_policy::Actor::parse("human:seed").unwrap();
    svc.register_principal(&pm_service::access::Principal::new(actor.clone(), pm_service::access::Role::Owner));
    actor
}

pub fn uniform_404(body: &str) -> bool {
    serde_json::from_str::<Value>(body)
        .is_ok_and(|v| v == json!({ "error": "project not found", "code": "project_not_found" }))
}

pub fn exists(p: &Path) -> bool {
    p.exists()
}
