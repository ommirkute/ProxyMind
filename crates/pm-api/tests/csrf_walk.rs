//! ADR-0022 step 9 (threat model F-11, checklist item 3): the CSRF layers on every state-changing route, and no `GET`
//! route that writes.
//!
//! Walks the contract table (`pm_api::contracts::operations()`, which the matrix test ties to the router) in server
//! mode over a real socket. For every non-`GET` route, with and without the owner's session cookie, a request is refused
//! with `403 csrf` when it lacks `X-ProxyMind: 1`, lacks an `Origin` (and `Sec-Fetch-Site: same-origin`), carries
//! another site's `Origin`, or says `Sec-Fetch-Site: cross-site` / `same-site` / `none`, even when everything else is
//! right. The control request (all headers right) is never refused for that reason. Then every `GET` route is driven
//! as the owner and must leave the project's store untouched (the one exception, the OIDC callback, is a `GET` that
//! signs in and writes to `server.db`, not the project; it is public, needs the state cookie, and is tested in
//! `oidc.rs`).

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pm_accounts::{Accounts, ClientInfo, Clock, Config, ManualClock, Role, ServerKey};
use pm_api::listen::{ListenInput, TlsKind, plan, serve_app};
use pm_api::{AppState, ServerMode};
use pm_service::Service;
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::Store;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PW: &str = "correct horse battery staple";

struct Server {
    port: u16,
    session: String,
    svc: Arc<Service>,
    project: String,
}

impl Server {
    async fn start() -> Self {
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let accounts = Arc::new(
            Accounts::open_in_memory(ServerKey::from_bytes([9; 32]), Config::insecure_for_tests(), clock.clone())
                .unwrap(),
        );
        let svc = Arc::new(
            Service::new(
                Store::open_in_memory().unwrap(),
                Policy::new(Roe::parse("version: 1\nscope:\n  include: [\"http://127.0.0.1:9/\"]\n").unwrap()),
            )
            .unwrap(),
        );
        let project = svc.project_id().unwrap();
        let client = ClientInfo::default();
        let setup = accounts.create_setup_token().unwrap();
        let owner = accounts.bootstrap_owner(setup.token.expose(), "owner", "Owner", PW, &client).unwrap();
        accounts.set_membership(&owner.id, &project, &owner.id, Role::Owner).unwrap();
        let session = accounts.create_session(&owner.id, "test", &client).unwrap().id.expose().to_string();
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
        let sm = ServerMode::new(accounts, clock as Arc<dyn Clock>, project.clone(), plan);
        let state = AppState::new(
            svc.clone(),
            Actor::parse("human:unused").unwrap(),
            "install-token-that-server-mode-must-refuse".into(),
            "csrf.pmproj".into(),
        )
        .unwrap()
        .with_server_mode(sm);
        tokio::spawn(async move { serve_app(listener, pm_api::router(state), None).await.unwrap() });
        Self { port, session, svc, project }
    }

    /// One request with exactly these extra headers; returns the status and the body.
    async fn call(&self, method: &str, path: &str, headers: &[(&str, String)], body: &str) -> (u16, String) {
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n", self.port);
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            req.push_str("Content-Type: application/json\r\n");
        }
        if method != "GET" {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");
        req.push_str(body);
        let mut s = TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        s.write_all(req.as_bytes()).await.unwrap();
        let events = path.ends_with("/events") || path.contains("/events?");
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
        let _ = tokio::time::timeout(Duration::from_secs(20), read).await;
        let text = String::from_utf8_lossy(&buf).to_string();
        let status = text.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default();
        (status, body)
    }
}

/// A concrete path for a route template: ids that name nothing, so no real object is touched.
fn concrete(path: &str, id_is_string: bool) -> String {
    path.split('/')
        .map(|seg| match seg {
            "{id}" if id_is_string => "x".to_string(),
            "{id}" => "999999".to_string(),
            "{action}" => "cancel".into(),
            "{decision}" => "approve".into(),
            "{kind}" => "request".into(),
            "{addr}" => "192.0.2.1".into(),
            "{user_id}" => "u_00000000000000000000000000000000".into(),
            s if s.starts_with('{') => "x".to_string(),
            s => s.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The paths a route is served at: the legacy one, and for a project route the canonical one (ADR-0023). The layers
/// run in the guard, before the project is resolved, so both forms must refuse alike.
fn forms(project: &str, op: &pm_api::contracts::Operation) -> Vec<String> {
    let legacy = concrete(&op.path, op.id_is_string);
    let mut out = vec![legacy.clone()];
    if op.scope == pm_api::Scope::Project {
        out.push(format!("/api/v1/projects/{project}{}", legacy.strip_prefix("/api/v1").unwrap()));
    }
    out
}

fn is_csrf(status: u16, body: &str) -> bool {
    status == 403 && body.contains("\"code\":\"csrf\"")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_state_changing_route_refuses_a_request_without_the_csrf_layers() {
    let server = Server::start().await;
    let origin = format!("http://127.0.0.1:{}", server.port);
    let cookie = format!("pm_session={}", server.session);
    let mut walked = 0;
    for op in pm_api::contracts::operations() {
        let method = op.method.to_ascii_uppercase();
        if method == "GET" {
            continue;
        }
        for path in forms(&server.project, &op) {
            for with_cookie in [true, false] {
                let mut base: Vec<(&str, String)> = Vec::new();
                if with_cookie {
                    base.push(("Cookie", cookie.clone()));
                }
                let x = ("X-ProxyMind", "1".to_string());
                let good_origin = ("Origin", origin.clone());
                let cases: Vec<(&str, Vec<(&str, String)>)> = vec![
                    ("no X-ProxyMind", vec![good_origin.clone()]),
                    ("X-ProxyMind: 0", vec![("X-ProxyMind", "0".into()), good_origin.clone()]),
                    ("no Origin and no Sec-Fetch-Site", vec![x.clone()]),
                    ("another site's Origin", vec![x.clone(), ("Origin", "http://evil.example".into())]),
                    (
                        "the right host on another scheme",
                        vec![x.clone(), ("Origin", format!("https://127.0.0.1:{}", server.port))],
                    ),
                    ("the right host on another port", vec![x.clone(), ("Origin", "http://127.0.0.1:1".into())]),
                    ("Origin null", vec![x.clone(), ("Origin", "null".into())]),
                    (
                        "Sec-Fetch-Site: cross-site",
                        vec![x.clone(), good_origin.clone(), ("Sec-Fetch-Site", "cross-site".into())],
                    ),
                    (
                        "Sec-Fetch-Site: same-site",
                        vec![x.clone(), good_origin.clone(), ("Sec-Fetch-Site", "same-site".into())],
                    ),
                    ("Sec-Fetch-Site: none", vec![x.clone(), good_origin.clone(), ("Sec-Fetch-Site", "none".into())]),
                    (
                        "Sec-Fetch-Site: cross-site without Origin",
                        vec![x.clone(), ("Sec-Fetch-Site", "cross-site".into())],
                    ),
                ];
                for (what, extra) in cases {
                    let mut headers = base.clone();
                    headers.extend(extra);
                    let (status, body) = server.call(&method, &path, &headers, "").await;
                    assert!(
                        is_csrf(status, &body),
                        "{method} {path} ({}): {what} must be refused as csrf, got {status}: {body}",
                        if with_cookie { "with the session cookie" } else { "no cookie" }
                    );
                }
                // The control: every layer right. Whatever else happens (400, 401, 404...), it is not the CSRF refusal.
                let mut headers = base.clone();
                headers.push(x);
                headers.push(good_origin);
                let (status, body) = server.call(&method, &path, &headers, "").await;
                assert!(!is_csrf(status, &body), "{method} {path}: a correct request was refused as csrf: {body}");
                // Same Origin rule through Sec-Fetch-Site alone (no Origin header), as some clients send.
                let mut headers = base;
                headers.push(("X-ProxyMind", "1".into()));
                headers.push(("Sec-Fetch-Site", "same-origin".into()));
                let (status, body) = server.call(&method, &path, &headers, "").await;
                assert!(!is_csrf(status, &body), "{method} {path}: same-origin without Origin was refused: {body}");
            }
        }
        walked += 1;
    }
    assert!(walked > 90, "only {walked} state-changing routes were walked: has the contract table changed shape?");
}

/// The promise F-11 asks for: a `GET` changes nothing in the project. Every `GET` route is driven as the owner and the
/// project store's change counter must not move.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_get_route_writes_to_the_project() {
    let server = Server::start().await;
    let origin = format!("http://127.0.0.1:{}", server.port);
    let headers = vec![
        ("Cookie", format!("pm_session={}", server.session)),
        ("X-ProxyMind", "1".to_string()),
        ("Origin", origin),
    ];
    // Let any lazy first-use writes (the project id, defaults) happen once before counting.
    let _ = server.call("GET", "/api/v1/status", &headers, "").await;
    let mut walked = 0;
    let mut writers = Vec::new();
    for op in pm_api::contracts::operations() {
        if !op.method.eq_ignore_ascii_case("get") {
            continue;
        }
        for path in forms(&server.project, &op) {
            let count = || server.svc.store_handle().read(|s| (s.total_changes(), s.last_audit_seq().unwrap_or(0)));
            let (before, audit_before) = count();
            let (status, _) = server.call("GET", &path, &headers, "").await;
            assert_ne!(status, 0, "GET {path}: no answer");
            let (after, audit_after) = count();
            // An audit record of a read (an export of evidence is audited) is a log entry, not a change of project data.
            let audited = audit_after - audit_before;
            if after - before > audited {
                writers.push(format!(
                    "GET {} wrote {} rows besides {audited} audit records",
                    op.path,
                    after - before - audited
                ));
            }
            walked += 1;
        }
    }
    assert!(walked > 80, "only {walked} GET routes were walked");
    assert!(writers.is_empty(), "GET routes must not change state: {writers:?}");
}
