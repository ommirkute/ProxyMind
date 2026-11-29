//! ADR-0023 step 1: a project is addressed in the URL. `/api/v1/projects/{project_id}/<route>` and the legacy
//! `/api/v1/<route>` are the same operations; a project the caller cannot address (malformed, unknown, not served here,
//! or not theirs) is one and the same 404; tokens belong to one project; MCP and events have a per-project address;
//! single-user mode serves the prefixed form too. The other API suites run once with each prefix (`api_project.rs`,
//! `tokens_project.rs`), and `matrix.rs` drives every route and tool under both.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use pm_accounts::{Accounts, ClientInfo, Clock, Config, ManualClock, NewTokenSpec, Role, ServerKey, TokenKind};
use pm_api::listen::{ListenInput, TlsKind, plan, serve_app};
use pm_api::{AppState, ServerMode};
use pm_service::Service;
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::Store;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const PW: &str = "correct horse battery staple";

#[derive(Debug)]
struct Answer {
    status: u16,
    /// Header names (lower case) and values, without the ones that differ by nature (`date`).
    headers: Vec<(String, String)>,
    body: String,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn json(&self) -> Value {
        serde_json::from_str(&self.body).unwrap_or_else(|e| panic!("not JSON ({e}): {}", self.body))
    }
}

async fn http(port: u16, method: &str, path: &str, headers: &[(&str, String)], body: Option<&Value>) -> Answer {
    let body = body.map(Value::to_string).unwrap_or_default();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", body.len()));
    } else if method != "GET" {
        req.push_str("Content-Length: 0\r\n");
    }
    req.push_str("\r\n");
    req.push_str(&body);
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let events = path.ends_with("/events");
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
    let _ = tokio::time::timeout(Duration::from_secs(10), read).await;
    let text = String::from_utf8_lossy(&buf).to_string();
    let (head, body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let mut lines = head.lines();
    let status = lines.next().and_then(|l| l.split(' ').nth(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
    let headers = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .filter(|(k, _)| k != "date")
        .collect();
    Answer { status, headers, body: body.to_string() }
}

struct Server {
    port: u16,
    accounts: Arc<Accounts>,
    owner: String,
    carol: String,
    agent: String,
    /// A token the owner made for a project this server does not serve.
    foreign_token: String,
    project: String,
    foreign: String,
}

impl Server {
    async fn start() -> Self {
        let clock = Arc::new(ManualClock::new(1_700_000_000));
        let accounts = Arc::new(
            Accounts::open_in_memory(ServerKey::from_bytes([5; 32]), Config::insecure_for_tests(), clock.clone())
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
        let foreign = "e".repeat(24);
        accounts.set_membership(&owner.id, &foreign, &owner.id, Role::Owner).unwrap();
        let invite =
            accounts.create_invite(&owner.id, Role::Viewer, Some(&project), Duration::from_secs(3600)).unwrap();
        let carol = accounts.accept_invite(invite.token.expose(), "carol", "carol", PW, &client).unwrap();
        accounts.remove_membership(&owner.id, &project, &carol.id).unwrap();
        let mut spec = NewTokenSpec::new(TokenKind::Agent, "claude");
        spec.role = Role::Tester;
        let agent = accounts.create_token(&owner.id, &owner.id, &project, &spec).unwrap().token.expose().to_string();
        let foreign_token =
            accounts.create_token(&owner.id, &owner.id, &foreign, &spec).unwrap().token.expose().to_string();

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
        let sm = ServerMode::new(accounts.clone(), clock as Arc<dyn Clock>, project.clone(), plan);
        let state = AppState::new(
            svc,
            Actor::parse("human:unused").unwrap(),
            "install-token-that-server-mode-must-refuse".into(),
            "team.pmproj".into(),
        )
        .unwrap()
        .with_server_mode(sm);
        tokio::spawn(async move { serve_app(listener, pm_api::router(state), None).await.unwrap() });
        Self { port, accounts, owner: owner.id, carol: carol.id, agent, foreign_token, project, foreign }
    }

    fn session(&self, user: &str) -> Vec<(&'static str, String)> {
        let s = self.accounts.create_session(user, "test", &ClientInfo::default()).unwrap();
        vec![
            ("Cookie", format!("pm_session={}", s.id.expose())),
            ("X-ProxyMind", "1".to_string()),
            ("Origin", format!("http://127.0.0.1:{}", self.port)),
        ]
    }

    fn bearer(token: &str) -> Vec<(&'static str, String)> {
        vec![("Authorization", format!("Bearer {token}"))]
    }

    async fn get(&self, path: &str, who: &[(&str, String)]) -> Answer {
        http(self.port, "GET", path, who, None).await
    }
}

fn is_uniform_404(a: &Answer) -> bool {
    a.status == 404 && a.json() == json!({ "error": "project not found", "code": "project_not_found" })
}

#[tokio::test]
async fn the_project_list_shows_the_projects_you_belong_to() {
    let s = Server::start().await;
    let owner = s.get("/api/v1/projects", &s.session(&s.owner)).await;
    assert_eq!(owner.status, 200, "{}", owner.body);
    let list = owner.json();
    assert_eq!(list.as_array().unwrap().len(), 1, "only the project this server serves: {list}");
    assert_eq!(list[0]["id"], s.project.as_str());
    assert_eq!(
        (list[0]["role"].as_str(), list[0]["state"].as_str(), list[0]["default"].as_bool()),
        (Some("owner"), Some("active"), Some(true))
    );
    assert_eq!(list[0]["name"], "team");
    // Never a project the caller is not in, and never an error for having none.
    let carol = s.get("/api/v1/projects", &s.session(&s.carol)).await;
    assert_eq!((carol.status, carol.json()), (200, json!([])));
    // A token sees the project it belongs to, with its own role.
    let agent = s.get("/api/v1/projects", &Server::bearer(&s.agent)).await;
    assert_eq!(agent.status, 200, "{}", agent.body);
    assert_eq!(
        (agent.json()[0]["id"].as_str(), agent.json()[0]["role"].as_str()),
        (Some(s.project.as_str()), Some("tester"))
    );
    assert_eq!(s.get("/api/v1/projects", &[]).await.status, 401);
    // A server route is not deprecated and has no prefixed form.
    assert!(owner.header("deprecation").is_none());
}

#[tokio::test]
async fn the_prefixed_and_the_legacy_paths_are_the_same_operation() {
    let s = Server::start().await;
    let who = s.session(&s.owner);
    let legacy = s.get("/api/v1/exchanges?limit=5", &who).await;
    let prefixed = s.get(&format!("/api/v1/projects/{}/exchanges?limit=5", s.project), &who).await;
    assert_eq!((legacy.status, prefixed.status), (200, 200));
    assert_eq!(legacy.json(), prefixed.json());
    // Only the legacy form is marked deprecated, and points at the canonical one (query included).
    assert_eq!(legacy.header("deprecation"), Some("true"));
    assert_eq!(
        legacy.header("link"),
        Some(format!("</api/v1/projects/{}/exchanges?limit=5>; rel=\"successor-version\"", s.project).as_str())
    );
    assert!(prefixed.header("deprecation").is_none() && prefixed.header("link").is_none(), "{:?}", prefixed.headers);
    // The status says who and which project, in both forms.
    let status = s.get(&format!("/api/v1/projects/{}/status", s.project), &who).await.json();
    assert_eq!(status["you_are"], "human:owner");
    // Account routes are server-scoped: not deprecated.
    let me = s.get("/api/v1/auth/me", &who).await;
    assert_eq!(me.status, 200);
    assert!(me.header("deprecation").is_none());
    // A write works under the prefix too (and is audited in this project's chain).
    let made = http(
        s.port,
        "POST",
        &format!("/api/v1/projects/{}/findings", s.project),
        &who,
        Some(&json!({"title":"t","vuln_class":"idor","severity":"low","description":"d","evidence":[],"url":"http://127.0.0.1:9/"})),
    )
    .await;
    assert_eq!(made.status, 200, "{}", made.body);
    let listed = s.get("/api/v1/findings", &who).await.json();
    assert_eq!(listed.as_array().map(Vec::len), Some(1), "the legacy path sees what the prefixed one wrote");
}

#[tokio::test]
async fn a_project_you_cannot_address_is_one_404() {
    let s = Server::start().await;
    let unknown = "0".repeat(24);
    let owner = s.session(&s.owner);
    // Owner: the unknown id, the one they belong to elsewhere, malformed ones.
    let mut cases = Vec::new();
    for id in [
        unknown.as_str(),
        s.foreign.as_str(),
        "not-an-id",
        "",
        "0123456789ABCDEF01234567",
        "0123456789abcdef0123456",
        "%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30%30",
        "..",
        "0123456789abcdef01234567/..",
    ] {
        cases.push(("owner", id.to_string(), s.get(&format!("/api/v1/projects/{id}/status"), &owner).await));
    }
    // Someone who belongs to nothing, at this server's real project: not "forbidden", not found.
    let carol = s.session(&s.carol);
    cases.push((
        "non-member",
        s.project.clone(),
        s.get(&format!("/api/v1/projects/{}/status", s.project), &carol).await,
    ));
    cases.push(("non-member", unknown.clone(), s.get(&format!("/api/v1/projects/{unknown}/status"), &carol).await));
    // A token addressing a project that is not its own.
    let agent = Server::bearer(&s.agent);
    cases.push(("token", s.foreign.clone(), s.get(&format!("/api/v1/projects/{}/status", s.foreign), &agent).await));
    cases.push(("token", unknown.clone(), s.get(&format!("/api/v1/projects/{unknown}/status"), &agent).await));
    // Writes and streams as well.
    cases.push((
        "owner (post)",
        unknown.clone(),
        http(s.port, "POST", &format!("/api/v1/projects/{unknown}/replay"), &owner, Some(&json!({}))).await,
    ));
    cases.push(("owner (events)", unknown.clone(), s.get(&format!("/api/v1/projects/{unknown}/events"), &owner).await));

    let first = &cases[0].2;
    for (who, id, a) in &cases {
        assert!(is_uniform_404(a), "{who} at {id:?}: {} {}", a.status, a.body);
        assert_eq!(a.body, first.body, "{who} at {id:?}: the body differs");
        assert_eq!(a.headers, first.headers, "{who} at {id:?}: the headers differ");
    }
    assert!(first.header("content-type").is_some_and(|c| c.starts_with("application/json")));

    // The legacy path keeps answering as it did: a non-member is forbidden, saying why.
    let legacy = s.get("/api/v1/status", &carol).await;
    assert_eq!((legacy.status, legacy.json()["code"].as_str()), (403, Some("not_a_member")));
    // Nobody is told anything without signing in.
    let anon = s.get(&format!("/api/v1/projects/{unknown}/status"), &[]).await;
    let anon_real = s.get(&format!("/api/v1/projects/{}/status", s.project), &[]).await;
    assert_eq!((anon.status, anon_real.status), (401, 401));
    assert_eq!(anon.body, anon_real.body);
}

/// Not a proof (timing never is), but a guard against the obvious: a project that is not yours must not take visibly
/// longer or shorter than one that does not exist, since both are decided from the same lookups.
#[tokio::test]
async fn the_404_does_not_depend_on_whether_the_project_exists() {
    let s = Server::start().await;
    let carol = s.session(&s.carol);
    let (real, unknown) =
        (format!("/api/v1/projects/{}/status", s.project), format!("/api/v1/projects/{}/status", "0".repeat(24)));
    let times = |path: String| {
        let carol = carol.clone();
        let port = s.port;
        async move {
            let mut v = Vec::new();
            for _ in 0..40 {
                let t = Instant::now();
                let a = http(port, "GET", &path, &carol, None).await;
                assert_eq!(a.status, 404);
                v.push(t.elapsed());
            }
            v.sort();
            v[v.len() / 2]
        }
    };
    let (a, b) = (times(real).await, times(unknown).await);
    let (lo, hi) = (a.min(b), a.max(b));
    assert!(hi < lo * 4 + Duration::from_millis(5), "medians differ too much: {a:?} and {b:?}");
}

#[tokio::test]
async fn tokens_belong_to_one_project() {
    let s = Server::start().await;
    let own = format!("/api/v1/projects/{}/status", s.project);
    let agent = Server::bearer(&s.agent);
    let ok = s.get(&own, &agent).await;
    assert_eq!(ok.status, 200, "{}", ok.body);
    assert_eq!(ok.json()["you_are"], "agent:claude");
    // At another project's path: the one 404, even though the token is valid and the path would be allowed at home.
    let other = s.get(&format!("/api/v1/projects/{}/status", s.foreign), &agent).await;
    assert!(is_uniform_404(&other), "{} {}", other.status, other.body);
    // A token made for the other project is not valid here, anywhere: the same 401 as a token that never existed.
    let foreign = Server::bearer(&s.foreign_token);
    let (here, there, junk) = (
        s.get(&own, &foreign).await,
        s.get(&format!("/api/v1/projects/{}/status", s.foreign), &foreign).await,
        s.get(&own, &Server::bearer("pm3_agent_0000000000000000000000000000000000000000000000000000")).await,
    );
    assert_eq!((here.status, there.status, junk.status), (401, 401, 401));
    assert_eq!(here.body, junk.body);
    // The legacy path gives a token its own project.
    assert_eq!(s.get("/api/v1/status", &agent).await.status, 200);
    // And a token never reaches the account endpoints, prefixed or not.
    let account = s.get("/api/v1/auth/users", &agent).await;
    assert_eq!((account.status, account.json()["code"].as_str()), (403, Some("token_not_allowed")));
}

#[tokio::test]
async fn server_routes_have_no_prefixed_form() {
    let s = Server::start().await;
    let owner = s.session(&s.owner);
    for tail in ["auth/state", "auth/users", "auth/login", "projects", "auth"] {
        let path = format!("/api/v1/projects/{}/{tail}", s.project);
        for who in [owner.clone(), vec![]] {
            let a = s.get(&path, &who).await;
            assert_eq!((a.status, a.json()["code"].as_str()), (404, Some("not_found")), "{path}");
        }
    }
    // The members of a project belong to it, though they live under `/auth/`.
    let members = s.get(&format!("/api/v1/projects/{}/auth/members", s.project), &owner).await;
    assert_eq!(members.status, 200, "{}", members.body);
    assert_eq!(members.json().as_array().map(Vec::len), Some(1));
    assert_eq!(s.get("/api/v1/auth/members", &owner).await.json(), members.json());
}

#[tokio::test]
async fn mcp_and_events_have_a_per_project_address() {
    let s = Server::start().await;
    let agent = Server::bearer(&s.agent);
    let hello = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {} });
    for path in [format!("/api/v1/projects/{}/mcp", s.project), "/api/v1/mcp".to_string()] {
        let a = http(s.port, "POST", &path, &agent, Some(&hello)).await;
        assert_eq!(a.status, 200, "{path}: {}", a.body);
        assert!(a.json()["result"]["serverInfo"].is_object(), "{}", a.body);
    }
    let tools =
        json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": { "name": "roe_get", "arguments": {} } });
    let a = http(s.port, "POST", &format!("/api/v1/projects/{}/mcp", s.project), &agent, Some(&tools)).await;
    assert_eq!(a.status, 200, "{}", a.body);
    assert!(a.json()["result"]["isError"] != true, "{}", a.body);
    let other = http(s.port, "POST", &format!("/api/v1/projects/{}/mcp", s.foreign), &agent, Some(&hello)).await;
    assert!(is_uniform_404(&other), "{} {}", other.status, other.body);

    let owner = s.session(&s.owner);
    let stream = s.get(&format!("/api/v1/projects/{}/events", s.project), &owner).await;
    assert_eq!(stream.status, 200);
    assert!(stream.header("content-type").is_some_and(|c| c.starts_with("text/event-stream")), "{:?}", stream.headers);
    let other = s.get(&format!("/api/v1/projects/{}/events", s.foreign), &owner).await;
    assert!(is_uniform_404(&other));
}

// ---- single-user mode ---------------------------------------------------------------------------------------------

const TOKEN: &str = "t0k3n-for-tests-0123456789abcdef0123456789";

async fn single_user() -> (u16, String) {
    let svc = Service::new(
        Store::open_in_memory().unwrap(),
        Policy::new(Roe::parse("version: 1\nscope:\n  include: [\"http://127.0.0.1:9/\"]\n").unwrap()),
    )
    .unwrap();
    let state = AppState::new(Arc::new(svc), Actor::parse("human:tester").unwrap(), TOKEN.into(), "solo.pmproj".into())
        .unwrap();
    let id = (*state.project_id).clone();
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move { axum::serve(l, pm_api::router(state)).await.unwrap() });
    (port, id)
}

#[tokio::test]
async fn single_user_mode_serves_the_prefixed_form_too() {
    let (port, id) = single_user().await;
    let auth = vec![("Authorization", format!("Bearer {TOKEN}"))];
    let legacy = http(port, "GET", "/api/v1/status", &auth, None).await;
    let prefixed = http(port, "GET", &format!("/api/v1/projects/{id}/status"), &auth, None).await;
    assert_eq!((legacy.status, prefixed.status), (200, 200));
    assert_eq!(legacy.json(), prefixed.json());
    // No account, no deprecation: the unprefixed form is how this mode is used.
    assert!(legacy.header("deprecation").is_none() && prefixed.header("deprecation").is_none());
    let list = http(port, "GET", "/api/v1/projects", &auth, None).await;
    assert_eq!(list.status, 200, "{}", list.body);
    assert_eq!((list.json()[0]["id"].as_str(), list.json()[0]["role"].as_str()), (Some(id.as_str()), Some("owner")));
    assert_eq!(list.json().as_array().map(Vec::len), Some(1));
    // Another id, a malformed one and a server route under the prefix.
    for tail in ["0000000000000000000000ff/status", "nope/status"] {
        let a = http(port, "GET", &format!("/api/v1/projects/{tail}"), &auth, None).await;
        assert!(is_uniform_404(&a), "{tail}: {} {}", a.status, a.body);
    }
    let a = http(port, "GET", &format!("/api/v1/projects/{id}/auth/state"), &auth, None).await;
    assert_eq!((a.status, a.json()["code"].as_str()), (404, Some("not_found")));
    // The install token is still needed, and still answers 401 before anything about projects.
    for path in
        [format!("/api/v1/projects/{id}/status"), "/api/v1/projects/0000000000000000000000ff/status".to_string()]
    {
        assert_eq!(http(port, "GET", &path, &[], None).await.status, 401, "{path}");
    }
    // A write under the prefix still needs the marker header.
    let w = http(port, "POST", &format!("/api/v1/projects/{id}/findings"), &auth, Some(&json!({}))).await;
    assert_eq!(w.status, 403);
}
