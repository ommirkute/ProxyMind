//! REST API and live event stream for the UI (and any other client).
//!
//! Every route calls `pm-service`, so the same rules apply as for agents
//! (ADR-0005). In single-user mode (the default) the API acts as one human
//! user, set when it starts. In **server mode** (`AppState::with_server_mode`,
//! `proxymind serve --accounts`, ADR-0022) every request is from the signed-in
//! account: see `server_mode`, `auth_api` and `listen`, and `docs/server-mode.md`.
//!
//! Security in single-user mode (it runs on the tester's machine next to client
//! data):
//! - binds to loopback by default; refuses requests whose `Host` isn't
//!   localhost (stops DNS-rebinding attacks from web pages);
//! - every request needs the per-install token, as `Authorization: Bearer`
//!   or the `pm_token` cookie set by `/auth?token=…`;
//! - requests that change anything must carry `X-ProxyMind: 1`, which a
//!   cross-site form or image can't send.
//!
//! `pm3_` tokens (ADR-0022 step 5, `tokens_api`, `mcp_api`) work in both modes: `Authorization: Bearer pm3_…` makes the
//! request act as the token's actor (`agent:<name>`, `ci:<name>`, `plugin:<name>`), with the token's tier cap enforced
//! by the policy gate. In single-user mode the install token still means the human.

mod auth_api;
mod capture_api;
mod contract_table;
pub mod contracts;
pub mod egress_api;
mod export_api;
pub mod host;
pub mod import_api;
pub mod lifecycle;
mod lifecycle_api;
pub mod listen;
mod mcp_api;
mod oidc_api;
mod oidc_http;
mod passkey_api;
mod project;
mod route_perms;
mod routes;
pub mod server_mode;
mod tokens_api;

pub use host::{HostConfig, HostError, ProjectHost};
pub use project::ProjectCtx;
pub use route_perms::{RoutePerm, Scope, route_perm, route_scope};
pub use server_mode::{AuthContext, ConnInfo, Me, ServerMode, TokenContext, safe_next};

use std::path::PathBuf;
use std::sync::Arc;

use axum::Router;
use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderMap, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use pm_service::Service;
use pm_service::pm_policy::Actor;

mod assets {
    include!(concat!(env!("OUT_DIR"), "/assets.rs"));
}

#[derive(Clone)]
pub struct AppState {
    /// The one project of single-user mode and of the library path (`with_server_mode`'s adopted project): its service
    /// and assistant. A project server started with `serve` has none: its projects come from `host`.
    local: Option<(Arc<Service>, Arc<pm_assistant::Assistant>)>,
    /// Server mode: where the projects are (ADR-0023).
    pub host: Option<Arc<ProjectHost>>,
    /// The human the UI acts as.
    pub actor: Actor,
    pub token: Arc<String>,
    pub project: Arc<String>,
    /// The served project's id (setting `project_id`): what `/api/v1/projects/{project_id}/...` names (ADR-0023).
    pub project_id: Arc<String>,
    /// How browsers connect: the proxy address and the CA to trust.
    pub setup: Arc<ProxySetup>,
    /// Server mode (accounts, sessions, TLS); `None` is single-user mode, where `actor` and `token` rule.
    pub server: Option<Arc<ServerMode>>,
    /// Single-user mode: the install's `pm3_` tokens (`<home>/tokens.json`). `None` means this process has no token
    /// store, and a `pm3_` bearer is refused. Server mode keeps tokens in `server.db` and never reads this.
    pub tokens: Option<Arc<pm_accounts::TokenFile>>,
}

/// What the Proxy setup page shows.
#[derive(Debug, Clone, Default)]
pub struct ProxySetup {
    /// e.g. 127.0.0.1:8080, when this process runs the proxy.
    pub proxy: Option<String>,
    /// The CA certificate (PEM) browsers must trust for HTTPS.
    pub ca_pem: Option<String>,
}

impl ProxySetup {
    /// SHA-256 of the CA certificate (DER), as browsers show it (`AB:CD:…`).
    pub fn ca_fingerprint(&self) -> Option<String> {
        let pem = self.ca_pem.as_deref()?;
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect::<Vec<_>>().join("");
        let der = pm_service::pm_tools::codec::base64_decode(b64.trim(), false).ok()?;
        let digest = ring::digest::digest(&ring::digest::SHA256, &der);
        Some(digest.as_ref().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(":"))
    }
}

impl AppState {
    pub fn new(service: Arc<Service>, actor: Actor, token: String, project: String) -> anyhow::Result<Self> {
        let assistant = Arc::new(pm_assistant::Assistant::new(service.clone()).map_err(|e| anyhow::anyhow!("{e}"))?);
        let project_id = Arc::new(service.project_id().map_err(|e| anyhow::anyhow!("{e}"))?);
        Ok(Self {
            local: Some((service, assistant)),
            host: None,
            project_id,
            actor,
            token: Arc::new(token),
            project: Arc::new(project),
            setup: Arc::new(ProxySetup::default()),
            server: None,
            tokens: None,
        })
    }

    /// Turns on server mode: the install token stops working, sessions and memberships decide who a request is from.
    /// `actor` and `token` are then never consulted (the token is only a placeholder that nothing accepts).
    ///
    /// The project this state was made with becomes a fixed project of a host that opens nothing else (the library
    /// path and the tests); `proxymind serve` uses [`AppState::with_host`] instead.
    pub fn with_server_mode(mut self, server: ServerMode) -> Self {
        if let Some((service, assistant)) = self.local.take() {
            // Roles come from memberships now: an actor the guard did not register is a viewer (deny by default).
            service.set_access_control(true);
            // A project server acts for projects, not for the machine: no listeners, browser or plugins (ADR-0023).
            service.set_hosted(true);
            let host = ProjectHost::new(server.accounts.clone(), HostConfig::new(PathBuf::new(), Default::default()));
            let name =
                service.policy().roe().engagement.name.clone().filter(|n| !n.trim().is_empty()).unwrap_or_else(|| {
                    std::path::Path::new(self.project.as_str())
                        .file_stem()
                        .map_or_else(|| "project".to_string(), |s| s.to_string_lossy().into_owned())
                });
            host.adopt(service, assistant, &name, &self.project);
            self.host = Some(host);
        }
        // Memberships are filed under this id, so it is the one the URL names.
        self.project_id = Arc::new(server.project_id.clone());
        self.server = Some(Arc::new(server));
        self
    }

    /// A project server with a catalogue (`proxymind serve`): no project of its own, the projects are the host's and
    /// are opened on use. The install token and actor of single-user mode are placeholders nothing accepts.
    pub fn for_host(host: Arc<ProjectHost>, server: ServerMode) -> anyhow::Result<Self> {
        Ok(Self {
            local: None,
            host: Some(host),
            actor: Actor::parse("human:server").map_err(|e| anyhow::anyhow!("{e}"))?,
            token: Arc::new(new_token()?),
            project: Arc::new(String::new()),
            project_id: Arc::new(String::new()),
            setup: Arc::new(ProxySetup::default()),
            server: Some(Arc::new(server)),
            tokens: None,
        })
    }

    /// The single-user service (`proxymind ui`, the desktop app).
    pub fn local_service(&self) -> Option<&Arc<Service>> {
        self.local.as_ref().map(|(s, _)| s)
    }

    /// Single-user mode: accepts `pm3_` tokens from this store (`proxymind token create`, the Tokens panel).
    pub fn with_tokens(mut self, tokens: pm_accounts::TokenFile) -> Self {
        self.tokens = Some(Arc::new(tokens));
        self
    }

    /// Adds the proxy address and CA for the Proxy setup page.
    pub fn with_setup(mut self, setup: ProxySetup) -> Self {
        self.setup = Arc::new(setup);
        self
    }
}

/// Marks tokens made from the system's secure random source. Token files
/// from older versions (made from the clock and process id, so guessable)
/// lack it and are replaced.
const TOKEN_PREFIX: &str = "pm2_";

/// Creates a random API token: 256 bits from the system's secure random source.
pub fn new_token() -> anyhow::Result<String> {
    use ring::rand::{SecureRandom, SystemRandom};
    let mut b = [0u8; 32];
    SystemRandom::new().fill(&mut b).map_err(|_| anyhow::anyhow!("no secure randomness from the system"))?;
    Ok(format!("{TOKEN_PREFIX}{}", b.iter().map(|x| format!("{x:02x}")).collect::<String>()))
}

/// Loads the token from `path`, creating it (mode 0600) if missing or made
/// by an older version.
pub fn load_or_create_token(path: &std::path::Path) -> anyhow::Result<String> {
    if let Ok(t) = std::fs::read_to_string(path) {
        let t = t.trim().to_string();
        if t.starts_with(TOKEN_PREFIX) && t.len() >= TOKEN_PREFIX.len() + 64 {
            return Ok(t);
        }
    }
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    let t = new_token()?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        f.write_all(t.as_bytes())?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, &t)?;
    Ok(t)
}

pub fn router(state: AppState) -> Router {
    let routes = Router::new()
        .nest("/api/v1", routes::api().route_layer(middleware::from_fn_with_state(state.clone(), perm_layer)))
        .route("/auth", axum::routing::get(routes::auth))
        .fallback(static_asset)
        .with_state(state.clone());
    // The guard runs *before* routing, around the whole router: it reads the project out of `/api/v1/projects/{id}/...`
    // and rewrites the path to the route's unprefixed form, which `Router::layer` (a layer on each route, after the
    // match) could not do. Everything else it decides (host, credentials, membership) is as before.
    let guarded = tower_layer::Layer::layer(&middleware::from_fn_with_state(state, guard), routes);
    Router::new().fallback_service(guarded)
}

/// Server mode: the route's permission (`route_perms`), asked of the service before the handler runs. A route without
/// an entry is refused. Not used in single-user mode, where the service alone holds agents to the access table.
async fn perm_layer(State(st): State<AppState>, req: Request, next: Next) -> Response {
    // Only server mode has permissions to check here; single-user mode leaves it to the service.
    if st.server.is_none() {
        return next.run(req).await;
    }
    // No `Me`: a public auth route, which the guard let through without a session. No project: a server-scoped route,
    // which is open to any signed-in account and checks what it needs itself.
    let Some(me) = req.extensions().get::<Me>().cloned() else { return next.run(req).await };
    let Some(ctx) = req.extensions().get::<ProjectCtx>().cloned() else {
        // A route on a project that is not open (unarchive, delete): there is no `Service` to ask, but the table is
        // the same pure rule (`Principal::allows`), so the role and the person-only rule are checked here all the same.
        if req.extensions().get::<project::ProjectRef>().is_some() {
            let matched = req.extensions().get::<axum::extract::MatchedPath>().map(|m| m.as_str().to_string());
            let template = matched.as_deref().map(|m| m.strip_prefix("/api/v1").unwrap_or(m));
            return match template.and_then(|t| route_perm(req.method().as_str(), t)) {
                Some(RoutePerm::Needs(perm)) if me.principal().allows(perm) => next.run(req).await,
                Some(RoutePerm::Open) => next.run(req).await,
                _ => (
                    StatusCode::FORBIDDEN,
                    axum::Json(serde_json::json!({ "error": "access denied", "code": "forbidden" })),
                )
                    .into_response(),
            };
        }
        return next.run(req).await;
    };
    let matched = req.extensions().get::<axum::extract::MatchedPath>().map(|m| m.as_str().to_string());
    // The guard rewrote a `/projects/{project_id}/...` path to the unprefixed route before routing, so the template is
    // the same for both forms.
    let template = matched.as_deref().map(|m| m.strip_prefix("/api/v1").unwrap_or(m));
    let refuse = |msg: String| {
        (StatusCode::FORBIDDEN, axum::Json(serde_json::json!({ "error": msg, "code": "forbidden" }))).into_response()
    };
    match template.and_then(|t| route_perm(req.method().as_str(), t)) {
        Some(RoutePerm::Open) => next.run(req).await,
        Some(RoutePerm::Needs(perm)) => match ctx.service.require(&me.principal(), perm) {
            Ok(()) => next.run(req).await,
            Err(e) => refuse(e.to_string()),
        },
        None => refuse("access denied: this route has no permission rule".to_string()),
    }
}

fn host_is_local(headers: &HeaderMap) -> bool {
    let Some(host) = headers.get(header::HOST).and_then(|h| h.to_str().ok()) else { return false };
    let name = if let Some(rest) = host.strip_prefix('[') {
        rest.split(']').next().unwrap_or("")
    } else {
        host.rsplit_once(':').map_or(host, |(h, _)| h)
    };
    matches!(name, "localhost" | "127.0.0.1" | "::1")
}

fn token_ok(headers: &HeaderMap, token: &str) -> bool {
    let bearer = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .is_some_and(|t| constant_eq(t.as_bytes(), token.as_bytes()));
    let cookie = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|c| c.trim().strip_prefix("pm_token="))
        .any(|t| constant_eq(t.as_bytes(), token.as_bytes()));
    bearer || cookie
}

fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn add_security_headers(h: &mut HeaderMap) {
    h.insert("x-content-type-options", "nosniff".parse().expect("static"));
    h.insert("referrer-policy", "no-referrer".parse().expect("static"));
    h.insert("x-frame-options", "DENY".parse().expect("static"));
    h.insert(
        "content-security-policy",
        "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'"
            .parse()
            .expect("static"),
    );
}

/// Is there a `pm_token` cookie (the single-user browser credential) on the request?
fn has_install_cookie(headers: &HeaderMap) -> bool {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .any(|c| c.trim().starts_with("pm_token="))
}

/// Logs that a `pm3_` token was refused, at most once a minute (the log must not become a way to fill a disk, and
/// says nothing about the token).
fn note_token_refused(what: &str) {
    use std::sync::atomic::{AtomicI64, Ordering};
    static LAST: AtomicI64 = AtomicI64::new(0);
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_secs()).unwrap_or(0))
        .unwrap_or(0);
    if now - LAST.load(Ordering::Relaxed) >= 60 {
        LAST.store(now, Ordering::Relaxed);
        tracing::warn!("a pm3_ token was refused: {what}");
    }
}

fn token_refused() -> Response {
    let mut r = (
        StatusCode::UNAUTHORIZED,
        axum::Json(serde_json::json!({ "error": "the token is not valid", "code": "invalid_token" })),
    )
        .into_response();
    r.headers_mut().insert(header::WWW_AUTHENTICATE, "Bearer".parse().expect("static"));
    r
}

/// Single-user mode: a `pm3_` bearer token becomes the token's actor. Nothing is cached: the file is read now.
/// The refusal is boxed: a `Response` is large, and the error path is the rare one.
async fn single_user_token(st: &AppState, token: &str, method: &Method, path: &str) -> Result<Me, Box<Response>> {
    let Some(store) = st.tokens.clone() else {
        note_token_refused("this process has no token store");
        return Err(Box::new(token_refused()));
    };
    let t = token.to_string();
    let auth = match tokio::task::spawn_blocking(move || store.authenticate(&t)).await {
        Ok(Ok(a)) => a,
        Ok(Err(pm_accounts::AccountError::TokenStore(e))) => {
            note_token_refused(&e);
            return Err(Box::new(token_refused()));
        }
        _ => {
            note_token_refused("unknown, expired or revoked");
            return Err(Box::new(token_refused()));
        }
    };
    let Ok(actor) = Actor::parse(&auth.info.actor_id()) else { return Err(Box::new(token_refused())) };
    let me = Me::with_token(actor, TokenContext::of(&auth), None);
    server_mode::token_restrictions(&me, method, path)?;
    single(st).policy().set_tier_cap(&me.actor, me.token.as_ref().and_then(|t| t.tier_cap));
    Ok(me)
}

/// The service of single-user mode (the guard of that mode only runs when the state was made with one).
fn single(st: &AppState) -> &Arc<Service> {
    st.local_service().expect("single-user mode has its service")
}

/// Resolves the project a request addresses (single-user mode: the one project, by its id) and puts its context in the
/// request. A prefixed path is rewritten to the unprefixed route; a wrong, malformed or foreign id answers the uniform
/// 404 (ADR-0023). Runs after the caller was authenticated, as in server mode.
fn resolve_project(st: &AppState, req: &mut Request, prefixed: Option<(&str, &str)>) -> Result<(), Box<Response>> {
    if let Some((seg, rest)) = prefixed
        && (!project::valid_id(seg) || seg != st.project_id.as_str() || !project::rewrite(req, rest))
    {
        return Err(Box::new(project::not_found()));
    }
    req.extensions_mut().insert(ProjectCtx::of(&st.project_id, st));
    Ok(())
}

async fn guard(State(st): State<AppState>, mut req: Request, next: Next) -> Response {
    if let Some(sm) = st.server.clone() {
        let mut resp = server_mode::server_guard(sm, st.clone(), req, next).await;
        add_security_headers(resp.headers_mut());
        return resp;
    }
    if !server_mode::unify_host(&mut req) || !host_is_local(req.headers()) {
        return (StatusCode::FORBIDDEN, "ProxyMind only answers requests addressed to localhost").into_response();
    }
    let headers = req.headers();
    let is_api = req.uri().path().starts_with("/api/");
    // `/api/v1/projects/{id}/<route>`: the route, as the unprefixed path every check below reads, and the id.
    let original = req.uri().path().to_string();
    let (seg, path) = match project::addressing(&original) {
        project::Addressing::Legacy => (None, original.clone()),
        project::Addressing::Prefixed { seg, rest } => (Some(seg.to_string()), rest),
    };
    if is_api && seg.is_some() && project::is_server_path(&path) {
        let mut r = project::no_such_route();
        add_security_headers(r.headers_mut());
        return r;
    }
    let prefixed = seg.as_deref().map(|s| (s, path.as_str()));
    let changes_state = !matches!(*req.method(), Method::GET | Method::HEAD | Method::OPTIONS);
    // A `pm3_` token is a bearer credential of its own (agents, CI, plugins): the actor comes from the token. With no
    // install cookie on the request there is no ambient credential, so `X-ProxyMind` is not needed (a plain bearer
    // client, like the SDKs and the MCP bridge, need not send it); with the cookie, the cookie path's check applies.
    if is_api
        && let Some(token) = server_mode::bearer_token(headers).filter(|t| t.starts_with(pm_accounts::TOKEN_PREFIX))
    {
        if changes_state
            && has_install_cookie(headers)
            && headers.get("x-proxymind").and_then(|v| v.to_str().ok()) != Some("1")
        {
            return (StatusCode::FORBIDDEN, "state-changing requests need the X-ProxyMind: 1 header").into_response();
        }
        if path.starts_with("/api/v1/auth/") {
            return (
                StatusCode::NOT_FOUND,
                axum::Json(serde_json::json!({
                    "error": "this ProxyMind is not running in server mode",
                    "code": "not_server_mode"
                })),
            )
                .into_response();
        }
        let (token, method) = (token.to_string(), req.method().clone());
        return match single_user_token(&st, &token, &method, &path).await {
            Ok(me) => {
                if let Err(r) = resolve_project(&st, &mut req, prefixed) {
                    let mut r = *r;
                    add_security_headers(r.headers_mut());
                    return r;
                }
                // The token's account (none in single-user mode), id and tier go into every audit record it makes.
                let mut me = me;
                me.project = Some(st.project_id.to_string());
                let principal = me.principal();
                // So that a viewer token's ceiling holds in the service here too.
                single(&st).register_principal(&principal);
                req.extensions_mut().insert(me);
                let mut resp = single(&st).in_request(principal, next.run(req)).await;
                add_security_headers(resp.headers_mut());
                resp
            }
            Err(r) => {
                let mut r = *r;
                add_security_headers(r.headers_mut());
                r
            }
        };
    }
    if is_api && !token_ok(headers, &st.token) {
        return (StatusCode::UNAUTHORIZED, "missing or wrong ProxyMind token").into_response();
    }
    if is_api && changes_state && headers.get("x-proxymind").and_then(|v| v.to_str().ok()) != Some("1") {
        return (StatusCode::FORBIDDEN, "state-changing requests need the X-ProxyMind: 1 header").into_response();
    }
    // The account endpoints exist for server mode only; the token does not open them. The UI's start-up probe gets a
    // plain answer, so a browser console shows no failed request in single-user mode.
    if path == "/api/v1/auth/state" && *req.method() == Method::GET {
        let mut resp = axum::Json(serde_json::json!({
            "server_mode": false,
            "setup_required": false,
            "setup_allowed": false,
            "passkey_supported": false,
            "passkey_required": false,
            "oidc_providers": []
        }))
        .into_response();
        add_security_headers(resp.headers_mut());
        return resp;
    }
    if path.starts_with("/api/v1/auth/") {
        return (
            StatusCode::NOT_FOUND,
            axum::Json(serde_json::json!({
                "error": "this ProxyMind is not running in server mode",
                "code": "not_server_mode"
            })),
        )
            .into_response();
    }
    // Single-user mode: every request is from the process's actor.
    if is_api && let Err(r) = resolve_project(&st, &mut req, prefixed) {
        let mut r = *r;
        add_security_headers(r.headers_mut());
        return r;
    }
    let mut me = Me::single_user(st.actor.clone());
    me.project = Some(st.project_id.to_string());
    req.extensions_mut().insert(me);
    let mut resp = next.run(req).await;
    add_security_headers(resp.headers_mut());
    resp
}

fn content_type(path: &str) -> &'static str {
    match path.rsplit('.').next() {
        Some("html") => "text/html; charset=utf-8",
        Some("js") => "text/javascript; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("json") => "application/json",
        Some("png") => "image/png",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

async fn static_asset(req: Request) -> Response {
    let path = req.uri().path().trim_start_matches('/');
    let found = assets::ASSETS.iter().find(|(n, _)| *n == path);
    // Unknown paths get index.html so client-side routes work.
    let (name, bytes) = match found {
        Some(f) => *f,
        None => match assets::ASSETS.iter().find(|(n, _)| *n == "index.html") {
            Some(f) => *f,
            None => return StatusCode::NOT_FOUND.into_response(),
        },
    };
    let cache = if name == "index.html" { "no-store" } else { "public, max-age=31536000, immutable" };
    Response::builder()
        .header(header::CONTENT_TYPE, content_type(name))
        .header(header::CACHE_CONTROL, cache)
        .body(Body::from(bytes))
        .unwrap_or_else(|_| StatusCode::INTERNAL_SERVER_ERROR.into_response())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localhost_only() {
        let mut h = HeaderMap::new();
        for (host, ok) in [
            ("127.0.0.1:7777", true),
            ("localhost:7777", true),
            ("[::1]:7777", true),
            ("evil.com", false),
            ("127.0.0.1.evil.com:7777", false),
            ("localhost.evil.com", false),
        ] {
            h.insert(header::HOST, host.parse().unwrap());
            assert_eq!(host_is_local(&h), ok, "{host}");
        }
    }

    #[test]
    fn token_checks() {
        let mut h = HeaderMap::new();
        assert!(!token_ok(&h, "secret"));
        h.insert(header::COOKIE, "a=b; pm_token=secret".parse().unwrap());
        assert!(token_ok(&h, "secret"));
        h.insert(header::COOKIE, "pm_token=secreT".parse().unwrap());
        assert!(!token_ok(&h, "secret"));
        h.insert(header::AUTHORIZATION, "Bearer secret".parse().unwrap());
        assert!(token_ok(&h, "secret"));
    }
}
