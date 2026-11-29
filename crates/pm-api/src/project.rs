//! Addressing a project (ADR-0023 step 1): `/api/v1/projects/{project_id}/<route>` beside the legacy `/api/v1/<route>`.
//!
//! * **One router, a rewritten path.** The guard (`lib.rs` in single-user mode, `server_mode.rs` in server mode) reads
//!   the project out of the URL, decides whether the caller may address it, and then *rewrites the request path* to
//!   the unprefixed form before routing. Axum's `Path<T>` extractor takes every parameter of the matched route, so
//!   nesting the router under a `{project_id}` prefix would have changed the extraction of every `{id}` handler; the
//!   rewrite keeps one route table, one `MatchedPath` and one set of permission rules for both forms.
//! * **[`ProjectCtx`]** is what handlers take instead of `st.service` and `st.assistant`: the project's id, its
//!   [`Service`] and its assistant, put in the request by the guard after the project was resolved and (server mode) the
//!   caller's membership on it was checked. With one project served, `{project_id}` is that project's `project_id`
//!   setting; a later step resolves the id through a project host instead.
//! * **Uniform 404.** A project id that is malformed, that does not exist, or that the caller is not a member of answers
//!   [`not_found`]: the same status, body and headers, produced at the same point of the request, so the answer is no
//!   existence oracle. (The legacy form keeps `403 not_a_member`.)
//! * **Server-scoped routes** (accounts and sign-in, and the project list) have no project in the path. They are the
//!   routes of `routes::server_api()`; [`is_server_path`] says the same of a concrete path. A prefixed path whose
//!   remainder is one of them is not a route.

use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::uri::PathAndQuery;
use axum::http::{StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use pm_service::Service;
use pm_service::access::Role;
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use crate::AppState;
use crate::host::{Lease, StreamSlot};
use crate::server_mode::Me;

/// The project a request addresses, resolved and checked. Handlers of project routes take this instead of reaching
/// into `AppState` (a source-scan test, `tests/project_scope.rs`, fails on a project handler that does not).
#[derive(Clone)]
pub struct ProjectCtx {
    /// The project's id (24 lower-case hex digits).
    pub id: Arc<str>,
    /// The catalogue's display name (single-user mode: the file's path).
    pub name: Arc<str>,
    pub service: Arc<Service>,
    /// The built-in assistant of this project (acts as `agent:assistant`).
    pub assistant: Arc<pm_assistant::Assistant>,
    /// What the Proxy setup page shows for this project (the proxy this process runs for it, if any).
    pub setup: Arc<crate::ProxySetup>,
    /// The hold that keeps the project open while this request, or the event stream it became, lives (server mode).
    lease: Option<Arc<Lease>>,
}

impl ProjectCtx {
    /// Single-user mode and the library path: the one project, which is not leased from anywhere.
    pub(crate) fn of(id: &str, st: &AppState) -> Self {
        let (service, assistant) = st.local.clone().expect("single-user mode has its project");
        Self {
            id: id.into(),
            name: st.project.as_str().into(),
            service,
            assistant,
            setup: st.setup.clone(),
            lease: None,
        }
    }

    /// A project of the host, held open for as long as this context (or a clone, such as an event stream's) lives.
    pub(crate) fn leased(lease: Lease) -> Self {
        Self {
            id: lease.id().into(),
            name: lease.name().into(),
            service: lease.service().clone(),
            assistant: lease.assistant().clone(),
            setup: lease.setup().clone(),
            lease: Some(Arc::new(lease)),
        }
    }

    /// A slot for one more event stream on this project, `None` when the project's limit is reached.
    pub(crate) fn stream_slot(&self) -> Option<Option<StreamSlot>> {
        match &self.lease {
            Some(l) => l.stream_slot().map(Some),
            None => Some(None),
        }
    }

    /// A slot for one request in this project (the limit is `max_inflight_requests`); `Some(None)` outside a host.
    pub(crate) fn try_inflight(&self) -> Option<Option<tokio::sync::OwnedSemaphorePermit>> {
        match &self.lease {
            Some(l) => l.try_inflight().map(Some),
            None => Some(None),
        }
    }
}

impl<S: Send + Sync> FromRequestParts<S> for ProjectCtx {
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Self::Rejection> {
        // A project route always runs behind the guard, which puts the context in. Its absence is a wiring bug: fail
        // closed with an answer that says nothing about any project.
        parts.extensions.get::<ProjectCtx>().cloned().ok_or_else(|| {
            (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": "no project resolved", "code": "internal" })))
                .into_response()
        })
    }
}

/// Where the project API starts.
pub(crate) const PROJECTS: &str = "/api/v1/projects";
const API: &str = "/api/v1";

/// How a request addresses a project.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Addressing<'a> {
    /// `/api/v1/<route>`: the default project (sessions) or the token's project (tokens).
    Legacy,
    /// `/api/v1/projects/{seg}/<route>`: `seg` as written, and the route as the unprefixed path (`/api/v1/<route>`).
    Prefixed { seg: &'a str, rest: String },
}

/// Reads how `path` addresses a project. `/api/v1/projects` itself (the list) and everything outside the project
/// prefix is [`Addressing::Legacy`].
pub(crate) fn addressing(path: &str) -> Addressing<'_> {
    let Some(after) = path.strip_prefix(PROJECTS).and_then(|r| r.strip_prefix('/')) else { return Addressing::Legacy };
    let (seg, tail) = after.split_once('/').map_or((after, ""), |(s, t)| (s, t));
    Addressing::Prefixed { seg, rest: if tail.is_empty() { API.to_string() } else { format!("{API}/{tail}") } }
}

/// `^[0-9a-f]{24}$`: the shape of a project id. Checked before any lookup.
pub(crate) fn valid_id(seg: &str) -> bool {
    seg.len() == 24 && seg.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Routes with no project in their path (the explicit server-scope list, as concrete paths): the account and sign-in
/// endpoints (`/api/v1/auth/...`, except the member list and role changes, which belong to a project) and the project
/// list. Must agree with `routes::server_api()` (a test compares them).
pub(crate) fn is_server_path(path: &str) -> bool {
    if path == PROJECTS || path == "/api/v1/projects/" {
        return true;
    }
    path.strip_prefix("/api/v1/auth")
        .is_some_and(|r| (r.is_empty() || r.starts_with('/')) && r != "/members" && !r.starts_with("/members/"))
}

/// The one answer for a project the caller cannot address.
pub(crate) fn not_found() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "project not found", "code": "project_not_found" }))).into_response()
}

/// A prefixed path that names no route (a server-scoped one under a project prefix).
pub(crate) fn no_such_route() -> Response {
    (StatusCode::NOT_FOUND, Json(json!({ "error": "no such route", "code": "not_found" }))).into_response()
}

/// Points the request at `rest` (the unprefixed route), keeping the query and whatever else the URI carries.
pub(crate) fn rewrite(req: &mut Request, rest: &str) -> bool {
    let target = match req.uri().query() {
        Some(q) => format!("{rest}?{q}"),
        None => rest.to_string(),
    };
    let Ok(pq) = target.parse::<PathAndQuery>() else { return false };
    let mut parts = req.uri().clone().into_parts();
    parts.path_and_query = Some(pq);
    match Uri::from_parts(parts) {
        Ok(uri) => {
            *req.uri_mut() = uri;
            true
        }
        Err(_) => false,
    }
}

/// What `GET /projects` says about a project.
#[derive(Serialize, JsonSchema)]
pub(crate) struct ProjectView {
    /// The id to use in `/api/v1/projects/{project_id}/...`.
    pub id: String,
    /// The engagement's name, or the file's name.
    pub name: String,
    /// `active`, or why the project cannot be opened (`archived`, `suspended`...).
    pub state: String,
    /// The caller's role on it: `owner`, `tester` or `viewer`.
    pub role: &'static str,
    /// The project the legacy `/api/v1/<route>` form answers for.
    pub default: bool,
    /// Cached by the server when the project was last open: the file's size in bytes, the number of exchanges and
    /// when something was last recorded (Unix seconds). Reading the list never opens a project.
    pub size_bytes: i64,
    pub exchange_count: i64,
    pub last_activity: Option<i64>,
}

fn role_name(role: Role) -> &'static str {
    match role {
        Role::Owner => "owner",
        Role::Tester => "tester",
        Role::Viewer => "viewer",
    }
}

/// `GET /projects`: the projects the caller is a member of, from the catalogue (a join over their memberships): it
/// never opens a project. A server administrator who is a member of nothing sees none. A token sees the project it
/// belongs to. Single-user mode: the one project, with the role `owner`.
pub(crate) async fn projects_list(State(st): State<AppState>, me: Me) -> Json<Vec<ProjectView>> {
    let Some(sm) = st.server.clone() else {
        let Some(service) = st.local_service() else { return Json(Vec::new()) };
        let roe = service.policy().roe();
        let name = roe.engagement.name.clone().filter(|n| !n.trim().is_empty()).unwrap_or_else(|| {
            std::path::Path::new(st.project.as_str())
                .file_stem()
                .map_or_else(|| "project".to_string(), |s| s.to_string_lossy().into_owned())
        });
        return Json(vec![ProjectView {
            id: st.project_id.to_string(),
            name,
            state: "active".into(),
            role: role_name(me.role()),
            default: true,
            size_bytes: 0,
            exchange_count: 0,
            last_activity: None,
        }]);
    };
    let user = me.auth.as_ref().map(|a| a.user.id.clone()).or_else(|| me.token.as_ref().and_then(|t| t.owner.clone()));
    let only = me.token.as_ref().and(me.project.clone());
    let token_role = me.token.as_ref().map(|t| t.role);
    let Some(user) = user else { return Json(Vec::new()) };
    let listed = sm
        .run(move |a| {
            let default = a.default_project().ok().flatten();
            a.projects_of_user(&user).map(|l| (l, default))
        })
        .await;
    let Ok(Ok((list, default))) = listed else { return Json(Vec::new()) };
    Json(
        list.into_iter()
            .filter(|(p, _)| only.as_deref().is_none_or(|o| o == p.id))
            .map(|(p, role)| ProjectView {
                role: role_name(token_role.unwrap_or_else(|| crate::server_mode::access_role(role))),
                default: default.as_deref() == Some(p.id.as_str()),
                id: p.id,
                name: p.name,
                state: p.state,
                size_bytes: p.size_bytes,
                exchange_count: p.exchange_count,
                last_activity: p.last_activity,
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addressing_reads_the_prefix() {
        assert_eq!(addressing("/api/v1/status"), Addressing::Legacy);
        assert_eq!(addressing("/api/v1/projects"), Addressing::Legacy);
        assert_eq!(addressing("/api/v1/projectsx/status"), Addressing::Legacy);
        assert_eq!(
            addressing("/api/v1/projects/abc/exchanges/3"),
            Addressing::Prefixed { seg: "abc", rest: "/api/v1/exchanges/3".into() }
        );
        assert_eq!(addressing("/api/v1/projects/abc"), Addressing::Prefixed { seg: "abc", rest: "/api/v1".into() });
        assert_eq!(addressing("/api/v1/projects/abc/"), Addressing::Prefixed { seg: "abc", rest: "/api/v1".into() });
        assert_eq!(
            addressing("/api/v1/projects//status"),
            Addressing::Prefixed { seg: "", rest: "/api/v1/status".into() }
        );
    }

    #[test]
    fn ids_have_one_shape() {
        assert!(valid_id("0123456789abcdef01234567"));
        for bad in [
            "",
            "0123456789ABCDEF01234567",
            "0123456789abcdef0123456",
            "0123456789abcdef012345678",
            "%30123456789abcdef01234",
            "0123456789abcdef0123456g",
            "../../../../etc/passwd...",
        ] {
            assert!(!valid_id(bad), "{bad}");
        }
    }

    #[test]
    fn server_paths_are_the_account_endpoints_and_the_list() {
        for p in ["/api/v1/projects", "/api/v1/auth/login", "/api/v1/auth/state", "/api/v1/auth/users", "/api/v1/auth"]
        {
            assert!(is_server_path(p), "{p}");
        }
        for p in [
            "/api/v1/status",
            "/api/v1/auth/members",
            "/api/v1/auth/members/u_1",
            "/api/v1/authx",
            "/api/v1/mcp",
            "/api/v1/tokens",
        ] {
            assert!(!is_server_path(p), "{p}");
        }
    }
}
