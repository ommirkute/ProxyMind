//! The authenticated API, on a listener of its own (never a callback port): `GET /v1/info`, `GET /v1/interactions`
//! (long poll with a cursor), `POST /v1/ack` and `GET /healthz`. One request per connection.
//!
//! A token belongs to one project and the project comes from the token: no route takes a project, and every store call
//! carries the token's. A cursor that is beyond anything the token's project has is the same `404` as an unknown
//! path, so another project's `seq` teaches nothing. A request without a token, with an unknown, expired or revoked
//! one gets the identical `401` (same status, headers and body); only a source that keeps failing gets `429`.
//!
//! The API is plain HTTP on loopback in this version (`Config::api` must be a loopback address); a TLS front in front
//! of it, or the pinned certificate of ADR-0024 step 3, is how it leaves the machine.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pm_oast::http_reader::{Capture, End};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{oneshot, watch};
use tokio::time::{Instant, timeout, timeout_at};

use crate::API_VERSION;
use crate::hub::{Command, Hub};
use crate::limits::{ConnGuard, ConnLimits};
use crate::listeners::{accept_loop, read_capture, write_close};
use crate::store::{InteractionRow, bearer};

/// The longest a long poll waits.
pub const MAX_WAIT_SECS: u64 = 25;
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 500;

fn respond(status: u16, reason: &str, content_type: &str, body: &str, extra: &[(&str, &str)]) -> Vec<u8> {
    let mut out = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nCache-Control: no-store\r\n\
         X-Content-Type-Options: nosniff\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        out.push_str(&format!("{k}: {v}\r\n"));
    }
    out.push_str("\r\n");
    out.push_str(body);
    out.into_bytes()
}

fn json_response(status: u16, reason: &str, v: &Value) -> Vec<u8> {
    respond(status, reason, "application/json", &v.to_string(), &[])
}

fn error(status: u16, reason: &str, message: &str) -> Vec<u8> {
    json_response(status, reason, &json!({ "error": message }))
}

fn not_found() -> Vec<u8> {
    error(404, "Not Found", "not found")
}

/// The one answer to an unauthenticated request, whatever the reason.
fn unauthorized() -> Vec<u8> {
    respond(401, "Unauthorized", "application/json", r#"{"error":"unauthorized"}"#, &[("WWW-Authenticate", "Bearer")])
}

fn header<'a>(c: &'a Capture, name: &str) -> Option<&'a str> {
    c.head
        .as_ref()?
        .headers
        .iter()
        .find(|h| h.name.eq_ignore_ascii_case(name))
        .and_then(|h| std::str::from_utf8(&h.value).ok())
}

fn query_param<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    query.split('&').filter_map(|kv| kv.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v)
}

fn interaction_json(r: &InteractionRow) -> Value {
    json!({
        "seq": r.seq,
        "id": r.id,
        "protocol": r.protocol,
        "remote": r.remote,
        "time_ms": r.first_ms,
        "last_ms": r.last_ms,
        "count": r.count,
        "name": r.name,
        "detail": r.detail,
        "raw_b64": pm_core::base64(&r.raw),
        "text": String::from_utf8_lossy(&r.raw),
        "acked": r.acked,
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AckBody {
    through: i64,
}

async fn api_conn(hub: Arc<Hub>, mut stream: TcpStream, peer: SocketAddr, _guard: ConnGuard) {
    let c = &hub.shared.counters;
    c.add(&c.api_requests);
    let capture = read_capture(&mut stream).await;
    let out = route(&hub, &capture, peer).await;
    write_close(&mut stream, &out).await;
}

async fn route(hub: &Arc<Hub>, cap: &Capture, peer: SocketAddr) -> Vec<u8> {
    let Some(head) = &cap.head else { return error(400, "Bad Request", "bad request") };
    let (path, query) = head.target.split_once('?').unwrap_or((head.target.as_str(), ""));
    if path == "/healthz" {
        return match head.method.as_str() {
            "GET" | "HEAD" => {
                respond(200, "OK", "text/plain; charset=utf-8", &format!("ok {}\n", env!("CARGO_PKG_VERSION")), &[])
            }
            _ => error(405, "Method Not Allowed", "method not allowed"),
        };
    }
    // Anything else under /v1/ asks for a token first, so the route list cannot be probed without one.
    if !path.starts_with("/v1/") {
        return not_found();
    }
    let token = header(cap, "authorization").and_then(bearer).map(str::to_string);
    let Some(auth) = hub.authenticate(token).await else {
        return if hub.auth_failed(peer.ip()) {
            respond(
                429,
                "Too Many Requests",
                "application/json",
                r#"{"error":"too many attempts"}"#,
                &[("Retry-After", "60")],
            )
        } else {
            unauthorized()
        };
    };
    hub.token_used(auth.token_id);
    let kid = auth.project.kid;
    match (head.method.as_str(), path) {
        ("GET", "/v1/info") => info(hub, &auth.project.name, auth.project.suspended, kid).await,
        ("GET", "/v1/interactions") => interactions(hub, kid, query).await,
        ("POST", "/v1/ack") => ack(hub, kid, cap).await,
        (_, "/v1/info" | "/v1/interactions" | "/v1/ack") => error(405, "Method Not Allowed", "method not allowed"),
        _ => not_found(),
    }
}

async fn latest_seq(hub: &Arc<Hub>, kid: u16) -> Result<Option<i64>, Vec<u8>> {
    match hub.read(move |s| s.latest_seq(kid)).await {
        Ok(v) => Ok(v),
        Err(e) => {
            tracing::warn!("oast api: database error: {e}");
            Err(error(500, "Internal Server Error", "internal error"))
        }
    }
}

async fn info(hub: &Arc<Hub>, project: &str, suspended: bool, kid: u16) -> Vec<u8> {
    let latest = match latest_seq(hub, kid).await {
        Ok(Some(n)) => n,
        Ok(None) => return not_found(),
        Err(e) => return e,
    };
    let sh = &hub.shared;
    let mut v = json!({
        "api": API_VERSION,
        "min_client": 1,
        "server_version": env!("CARGO_PKG_VERSION"),
        "project": project,
        "suspended": suspended,
        "dns": hub.info.dns,
        "storage_full": sh.storage_full.load(std::sync::atomic::Ordering::Relaxed),
        "dropped": sh.dropped_for(kid),
        "latest": latest,
        "retention_days": sh.limits.retention_ms / 86_400_000,
    });
    // No `https_url` until the server has a certificate (step 3): payloads are `http://` and DNS.
    if let Some(z) = &hub.info.zone {
        v["zone"] = json!(z);
    }
    if let Some(u) = &hub.info.http_url {
        v["http_url"] = json!(u);
    }
    json_response(200, "OK", &v)
}

async fn interactions(hub: &Arc<Hub>, kid: u16, query: &str) -> Vec<u8> {
    let bad = || error(400, "Bad Request", "bad query");
    let since = match query_param(query, "since").map(str::parse::<i64>) {
        None => 0,
        Some(Ok(n)) if n >= 0 => n,
        _ => return bad(),
    };
    let wait = match query_param(query, "wait").map(str::parse::<u64>) {
        None => 0,
        Some(Ok(n)) => n.min(MAX_WAIT_SECS),
        Some(Err(_)) => return bad(),
    };
    let limit = match query_param(query, "limit").map(str::parse::<usize>) {
        None => DEFAULT_LIMIT,
        Some(Ok(n)) if n >= 1 => n.min(MAX_LIMIT),
        _ => return bad(),
    };
    let latest = match latest_seq(hub, kid).await {
        Ok(Some(n)) => n,
        Ok(None) => return not_found(),
        Err(e) => return e,
    };
    if since > latest {
        // Not a cursor this project ever handed out (another project's, or a guess).
        return not_found();
    }
    let deadline = Instant::now() + Duration::from_secs(wait);
    let mut changed = hub.shared.changed.subscribe();
    let rows = loop {
        // Mark what has been seen before reading, so a store between the read and the wait is not missed.
        changed.borrow_and_update();
        let rows = match hub.read(move |s| s.list(kid, since, limit)).await {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("oast api: database error: {e}");
                return error(500, "Internal Server Error", "internal error");
            }
        };
        if !rows.is_empty() || wait == 0 {
            break rows;
        }
        match timeout_at(deadline, changed.changed()).await {
            Ok(Ok(())) => {}
            _ => break rows,
        }
    };
    let next = rows.last().map_or(since, |r| r.seq);
    let sh = &hub.shared;
    json_response(
        200,
        "OK",
        &json!({
            "api": API_VERSION,
            "interactions": rows.iter().map(interaction_json).collect::<Vec<_>>(),
            "next": next,
            "latest": latest.max(next),
            "dropped": sh.dropped_for(kid),
            "storage_full": sh.storage_full.load(std::sync::atomic::Ordering::Relaxed),
        }),
    )
}

async fn ack(hub: &Arc<Hub>, kid: u16, cap: &Capture) -> Vec<u8> {
    if cap.end != End::Complete {
        return error(400, "Bad Request", "bad request");
    }
    let Ok(body) = serde_json::from_slice::<AckBody>(cap.body()) else {
        return error(400, "Bad Request", "expected {\"through\": <seq>}");
    };
    if body.through < 0 {
        return error(400, "Bad Request", "expected {\"through\": <seq>}");
    }
    let (reply, rx) = oneshot::channel();
    let sent = timeout(
        Duration::from_secs(5),
        hub.commands().send(Command::Ack { project: kid, through: body.through, reply }),
    )
    .await;
    if !matches!(sent, Ok(Ok(()))) {
        return error(503, "Service Unavailable", "busy");
    }
    match timeout(Duration::from_secs(10), rx).await {
        Ok(Ok(Some(n))) => json_response(200, "OK", &json!({ "acked": n, "through": body.through })),
        Ok(Ok(None)) => not_found(),
        _ => error(503, "Service Unavailable", "busy"),
    }
}

/// Serves the API on `listener` until `stop` changes.
pub async fn serve_api(listener: TcpListener, hub: Arc<Hub>, stop: watch::Receiver<bool>) {
    let limits = ConnLimits::new(hub.limits().api_max_conns, hub.limits().api_conns_per_source);
    accept_loop(listener, hub, limits, stop, api_conn).await;
}
