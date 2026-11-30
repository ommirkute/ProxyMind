//! Capture upload (ADR-0023 step 7, threat model F-27). Project scope, server mode.
//!
//! * `POST /capture` (`TrafficCapture`): a tester's machine replicates its local project here. The body is a stream of
//!   length-prefixed frames (`application/vnd.proxymind.capture`, `pm_service::capture_frame`): a JSON header and the raw
//!   bytes of each request, response, WebSocket message or raw stream, exactly as recorded. It is **read as it arrives**
//!   and committed in batches (every 100 records, one second of quiet, or the end), so a record is in the project, and
//!   teammates see it, soon after it was sent, and a cut connection loses nothing already committed. A retry sends
//!   again: the server's origin table (`pm_store::capture`) makes a repeat insert nothing. The answer is a report
//!   (`CaptureReport`): what was stored, dropped as out of scope, refused or corrected, and the highest local id handled
//!   per kind (`acked_through`), which is where the uploader's cursor goes.
//! * `GET /capture/cursor` (`TrafficCapture`): where this token's uploads of an instance stand.
//! * `GET /capture` (`ConfigRead`) and `PUT /capture` (`NetworkWrite`, owners): the project's capture settings
//!   (`in_scope_only`) and the uploaders that have used it.
//! * `GET /capture/sync` (`ConfigRead`): on a tester's machine, where the local sync stands (what waits, the last answer,
//!   the last error): the Setup page's capture section. A server answers that it is not available.
//!
//! **A capture token reaches only the first two** (the guard's allow-list, `server_mode::token_restrictions`, and the
//! permission table: `Perm::TrafficCapture` is the only thing a capture actor may do). Nothing here sends traffic.
//!
//! **Limits** (`HostLimits`, `proxymind server project limits`): a request carries at most `max_capture_batch` bytes
//! (32 MiB) unless it holds one record, a record at most `max_capture_record` (64 MiB, refused whole and reported when
//! over), a token `capture_records_per_min` records and `capture_bytes_per_min` bytes a minute (past it: `429` with
//! `Retry-After`, what came before stays). A project at its storage quota answers `507` (`storage_quota`), as everywhere.

use std::time::Duration;

use axum::Json;
use axum::body::Body;
use axum::extract::{Query, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use futures_util::StreamExt;
use pm_service::ServiceError;
use pm_service::capture::{CaptureLimits, CaptureReport, CaptureSettings, CaptureStop};
use pm_service::capture_frame::{CONTENT_TYPE, Decoded, FrameReader};
use schemars::JsonSchema;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::AppState;
use crate::project::ProjectCtx;
use crate::routes::{ApiError, ApiResult, ok};
use crate::server_mode::Me;

/// Query of `GET /capture/cursor`.
#[derive(Deserialize, JsonSchema, Default)]
pub struct CursorQuery {
    /// The local project's instance id (8 to 64 characters of letters, digits, `-` and `_`); every instance this token
    /// has used when left out.
    #[serde(default)]
    pub instance: Option<String>,
}

/// How long the server waits for the next piece of a body before it commits what it has.
const QUIET: Duration = Duration::from_secs(1);

fn limits_of(st: &AppState) -> CaptureLimits {
    let mut l = CaptureLimits::default();
    if let Some(h) = &st.host {
        let h = h.limits();
        l.max_batch = h.max_capture_batch;
        l.max_record = h.max_capture_record;
        l.records_per_min = h.capture_records_per_min;
        l.bytes_per_min = h.capture_bytes_per_min;
    }
    l
}

/// The report as the body of an answer that is also an error: the report's fields and `error` and `code` beside them.
fn answer(status: StatusCode, report: &CaptureReport, error: Option<(&str, &str)>) -> Response {
    let mut v = serde_json::to_value(report).unwrap_or(Value::Null);
    if let (Some((code, msg)), Some(o)) = (error, v.as_object_mut()) {
        o.insert("code".into(), json!(code));
        o.insert("error".into(), json!(msg));
    }
    let mut r = (status, Json(v)).into_response();
    if let Some(s) = report.retry_after_secs
        && let Ok(h) = HeaderValue::from_str(&s.to_string())
    {
        r.headers_mut().insert(header::RETRY_AFTER, h);
    }
    r
}

fn plain(status: StatusCode, code: &str, msg: &str) -> Response {
    (status, Json(json!({ "error": msg, "code": code }))).into_response()
}

/// `POST /capture`.
pub(crate) async fn capture_upload(
    State(st): State<AppState>,
    p: ProjectCtx,
    me: Me,
    headers: HeaderMap,
    body: Body,
) -> Result<Response, ApiError> {
    if !p.service.hosted() {
        return Ok(plain(
            StatusCode::NOT_FOUND,
            "not_server_mode",
            "capture upload is for a project server: this process serves one local project",
        ));
    }
    let is_capture = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.split(';').next().is_some_and(|t| t.trim().eq_ignore_ascii_case(CONTENT_TYPE)));
    if !is_capture {
        return Ok(plain(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "unsupported_media_type",
            "a capture upload is `Content-Type: application/vnd.proxymind.capture`",
        ));
    }
    let limits = limits_of(&st);
    let mut up = p.service.capture_upload(&me.principal(), me.addr.clone(), limits.clone())?;
    // The size of the whole request is known up front when the client says it; one record at most may exceed the batch.
    let declared =
        headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|n| n > limits.max_record.saturating_add(64 * 1024)) {
        let report = up.finish(Some(CaptureStop::BatchTooLarge)).await?;
        return Ok(answer(
            StatusCode::PAYLOAD_TOO_LARGE,
            &report,
            Some(("capture_batch_too_large", "the upload is larger than one record may be: send smaller batches")),
        ));
    }
    let mut reader = FrameReader::new(limits.max_record);
    let mut stream = body.into_data_stream();
    let (mut read_total, mut frames) = (0u64, 0u64);
    let mut stop: Option<CaptureStop> = None;
    let mut damaged: Option<String> = None;
    let mut storage_full = false;
    'body: loop {
        // A moment with nothing new commits what is waiting, so a slow uploader's rows are not held back.
        let next = match tokio::time::timeout(QUIET, stream.next()).await {
            Ok(n) => n,
            Err(_) => {
                if let Err(e) = up.flush().await {
                    storage_full = matches!(e, ServiceError::StorageFull);
                    if !storage_full {
                        return Err(e.into());
                    }
                    break 'body;
                }
                continue;
            }
        };
        match next {
            // The client went away: what was committed stays, and the answer has nowhere to go.
            Some(Err(_)) => break,
            None => break,
            Some(Ok(chunk)) => {
                read_total += chunk.len() as u64;
                reader.push(&chunk);
            }
        }
        loop {
            match reader.next_frame() {
                Ok(Some(d)) => {
                    frames += 1;
                    // A request holds several records only within the batch limit; a single record may be larger.
                    let consumed = read_total.saturating_sub(reader.buffered() as u64);
                    if frames > 1 && consumed > limits.max_batch {
                        stop = Some(CaptureStop::BatchTooLarge);
                        break 'body;
                    }
                    let oversize = matches!(d, Decoded::Oversize { .. });
                    if let Err(s) = up.accept(d) {
                        stop = Some(s);
                        break 'body;
                    }
                    if !oversize && up.pending() >= up.commit_records() {
                        match up.flush().await {
                            Ok(()) => {}
                            Err(ServiceError::StorageFull) => {
                                storage_full = true;
                                break 'body;
                            }
                            Err(e) => return Err(e.into()),
                        }
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    damaged = Some(e.to_string());
                    break 'body;
                }
            }
        }
    }
    if damaged.is_none()
        && !storage_full
        && stop.is_none()
        && let Err(e) = reader.finish()
    {
        damaged = Some(e.to_string());
    }
    let stop_for_finish = if storage_full { Some(CaptureStop::StorageFull) } else { stop.clone() };
    let report = up.finish(if damaged.is_some() { Some(CaptureStop::Damaged) } else { stop_for_finish }).await;
    let report = match report {
        Ok(r) => r,
        Err(ServiceError::StorageFull) => {
            return Ok(plain(
                StatusCode::INSUFFICIENT_STORAGE,
                "storage_quota",
                &ServiceError::StorageFull.to_string(),
            ));
        }
        Err(e) => return Err(e.into()),
    };
    if let Some(why) = damaged {
        return Ok(answer(StatusCode::BAD_REQUEST, &report, Some(("bad_capture_body", &why))));
    }
    if storage_full {
        return Ok(answer(
            StatusCode::INSUFFICIENT_STORAGE,
            &report,
            Some(("storage_quota", &ServiceError::StorageFull.to_string())),
        ));
    }
    Ok(match stop {
        Some(CaptureStop::RateLimited { .. }) => answer(
            StatusCode::TOO_MANY_REQUESTS,
            &report,
            Some(("capture_rate_limited", "this token's capture rate is used up: retry after the time given")),
        ),
        Some(CaptureStop::BatchTooLarge) => answer(
            StatusCode::PAYLOAD_TOO_LARGE,
            &report,
            Some(("capture_batch_too_large", "an upload holds more than one record only up to the batch limit")),
        ),
        Some(_) | None => answer(StatusCode::OK, &report, None),
    })
}

/// `GET /capture/cursor`.
pub(crate) async fn capture_cursor(p: ProjectCtx, me: Me, Query(q): Query<CursorQuery>) -> ApiResult {
    ok(p.service.capture_cursor(&me.principal(), q.instance.as_deref())?)
}

/// `GET /capture`.
pub(crate) async fn capture_info(p: ProjectCtx, me: Me) -> ApiResult {
    ok(p.service.capture_info(&me.actor)?)
}

/// `PUT /capture`.
pub(crate) async fn capture_settings(p: ProjectCtx, me: Me, Json(s): Json<CaptureSettings>) -> ApiResult {
    ok(p.service.capture_settings_set(&me.actor, s)?)
}

/// `GET /capture/sync`.
pub(crate) async fn capture_sync(p: ProjectCtx, me: Me) -> ApiResult {
    ok(p.service.capture_sync_status(&me.actor)?)
}
