//! Capture upload, the server's side (ADR-0023 step 7, threat model F-27).
//!
//! A tester's machine intercepts and keeps its own local project; this takes what it uploads and stores it in the
//! project of the server, under these rules:
//!
//! * **Only a `capture` token, only this.** [`Service::capture_upload`] and [`Service::capture_cursor`] ask for
//!   [`Perm::TrafficCapture`], the one thing a capture token may do; everything else asks for permissions it does not
//!   have. Nothing here sends, reads history or changes a setting for the uploader.
//! * **The server does not believe a summary.** The method, path, host, port and status of an exchange are worked out
//!   from its bytes (`pm_http::summary`, read-only; the bytes are stored as they came and never rewritten). What the
//!   client claimed is compared, so a correction is counted and reported, and ignored. `source` is stamped
//!   `capture`, the actor is the token's (`capture:<name>`), the address is the uploader's connection's, and the
//!   client's time is clamped to a window. A request that does not parse is stored with an error note.
//! * **Scope.** With `capture_in_scope_only` (a project setting, on by default) a record whose target is not in scope
//!   by the project's rules of engagement is dropped and counted, so third-party traffic from a tester's personal
//!   browsing is never stored. The server's egress floor does not apply: nothing here sends.
//! * **Idempotent.** A record is identified by `(token actor, instance, kind, local_id)`; one handled before is a
//!   duplicate and inserts nothing (`pm_store::capture`). Each batch is one transaction.
//! * **Limits.** A record over [`CaptureLimits::max_record`] is refused whole and reported, never cut. A token has a
//!   rate (records and bytes per minute); past it the upload stops with a retry time. The project's storage quota ends
//!   the upload with the usual `507`.
//! * **Leads, not proofs.** Captured rows say who uploaded them; a finding still needs a proof the gate made.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

use pm_policy::Target;
use pm_store::{
    CaptureBody, CaptureKind, CaptureRecord, CaptureResult, Change, NewChunk, NewExchange, NewStream, NewWsMessage,
    StreamEnd,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::access::{Perm, Principal};
use crate::capture_frame::{ChunkHeader, Decoded, ExchangeHeader, Frame, StreamHeader, WsHeader};
use crate::{Result, Service, ServiceError};

/// The project setting that holds the capture settings.
pub const CAPTURE_SETTING: &str = "capture";

/// What the server allows an upload. The host fills it from its limits; the defaults are the ADR's.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureLimits {
    /// Most bytes in one upload request, unless it holds a single record (which may be up to `max_record`). Default 32 MiB.
    pub max_batch: u64,
    /// Most bytes in one record, header included. Default 64 MiB.
    pub max_record: u64,
    /// Records one token may upload per minute. Default 60,000.
    pub records_per_min: u64,
    /// Bytes one token may upload per minute. Default 1 GiB.
    pub bytes_per_min: u64,
    /// Records committed together at most. Default 100.
    pub commit_records: usize,
    /// How far in the past a record's time may be before it is clamped. Default 90 days.
    pub window_past_ms: i64,
    /// How far in the future. Default five minutes.
    pub window_future_ms: i64,
}

impl Default for CaptureLimits {
    fn default() -> Self {
        Self {
            max_batch: 32 << 20,
            max_record: crate::capture_frame::DEFAULT_MAX_RECORD,
            records_per_min: 60_000,
            bytes_per_min: 1 << 30,
            commit_records: 100,
            window_past_ms: 90 * 86_400_000,
            window_future_ms: 5 * 60_000,
        }
    }
}

/// The project's capture settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub struct CaptureSettings {
    /// Drop uploaded records whose target is not in scope (default true).
    pub in_scope_only: bool,
}

impl Default for CaptureSettings {
    fn default() -> Self {
        Self { in_scope_only: true }
    }
}

/// What the server remembers between uploads: the rate buckets, per token actor.
#[derive(Default)]
pub(crate) struct CaptureState {
    buckets: parking_lot::Mutex<HashMap<String, Bucket>>,
}

struct Bucket {
    records: f64,
    bytes: f64,
    at: Instant,
}

/// Why an upload stopped before its end.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CaptureStop {
    /// The token's rate is used up: retry after this many seconds.
    RateLimited { retry_after_secs: u64 },
    /// The upload as a whole is over the batch limit (a request of several records over `max_batch`).
    BatchTooLarge,
    /// The project cannot take more (its storage quota, or the server's disk watermark): `507`.
    StorageFull,
    /// The body is damaged (bad magic, a frame that is cut short): what came before was handled.
    Damaged,
}

/// One refused record (the first ones are listed, all are counted).
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CaptureRejection {
    pub kind: String,
    pub local_id: Option<i64>,
    pub reason: String,
}

/// The highest local id the server has handled, per kind, for one uploader's instance.
#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
pub struct CaptureMarks {
    pub exchange: i64,
    pub ws_message: i64,
    pub stream: i64,
}

/// What an upload did. Counts are of this request.
#[derive(Debug, Clone, Default, Serialize, JsonSchema)]
pub struct CaptureReport {
    /// Records stored as new rows.
    pub stored: u64,
    /// Records an earlier upload had handled: nothing inserted.
    pub duplicates: u64,
    /// Records whose target is not in scope (or whose exchange was dropped): not stored, never retried.
    pub dropped_out_of_scope: u64,
    /// Records refused: malformed, over the record limit, or a message of an exchange never uploaded.
    pub rejected: u64,
    /// Records stored under values worked out from their bytes that differ from what the client claimed.
    pub corrected: u64,
    /// Records whose time was moved into the window.
    pub clamped_times: u64,
    /// The first refusals, with their reasons.
    pub rejections: Vec<CaptureRejection>,
    /// Per instance: the highest local id the server has handled for each kind (all uploads together).
    pub acked_through: BTreeMap<String, CaptureMarks>,
    /// Whether every record of the body was handled (false when the upload stopped: see `stopped`).
    pub complete: bool,
    /// Why it stopped, when it did.
    pub stopped: Option<String>,
    /// When it stopped for the rate: seconds until a retry is worth making.
    pub retry_after_secs: Option<u64>,
}

const MAX_REJECTIONS: usize = 50;

/// One uploader instance as the project's owners and testers see it.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CaptureSource {
    /// The token's actor (`capture:laptop`).
    pub actor: String,
    pub instance: String,
    pub acked_through: CaptureMarks,
    pub stored: u64,
    pub duplicates: u64,
    pub dropped_out_of_scope: u64,
    pub rejected: u64,
    pub corrected: u64,
    pub first_at: i64,
    pub last_at: i64,
    /// The address of the last upload.
    pub last_addr: Option<String>,
}

/// `GET /capture`: the settings and who has uploaded.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CaptureInfo {
    pub settings: CaptureSettings,
    pub sources: Vec<CaptureSource>,
}

/// `GET /capture/cursor`: where this token's uploads stand.
#[derive(Debug, Clone, Serialize, JsonSchema)]
pub struct CaptureCursor {
    /// The token's actor.
    pub actor: String,
    /// Per instance (one when the query names it).
    pub instances: BTreeMap<String, CaptureMarks>,
}

/// Whether `s` can be an instance id: 8 to 64 characters of `A-Z a-z 0-9 - _`.
pub fn valid_instance(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn clip(s: &str, n: usize) -> String {
    s.chars().filter(|c| !c.is_control()).take(n).collect()
}

fn marks_of(rows: &[pm_store::CaptureMark]) -> CaptureMarks {
    let mut m = CaptureMarks::default();
    for r in rows {
        match r.kind {
            CaptureKind::Exchange => m.exchange = m.exchange.max(r.high),
            CaptureKind::WsMessage => m.ws_message = m.ws_message.max(r.high),
            CaptureKind::Stream => m.stream = m.stream.max(r.high),
        }
    }
    m
}

impl Service {
    /// The project's capture settings (default: in scope only).
    fn read_capture_settings(&self) -> CaptureSettings {
        self.store
            .read(|s| s.get_setting(CAPTURE_SETTING))
            .ok()
            .flatten()
            .and_then(|t| serde_json::from_str(&t).ok())
            .unwrap_or_default()
    }

    /// The capture settings and the uploaders that have used this project (owners and testers).
    pub fn capture_info(&self, actor: &pm_policy::Actor) -> Result<CaptureInfo> {
        self.require_actor(actor, Perm::ConfigRead)?;
        let settings = self.read_capture_settings();
        let rows = self.store.read(|s| s.capture_marks(None, None))?;
        let mut by: BTreeMap<(String, String), Vec<pm_store::CaptureMark>> = BTreeMap::new();
        for r in rows {
            by.entry((r.actor.clone(), r.instance.clone())).or_default().push(r);
        }
        let mut sources: Vec<CaptureSource> = by
            .into_iter()
            .map(|((actor, instance), rows)| CaptureSource {
                actor,
                instance,
                acked_through: marks_of(&rows),
                stored: rows.iter().map(|r| r.stored).sum(),
                duplicates: rows.iter().map(|r| r.duplicates).sum(),
                dropped_out_of_scope: rows.iter().map(|r| r.dropped).sum(),
                rejected: rows.iter().map(|r| r.rejected).sum(),
                corrected: rows.iter().map(|r| r.corrected).sum(),
                first_at: rows.iter().map(|r| r.first_at).min().unwrap_or(0),
                last_at: rows.iter().map(|r| r.last_at).max().unwrap_or(0),
                last_addr: rows.iter().max_by_key(|r| r.last_at).and_then(|r| r.last_addr.clone()),
            })
            .collect();
        sources.sort_by_key(|a| std::cmp::Reverse(a.last_at));
        Ok(CaptureInfo { settings, sources })
    }

    /// Changes the project's capture settings (owners: it decides what the project stores).
    pub fn capture_settings_set(&self, actor: &pm_policy::Actor, settings: CaptureSettings) -> Result<CaptureSettings> {
        self.require_actor(actor, Perm::NetworkWrite)?;
        let text = serde_json::to_string(&settings).map_err(|e| ServiceError::Invalid(e.to_string()))?;
        self.store.write(|s| s.set_setting(CAPTURE_SETTING, &text))?;
        self.audit(&actor.id(), "capture_settings", json!({ "in_scope_only": settings.in_scope_only }), "allow")?;
        Ok(settings)
    }

    /// Where `principal`'s uploads stand: the highest local id handled per kind, for each instance it has used (or the
    /// one named). A capture token reads its own cursor and nothing else.
    pub fn capture_cursor(&self, principal: &Principal, instance: Option<&str>) -> Result<CaptureCursor> {
        self.require(principal, Perm::TrafficCapture)?;
        if let Some(i) = instance
            && !valid_instance(i)
        {
            return Err(ServiceError::Invalid(
                "an instance id is 8 to 64 characters of letters, digits, - and _".into(),
            ));
        }
        let actor = principal.actor.id();
        let rows = self.store.read(|s| s.capture_marks(Some(&actor), instance))?;
        let mut instances: BTreeMap<String, CaptureMarks> = BTreeMap::new();
        let mut by: BTreeMap<String, Vec<pm_store::CaptureMark>> = BTreeMap::new();
        for r in rows {
            by.entry(r.instance.clone()).or_default().push(r);
        }
        for (i, rows) in by {
            instances.insert(i, marks_of(&rows));
        }
        if let Some(i) = instance {
            instances.entry(i.to_string()).or_default();
        }
        Ok(CaptureCursor { actor, instances })
    }

    /// Starts an upload for `principal` (a capture token) from `addr`. Feed it the frames of the body with
    /// [`CaptureUpload::accept`], flush with [`CaptureUpload::flush`] now and then, and end with [`CaptureUpload::finish`].
    pub fn capture_upload(
        self: &Arc<Self>,
        principal: &Principal,
        addr: Option<String>,
        limits: CaptureLimits,
    ) -> Result<CaptureUpload> {
        self.require(principal, Perm::TrafficCapture)?;
        Ok(CaptureUpload {
            svc: self.clone(),
            principal: principal.clone(),
            actor_id: principal.actor.id(),
            addr,
            settings: self.read_capture_settings(),
            limits,
            pending: Vec::new(),
            report: CaptureReport::default(),
            instances: BTreeSet::new(),
            now_ms: pm_core::now_ms(),
        })
    }

    /// Takes `records` and `bytes` from the token's bucket; `Err(seconds)` says when to come back.
    fn capture_charge(
        &self,
        actor: &str,
        records: u64,
        bytes: u64,
        limits: &CaptureLimits,
    ) -> std::result::Result<(), u64> {
        let mut buckets = self.capture.buckets.lock();
        let now = Instant::now();
        // A bucket idle for an hour is full again: forget it, so the map does not grow with every token ever seen.
        buckets.retain(|_, b| now.duration_since(b.at).as_secs() < 3600);
        let (cap_r, cap_b) = (limits.records_per_min as f64, limits.bytes_per_min as f64);
        let b = buckets.entry(actor.to_string()).or_insert(Bucket { records: cap_r, bytes: cap_b, at: now });
        let secs = now.duration_since(b.at).as_secs_f64();
        b.records = (b.records + secs * cap_r / 60.0).min(cap_r);
        b.bytes = (b.bytes + secs * cap_b / 60.0).min(cap_b);
        b.at = now;
        let (need_r, need_b) = (records as f64, (bytes as f64).min(cap_b));
        if b.records >= need_r && b.bytes >= need_b {
            b.records -= need_r;
            b.bytes -= need_b;
            return Ok(());
        }
        let wait_r = if b.records >= need_r { 0.0 } else { (need_r - b.records) * 60.0 / cap_r.max(1.0) };
        let wait_b = if b.bytes >= need_b { 0.0 } else { (need_b - b.bytes) * 60.0 / cap_b.max(1.0) };
        Err(wait_r.max(wait_b).ceil().max(1.0) as u64)
    }

    fn capture_in_scope(&self, scheme: &str, host: &str, port: u16, path: &str) -> bool {
        Target::from_parts(scheme, host, port, path).is_ok_and(|t| self.policy.roe_scope_check(&t).is_ok())
    }
}

/// One upload in progress. Not `Clone`; one per request.
pub struct CaptureUpload {
    svc: Arc<Service>,
    principal: Principal,
    actor_id: String,
    addr: Option<String>,
    settings: CaptureSettings,
    limits: CaptureLimits,
    pending: Vec<CaptureRecord>,
    /// What has happened so far (also what [`CaptureUpload::finish`] returns).
    pub report: CaptureReport,
    instances: BTreeSet<String>,
    now_ms: i64,
}

fn default_port(scheme: &str) -> u16 {
    if scheme == "https" { 443 } else { 80 }
}

impl CaptureUpload {
    /// The records waiting for the next commit.
    pub fn pending(&self) -> usize {
        self.pending.len()
    }

    /// How many records the next commit may hold (the handler flushes at this count).
    pub fn commit_records(&self) -> usize {
        self.limits.commit_records
    }

    fn reject(&mut self, kind: &str, local_id: Option<i64>, reason: impl Into<String>) {
        self.report.rejected += 1;
        if self.report.rejections.len() < MAX_REJECTIONS {
            self.report.rejections.push(CaptureRejection { kind: kind.into(), local_id, reason: reason.into() });
        }
    }

    /// A record the server refuses but remembers as handled (so the uploader's cursor can move past it): the reason
    /// is listed now, the count is made when the commit says it was refused.
    fn refuse(&mut self, instance: &str, local_id: i64, kind: CaptureKind, reason: impl Into<String>) {
        if self.report.rejections.len() < MAX_REJECTIONS {
            self.report.rejections.push(CaptureRejection {
                kind: kind.as_str().into(),
                local_id: Some(local_id),
                reason: reason.into(),
            });
        }
        self.instances.insert(instance.to_string());
        self.pending_rejected(instance, local_id, kind);
    }

    fn pending_rejected(&mut self, instance: &str, local_id: i64, kind: CaptureKind) {
        self.pending.push(CaptureRecord {
            instance: instance.to_string(),
            local_id,
            body: CaptureBody::Rejected(kind),
            corrected: false,
        });
    }

    fn clamp(&mut self, ts: i64) -> i64 {
        let (lo, hi) = (self.now_ms - self.limits.window_past_ms, self.now_ms + self.limits.window_future_ms);
        if ts < lo || ts > hi {
            self.report.clamped_times += 1;
            ts.clamp(lo, hi)
        } else {
            ts
        }
    }

    /// Handles one decoded frame: checks the rate, reads the record, derives what it says from its bytes, applies the
    /// scope and queues it for the next commit. `Err` stops the upload (the report says why); a refused record does not.
    pub fn accept(&mut self, decoded: Decoded) -> std::result::Result<(), CaptureStop> {
        let (header, parts) = match decoded {
            Decoded::Oversize { header, size } => {
                let kind = header.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
                let id = header.get("local_id").and_then(Value::as_i64);
                let inst =
                    header.get("instance").and_then(Value::as_str).filter(|i| valid_instance(i)).map(String::from);
                let reason = format!(
                    "the record is {size} bytes, over the {} bytes a record may have; it was refused whole, not cut",
                    self.limits.max_record
                );
                match (CaptureKind::parse(&kind), inst, id) {
                    (Some(k), Some(i), Some(id)) if id > 0 => self.refuse(&i, id, k, reason),
                    _ => self.reject(&kind, id, reason),
                }
                return Ok(());
            }
            Decoded::Frame(Frame { header, parts }) => (header, parts),
        };
        let bytes: u64 = parts.iter().flatten().map(|p| p.len() as u64).sum::<u64>() + 256;
        if let Err(retry_after_secs) = self.svc.capture_charge(&self.actor_id, 1, bytes, &self.limits) {
            return Err(CaptureStop::RateLimited { retry_after_secs });
        }
        let kind_text = header.get("kind").and_then(Value::as_str).unwrap_or("").to_string();
        match kind_text.as_str() {
            "exchange" => self.exchange(header, parts),
            "ws_message" => self.ws_message(header, parts),
            "stream" => self.stream(header, parts),
            other => self.reject(other, header.get("local_id").and_then(Value::as_i64), "unknown record kind"),
        }
        Ok(())
    }

    /// Reads the common fields of a header: `(instance, local_id)` when they are valid.
    fn identity<H>(
        &mut self,
        kind: CaptureKind,
        parsed: std::result::Result<H, serde_json::Error>,
        key: impl Fn(&H) -> (&str, i64),
    ) -> Option<H> {
        match parsed {
            Err(e) => {
                self.reject(kind.as_str(), None, format!("the header cannot be read: {e}"));
                None
            }
            Ok(h) => {
                let (inst, id) = key(&h);
                if !valid_instance(inst) {
                    self.reject(
                        kind.as_str(),
                        Some(id),
                        "the instance id is 8 to 64 characters of letters, digits, - and _",
                    );
                    return None;
                }
                if id <= 0 {
                    self.reject(kind.as_str(), Some(id), "local_id is a positive whole number");
                    return None;
                }
                self.instances.insert(inst.to_string());
                Some(h)
            }
        }
    }

    fn exchange(&mut self, header: Value, mut parts: Vec<Option<Vec<u8>>>) {
        let Some(h) = self.identity(CaptureKind::Exchange, serde_json::from_value::<ExchangeHeader>(header), |h| {
            (h.instance.as_str(), h.local_id)
        }) else {
            return;
        };
        parts.resize(4, None);
        let mut it = parts.into_iter();
        let (request, response, request_original, response_delivered) =
            (it.next().flatten(), it.next().flatten(), it.next().flatten(), it.next().flatten());
        let Some(request) = request else {
            return self.refuse(&h.instance, h.local_id, CaptureKind::Exchange, "the exchange has no request bytes");
        };
        let scheme = h.scheme.to_ascii_lowercase();
        if scheme != "http" && scheme != "https" {
            return self.refuse(&h.instance, h.local_id, CaptureKind::Exchange, "the scheme is http or https");
        }
        let claimed_host = (!h.host.is_empty() && pm_http::summary::is_plausible_host(&h.host)).then(|| h.host.clone());
        let mut notes: Vec<String> = Vec::new();
        // The request, as its bytes say it.
        let (method, path, host, port) = match pm_http::summary::summarize_request(&request) {
            Ok(s) => {
                let host = s.host.filter(|x| pm_http::summary::is_plausible_host(x));
                match host {
                    // Named in the bytes: the host is what they say, and the port is what the `Host` names, else the
                    // scheme's default (nothing in the bytes says more).
                    Some(host) => (s.method, s.path, host, s.port.unwrap_or(default_port(&scheme))),
                    // Not named (HTTP/1.0 without `Host`): the bytes cannot say, so the claim is all there is.
                    None => match claimed_host.clone() {
                        Some(host) => {
                            notes.push("capture: the request names no host; the uploader's is kept".into());
                            (s.method, s.path, host, if h.port != 0 { h.port } else { default_port(&scheme) })
                        }
                        None => ("?".into(), "?".into(), "unknown".into(), default_port(&scheme)),
                    },
                }
            }
            Err(e) => {
                notes.push(format!("capture: the request bytes do not parse as HTTP ({e})"));
                let host = claimed_host.clone().unwrap_or_else(|| "unknown".into());
                ("?".into(), "?".into(), host, if h.port != 0 { h.port } else { default_port(&scheme) })
            }
        };
        let status = match &response {
            Some(r) => match pm_http::summary::summarize_response(r) {
                Ok(s) => Some(s),
                Err(e) => {
                    notes.push(format!("capture: the response bytes do not parse as HTTP ({e})"));
                    None
                }
            },
            None => None,
        };
        // What the client claimed, compared with what the bytes say.
        let corrected = (!h.method.is_empty() && h.method != method)
            || (!h.path.is_empty() && h.path != path)
            || (!h.host.is_empty() && !h.host.eq_ignore_ascii_case(&host))
            || (h.port != 0 && h.port != port)
            || (h.status.is_some() && h.status != status);
        if self.settings.in_scope_only && !self.svc.capture_in_scope(&scheme, &host, port, &path) {
            self.instances.insert(h.instance.clone());
            self.pending.push(CaptureRecord {
                instance: h.instance,
                local_id: h.local_id,
                body: CaptureBody::Dropped(CaptureKind::Exchange),
                corrected: false,
            });
            return;
        }
        let mut error = h.error.as_deref().map(|e| clip(e, 1024)).filter(|e| !e.is_empty());
        if !notes.is_empty() {
            let joined = notes.join("; ");
            error = Some(match error {
                Some(e) => format!("{e}; {joined}"),
                None => joined,
            });
        }
        let ts_ms = self.clamp(h.ts_ms);
        let ex = NewExchange {
            ts_ms,
            duration_ms: h.duration_ms.filter(|d| (0..=86_400_000).contains(d)),
            source: "capture".into(),
            actor_id: self.actor_id.clone(),
            scheme,
            host,
            port,
            method,
            path,
            status,
            request,
            response,
            error,
            identity: None,
            hypothesis_id: None,
            client_addr: self.addr.clone(),
            request_original,
            response_delivered,
            changes: sane_changes(h.changes),
        };
        self.pending.push(CaptureRecord {
            instance: h.instance,
            local_id: h.local_id,
            body: CaptureBody::Exchange(Box::new(ex)),
            corrected,
        });
    }

    fn ws_message(&mut self, header: Value, parts: Vec<Option<Vec<u8>>>) {
        let Some(h) = self.identity(CaptureKind::WsMessage, serde_json::from_value::<WsHeader>(header), |h| {
            (h.instance.as_str(), h.local_id)
        }) else {
            return;
        };
        let Some(payload) = parts.into_iter().next().flatten() else {
            return self.refuse(&h.instance, h.local_id, CaptureKind::WsMessage, "the message has no payload part");
        };
        if h.exchange_local_id <= 0 {
            return self.refuse(
                &h.instance,
                h.local_id,
                CaptureKind::WsMessage,
                "exchange_local_id is a positive whole number",
            );
        }
        if h.opcode > 15 {
            return self.refuse(&h.instance, h.local_id, CaptureKind::WsMessage, "a WebSocket opcode is 0 to 15");
        }
        let ts_ms = self.clamp(h.ts_ms);
        let message = NewWsMessage {
            exchange_id: 0,
            ts_ms,
            from_client: h.from_client,
            opcode: h.opcode,
            len: h.len.max(payload.len() as u64).min(i64::MAX as u64),
            payload,
            truncated: h.truncated,
            compressed: h.compressed,
        };
        self.pending.push(CaptureRecord {
            instance: h.instance,
            local_id: h.local_id,
            body: CaptureBody::WsMessage { exchange_local_id: h.exchange_local_id, message },
            corrected: false,
        });
    }

    fn stream(&mut self, header: Value, parts: Vec<Option<Vec<u8>>>) {
        let Some(h) = self.identity(CaptureKind::Stream, serde_json::from_value::<StreamHeader>(header), |h| {
            (h.instance.as_str(), h.local_id)
        }) else {
            return;
        };
        let data = parts.into_iter().next().flatten().unwrap_or_default();
        if !pm_http::summary::is_plausible_host(&h.host) || h.port == 0 {
            return self.refuse(
                &h.instance,
                h.local_id,
                CaptureKind::Stream,
                "the stream names no usable host and port",
            );
        }
        if h.chunks.len() as u64 > pm_store::STREAM_CHUNK_CAP {
            return self.refuse(&h.instance, h.local_id, CaptureKind::Stream, "too many chunks");
        }
        let stored: u64 = h.chunks.iter().fold(0u64, |a, c| a.saturating_add(c.stored_len));
        if stored != data.len() as u64 || h.chunks.iter().any(|c: &ChunkHeader| c.stored_len > c.len) {
            return self.refuse(
                &h.instance,
                h.local_id,
                CaptureKind::Stream,
                "the chunks' kept lengths do not add up to the bytes sent",
            );
        }
        if self.settings.in_scope_only
            && !self.svc.capture_in_scope(if h.tls { "https" } else { "http" }, &h.host, h.port, "/")
        {
            self.pending.push(CaptureRecord {
                instance: h.instance,
                local_id: h.local_id,
                body: CaptureBody::Dropped(CaptureKind::Stream),
                corrected: false,
            });
            return;
        }
        let mut chunks = Vec::with_capacity(h.chunks.len());
        let mut at = 0usize;
        for c in &h.chunks {
            let n = c.stored_len as usize;
            chunks.push(NewChunk {
                ts_ms: self.clamp(c.ts_ms),
                to_server: c.to_server,
                len: c.len,
                data: data[at..at + n].to_vec(),
            });
            at += n;
        }
        let start_ms = self.clamp(h.start_ms);
        let end_ms = h.end_ms.map_or(start_ms, |e| self.clamp(e).max(start_ms));
        let ended: String = h.ended.chars().filter(|c| c.is_ascii_alphanumeric() || *c == '_').take(32).collect();
        let stream = NewStream {
            start_ms,
            host: h.host,
            port: h.port,
            client_addr: self.addr.clone(),
            tls: h.tls,
            sni: h.sni.as_deref().map(|s| clip(s, 253)).filter(|s| !s.is_empty()),
            alpn: h.alpn.as_deref().map(|s| clip(s, 64)).filter(|s| !s.is_empty()),
            source: "capture".into(),
            actor_id: self.actor_id.clone(),
            replay_of: None,
        };
        let end = StreamEnd {
            end_ms,
            bytes_to_server: h.bytes_to_server,
            bytes_to_client: h.bytes_to_client,
            truncated: h.truncated,
            ended: if ended.is_empty() { "unknown".into() } else { ended },
            error: h.error.as_deref().map(|e| clip(e, 1024)).filter(|e| !e.is_empty()),
        };
        self.pending.push(CaptureRecord {
            instance: h.instance,
            local_id: h.local_id,
            body: CaptureBody::Stream { stream, chunks, end },
            corrected: false,
        });
    }

    /// Commits what is waiting, in one transaction on the blocking pool. A full project (`507`) is an `Err`; the
    /// records of this batch were not stored, and the earlier batches stay.
    pub async fn flush(&mut self) -> Result<()> {
        if self.pending.is_empty() {
            return Ok(());
        }
        let records = std::mem::take(&mut self.pending);
        // What the report needs of each record, kept so the bytes are not copied just to be counted.
        let handled: Vec<(bool, bool, &'static str, i64)> = records
            .iter()
            .map(|r| (r.corrected, matches!(r.body, CaptureBody::Rejected(_)), r.body_kind(), r.local_id))
            .collect();
        let (svc, actor, addr, now) = (self.svc.clone(), self.actor_id.clone(), self.addr.clone(), self.now_ms);
        let results = tokio::task::spawn_blocking(move || {
            svc.store.write(|s| s.capture_commit(&actor, &records, now, addr.as_deref()))
        })
        .await
        .map_err(|e| ServiceError::Invalid(format!("the commit did not finish: {e}")))??;
        for ((corrected, was_refused, kind, local_id), res) in handled.into_iter().zip(results) {
            match res {
                CaptureResult::Stored(_) => {
                    self.report.stored += 1;
                    self.report.corrected += u64::from(corrected);
                }
                CaptureResult::Duplicate(_) => self.report.duplicates += 1,
                CaptureResult::Dropped => self.report.dropped_out_of_scope += 1,
                CaptureResult::Rejected => {
                    self.report.rejected += 1;
                    if !was_refused && self.report.rejections.len() < MAX_REJECTIONS {
                        self.report.rejections.push(CaptureRejection {
                            kind: kind.into(),
                            local_id: Some(local_id),
                            reason: "its exchange was never uploaded".into(),
                        });
                    }
                }
            }
        }
        Ok(())
    }

    /// Ends the upload: commits the rest, fills in the high-water marks, writes the audit record.
    pub async fn finish(mut self, stopped: Option<CaptureStop>) -> Result<CaptureReport> {
        let flushed = self.flush().await;
        let (svc, actor) = (self.svc.clone(), self.actor_id.clone());
        let rows = tokio::task::spawn_blocking(move || svc.store.read(|s| s.capture_marks(Some(&actor), None)))
            .await
            .map_err(|e| ServiceError::Invalid(format!("reading the marks did not finish: {e}")))?
            .unwrap_or_default();
        let mut by: BTreeMap<String, Vec<pm_store::CaptureMark>> = BTreeMap::new();
        for r in rows.into_iter().filter(|r| self.instances.contains(&r.instance)) {
            by.entry(r.instance.clone()).or_default().push(r);
        }
        self.report.acked_through = by.into_iter().map(|(i, rows)| (i, marks_of(&rows))).collect();
        self.report.complete = stopped.is_none() && flushed.is_ok();
        match &stopped {
            Some(CaptureStop::RateLimited { retry_after_secs }) => {
                self.report.stopped = Some("rate_limited".into());
                self.report.retry_after_secs = Some(*retry_after_secs);
            }
            Some(CaptureStop::BatchTooLarge) => self.report.stopped = Some("batch_too_large".into()),
            Some(CaptureStop::StorageFull) => self.report.stopped = Some("storage_full".into()),
            Some(CaptureStop::Damaged) => self.report.stopped = Some("damaged_body".into()),
            None => {}
        }
        let r = &self.report;
        if r.stored + r.duplicates + r.dropped_out_of_scope + r.rejected > 0 {
            let _ = self.svc.audit_principal(
                &self.principal,
                "capture_upload",
                json!({
                    "stored": r.stored,
                    "duplicates": r.duplicates,
                    "dropped_out_of_scope": r.dropped_out_of_scope,
                    "rejected": r.rejected,
                    "corrected": r.corrected,
                    "instances": self.instances.iter().collect::<Vec<_>>(),
                    "stopped": r.stopped,
                }),
                "allow",
            );
        }
        flushed?;
        Ok(self.report)
    }
}

trait BodyKind {
    fn body_kind(&self) -> &'static str;
}

impl BodyKind for CaptureRecord {
    fn body_kind(&self) -> &'static str {
        match &self.body {
            CaptureBody::Exchange(_) => "exchange",
            CaptureBody::WsMessage { .. } => "ws_message",
            CaptureBody::Stream { .. } => "stream",
            CaptureBody::Dropped(k) | CaptureBody::Rejected(k) => k.as_str(),
        }
    }
}

/// The notes a client may send about what changed its traffic: at most 64, each with a known phase and bounded text.
fn sane_changes(changes: Vec<Change>) -> Vec<Change> {
    changes
        .into_iter()
        .filter(|c| c.phase == "request" || c.phase == "response")
        .take(64)
        .map(|c| Change {
            phase: c.phase,
            by: clip(&c.by, 128),
            name: clip(&c.name, 512),
            note: c.note.as_deref().map(|n| clip(n, 512)),
        })
        .collect()
}
