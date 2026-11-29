//! Fuzzer through the policy gate: one approval covers the whole attack
//! (the template, every payload set and the mode), then each request is
//! sent with the usual rate limits, identity handling and recording.
//!
//! Attacks run in the background (`fuzzer_start`): the UI polls their
//! progress and can pause, resume or cancel them. `fuzzer_run` runs one
//! to the end and returns everything (for agents and the CLI).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use futures_util::StreamExt;
use pm_fuzz::{Extract, Grep, Mode, Observed, PayloadSet, Template};
use pm_policy::{Actor, Tier};
use pm_replay::Endpoint;
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::access::Perm;
use crate::events::{Event, Rate};
use crate::replay::{Outgoing, parse_url_endpoint};
use crate::{Authorization, Result, Service, ServiceError};

#[derive(Debug, Clone, Default, Deserialize, Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
// `default` makes every field optional to serde; the schema still lists what a call needs.
#[schemars(extend("required" = ["raw", "payload_sets"]))]
pub struct FuzzerRequest {
    /// Recorded exchange whose target to use (scheme, host, port).
    pub exchange_id: Option<i64>,
    /// Target as scheme://host[:port], when not using exchange_id.
    pub url: Option<String>,
    /// The request with positions marked §like this§.
    pub raw: String,
    pub mode: Mode,
    /// One set for one_at_a_time and same everywhere; one per position otherwise.
    pub payload_sets: Vec<PayloadSet>,
    /// Report responses containing any of these (case-insensitive).
    pub grep: Vec<String>,
    /// Treat grep terms as regular expressions.
    pub grep_regex: bool,
    /// Values to pull out of each response into their own columns.
    pub extract: Vec<Extract>,
    /// Requests in flight at once (1-20, default 1). The rules of
    /// engagement's rate limits still apply.
    #[schemars(range(min = 1, max = 20))]
    pub concurrency: Option<usize>,
    /// Pause before each request, in milliseconds (0-60000).
    #[schemars(range(max = 60000))]
    pub throttle_ms: Option<u64>,
    /// Send with this test identity's credentials (names from the identities list; "anonymous" for none).
    pub identity: Option<String>,
    /// Update Content-Length to match the body (default true).
    pub fix_content_length: Option<bool>,
    /// Hypothesis this request tests (links the exchanges as evidence).
    pub hypothesis_id: Option<i64>,
    /// Run a previously approved request. All other fields must be identical.
    pub approval_id: Option<String>,
    /// A workflow (name or id) to run on each result, with the result's exchange as the current one: to extract a
    /// value or assert something about every response. The workflow's own sends are gated one by one as the actor
    /// who runs the attack, so one that needs an approval shows `pending_approval` in the row. Approving the attack
    /// approves this workflow's definition (it is part of what the approval covers).
    pub workflow: Option<String>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct FuzzerRow {
    /// Position in the attack (0-based; the baseline has none).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub index: Option<usize>,
    pub exchange_id: i64,
    /// Payload per position; null keeps the original value.
    pub payloads: Vec<Option<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<u16>,
    pub body_length: usize,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub matches: Vec<String>,
    /// One entry per extract rule (null when not found).
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub extracted: Vec<Option<String>>,
    pub reflected: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// What the attack's workflow made of this result (`workflow` in the request).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub workflow: Option<Box<crate::FuzzerWorkflow>>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FuzzerResult {
    Done {
        /// The request with the original values.
        baseline: FuzzerRow,
        results: Vec<FuzzerRow>,
        /// Results that stand out, with why; `index` points into results.
        anomalies: Vec<pm_fuzz::Anomaly>,
        /// Why the attack ended early, when it did without failing.
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    PendingApproval {
        approval_id: String,
        summary: String,
        reasons: Vec<String>,
    },
    Denied {
        reasons: Vec<String>,
    },
}

/// What starting a background attack did.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum FuzzerStart {
    Started { attack_id: String, total: usize },
    PendingApproval { approval_id: String, summary: String, reasons: Vec<String> },
    Denied { reasons: Vec<String> },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum AttackStatus {
    Running,
    Paused,
    Cancelled,
    Done,
    Failed,
}

/// An attack's progress and results so far.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AttackView {
    pub attack_id: String,
    pub summary: String,
    pub actor: String,
    pub created_ms: i64,
    pub status: AttackStatus,
    pub total: usize,
    pub done: usize,
    /// Column names for `extracted` values.
    pub extract_columns: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub baseline: Option<FuzzerRow>,
    /// Results in completion order, from `from` on.
    pub rows: Vec<FuzzerRow>,
    /// Over all results so far; `index` is a row's `index`.
    pub anomalies: Vec<pm_fuzz::Anomaly>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct AttackSummary {
    pub attack_id: String,
    pub summary: String,
    pub actor: String,
    pub created_ms: i64,
    pub status: AttackStatus,
    pub total: usize,
    pub done: usize,
}

impl AttackStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Paused => "paused",
            Self::Cancelled => "cancelled",
            Self::Done => "done",
            Self::Failed => "failed",
        }
    }
}

struct AttackState {
    status: AttackStatus,
    baseline: Option<FuzzerRow>,
    rows: Vec<FuzzerRow>,
    error: Option<String>,
    /// Why an attack ended early without failing (a recursive grep ran dry).
    note: Option<String>,
}

pub(crate) struct Attack {
    id: String,
    summary: String,
    actor: String,
    created_ms: i64,
    total: usize,
    extract_columns: Vec<String>,
    state: parking_lot::Mutex<AttackState>,
    paused: AtomicBool,
    cancelled: AtomicBool,
}

/// Attacks kept in memory (their requests are in history either way).
const KEEP_ATTACKS: usize = 20;

/// Everything an approved attack needs to run.
struct Prepared {
    baseline: Outgoing,
    planned: Vec<(pm_fuzz::Planned, Outgoing)>,
    positions: usize,
    identity: Option<String>,
    fix_cl: bool,
    grep: Grep,
    extract: Vec<(Extract, Option<regex::Regex>)>,
    concurrency: usize,
    throttle_ms: u64,
    /// Recursive grep: payloads come from each previous response.
    recursive: Option<Recursive>,
    /// Run on each result.
    workflow: Option<crate::Workflow>,
}

struct Recursive {
    template: Template,
    rule: pm_fuzz::RecursiveGrep,
    re: Option<regex::Regex>,
    endpoint: Endpoint,
    /// The approved tier: a payload from a response must not raise it.
    tier: Tier,
}

impl Prepared {
    fn total(&self) -> usize {
        self.recursive.as_ref().map_or(self.planned.len(), |r| r.rule.count)
    }
}

fn invalid(e: impl ToString) -> ServiceError {
    ServiceError::Invalid(e.to_string())
}

impl Service {
    /// Is any attack running or paused (a paused one resumes by itself when asked, and holds the project)?
    /// Asks every running or paused attack to stop.
    pub(crate) fn cancel_all_attacks(&self) {
        for a in self.attacks.lock().iter() {
            if matches!(a.state.lock().status, AttackStatus::Running | AttackStatus::Paused) {
                a.cancelled.store(true, Ordering::Relaxed);
            }
        }
    }

    pub(crate) fn any_attack_running(&self) -> bool {
        self.attacks
            .lock()
            .iter()
            .any(|a| matches!(a.state.lock().status, AttackStatus::Running | AttackStatus::Paused))
    }

    /// Builds the attack and asks the gate. Fuzzing is at least
    /// active-intrusive, and the attack takes the highest tier any of its
    /// requests calls for.
    fn fuzzer_prepare(
        &self,
        actor: &Actor,
        req: &FuzzerRequest,
    ) -> Result<std::result::Result<Prepared, FuzzerResult>> {
        let template = Template::parse(&req.raw).map_err(invalid)?;
        let recursive_rule = req.payload_sets.iter().find_map(|s| s.recursive.clone());
        let planned = match &recursive_rule {
            Some(r) => {
                if req.payload_sets.len() != 1 || template.positions() != 1 {
                    return Err(invalid("a recursive grep needs one payload set and one marked position"));
                }
                if !(1..=pm_fuzz::MAX_RECURSIVE).contains(&r.count) {
                    return Err(invalid(format!("count must be 1 to {}", pm_fuzz::MAX_RECURSIVE)));
                }
                // The first request is known now; later ones come from the responses.
                vec![pm_fuzz::Planned { payloads: vec![Some(r.first.clone())], raw: template.fill(&[&r.first]) }]
            }
            None => {
                let sets: Vec<Vec<String>> = req
                    .payload_sets
                    .iter()
                    .map(PayloadSet::expand)
                    .collect::<std::result::Result<_, _>>()
                    .map_err(invalid)?;
                pm_fuzz::plan(&template, req.mode, &sets).map_err(invalid)?
            }
        };
        let recursive_re = recursive_rule.as_ref().map(|r| r.extract.compile().map_err(invalid)).transpose()?.flatten();
        let grep = Grep::new(&req.grep, req.grep_regex).map_err(invalid)?;
        let extract =
            req.extract.iter().map(|e| Ok((e.clone(), e.compile().map_err(invalid)?))).collect::<Result<Vec<_>>>()?;
        let endpoint: Endpoint = match (req.exchange_id, &req.url) {
            (Some(id), _) => {
                let ex = self
                    .store
                    .read(|db| db.get_exchange(id))?
                    .ok_or_else(|| ServiceError::NotFound(format!("exchange {id}")))?;
                Endpoint::new(&ex.summary.scheme, &ex.summary.host, ex.summary.port)
            }
            (None, Some(u)) => parse_url_endpoint(u)?,
            _ => return Err(invalid("give exchange_id or url for the target")),
        };
        if let Some(name) = &req.identity {
            self.load_identity(name)?;
        }
        let mut baseline = self.outgoing(actor, endpoint.clone(), template.baseline().as_bytes(), true)?;
        baseline.hypothesis_id = req.hypothesis_id;
        let mut outs = Vec::with_capacity(planned.len());
        let mut tier = Tier::ActiveIntrusive;
        for p in planned {
            let mut out = self.outgoing(actor, endpoint.clone(), p.raw.as_bytes(), true)?;
            out.hypothesis_id = req.hypothesis_id;
            tier = tier.max(Tier::for_http_request(&out.raw).0);
            outs.push((p, out));
        }
        let fix_cl = req.fix_content_length.unwrap_or(true);
        // The approval binds the whole attack, not just the baseline.
        let total = recursive_rule.as_ref().map_or(outs.len(), |r| r.count);
        let workflow = req
            .workflow
            .as_deref()
            .filter(|w| !w.trim().is_empty())
            .map(|k| self.workflow_for_fuzzer(k))
            .transpose()?;
        let mut extra = json!({
            "fuzzer": { "template": req.raw, "mode": req.mode, "payload_sets": req.payload_sets,
                          "grep": req.grep, "requests": total }
        });
        if let Some(w) = &workflow {
            extra["fuzzer"]["workflow"] = json!({ "id": w.id, "name": w.name, "digest": w.digest() });
        }
        match self.gate_send_with(
            actor,
            "fuzzer_run",
            &baseline,
            req.identity.as_deref(),
            fix_cl,
            req.approval_id.as_deref(),
            Some(tier),
            extra,
        )? {
            Authorization::Allowed { .. } => {}
            Authorization::Denied { reasons } => return Ok(Err(FuzzerResult::Denied { reasons })),
            Authorization::PendingApproval { approval_id, summary, reasons } => {
                return Ok(Err(FuzzerResult::PendingApproval {
                    approval_id,
                    summary: format!("fuzzer ({}, {total} requests): {summary}", req.mode.label()),
                    reasons,
                }));
            }
        }
        Ok(Ok(Prepared {
            baseline,
            planned: outs,
            positions: template.positions(),
            identity: req.identity.clone(),
            fix_cl,
            grep,
            extract,
            concurrency: req.concurrency.unwrap_or(1).clamp(1, 20),
            throttle_ms: req.throttle_ms.unwrap_or(0).min(60_000),
            recursive: recursive_rule.map(|rule| Recursive { template, rule, re: recursive_re, endpoint, tier }),
            workflow,
        }))
    }

    fn new_attack(&self, actor: &Actor, req: &FuzzerRequest, total: usize) -> Arc<Attack> {
        let first = req.raw.lines().next().unwrap_or_default().replace(pm_fuzz::MARKER, "");
        let a = Arc::new(Attack {
            id: pm_oast::new_token()[..12].to_string(),
            summary: format!(
                "{} · {} · {total} requests",
                first.chars().take(120).collect::<String>(),
                req.mode.label()
            ),
            actor: actor.id(),
            created_ms: pm_core::now_ms(),
            total,
            extract_columns: req
                .extract
                .iter()
                .map(|e| match (&e.regex, &e.start) {
                    (Some(r), _) if !r.is_empty() => format!("/{r}/"),
                    (_, Some(s)) => format!("after {s}"),
                    _ => "extract".into(),
                })
                .collect(),
            state: parking_lot::Mutex::new(AttackState {
                status: AttackStatus::Running,
                baseline: None,
                rows: Vec::new(),
                error: None,
                note: None,
            }),
            paused: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        });
        {
            let st = a.state.lock();
            self.fuzzer_event(&a, &st, Rate::Always);
        }
        let mut list = self.attacks.lock();
        list.push(a.clone());
        // Forget the oldest finished attacks beyond the limit.
        while list.len() > KEEP_ATTACKS {
            match list.iter().position(|x| x.state.lock().status != AttackStatus::Running) {
                Some(i) => {
                    list.remove(i);
                }
                None => break,
            }
        }
        a
    }

    /// Publishes `FuzzerProgress` for the attack as it stands (`st` is its locked state; publishing never blocks).
    /// `Always` for a state change, `Limited` for one more result, `Last` once the attack is over.
    fn fuzzer_event(&self, a: &Attack, st: &AttackState, rate: Rate) {
        let event = Event::FuzzerProgress {
            attack: a.id.clone(),
            done: st.rows.len(),
            total: a.total,
            state: st.status.as_str().into(),
        };
        self.publish_rated(&format!("fuzzer:{}", a.id), event, Some(&a.actor), rate);
    }

    /// The rate for an update that may or may not have ended the attack.
    fn fuzzer_rate(st: &AttackState, otherwise: Rate) -> Rate {
        if matches!(st.status, AttackStatus::Running | AttackStatus::Paused) { otherwise } else { Rate::Last }
    }

    async fn fuzzer_execute(&self, actor: &Actor, p: Prepared, a: &Attack) {
        let send = |out: Outgoing| {
            let identity = p.identity.clone();
            async move { self.send_as(actor, &out, identity.as_deref(), p.fix_cl, "fuzzer").await.map(|(s, _)| s) }
        };
        match send(p.baseline.clone()).await {
            Ok(b) => {
                // The baseline row is shown at once, so this update is not held back.
                let mut st = a.state.lock();
                st.baseline = Some(row(b, None, vec![None; p.positions], &p.grep, &p.extract, None));
                self.fuzzer_event(a, &st, Rate::Always);
            }
            Err(e) => {
                let mut st = a.state.lock();
                st.status = AttackStatus::Failed;
                st.error = Some(e.to_string());
                self.fuzzer_event(a, &st, Rate::Last);
                return;
            }
        }
        if let Some(r) = &p.recursive {
            self.fuzzer_recursive(actor, &p, r, a).await;
            return;
        }
        let workflow = &p.workflow;
        let jobs = p.planned.into_iter().enumerate().map(|(i, (plan, out))| {
            let send = &send;
            async move {
                // Wait while paused; stop when cancelled.
                while a.paused.load(Ordering::Relaxed) && !a.cancelled.load(Ordering::Relaxed) {
                    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
                }
                if a.cancelled.load(Ordering::Relaxed) {
                    return None;
                }
                if p.throttle_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(p.throttle_ms)).await;
                }
                let sent = send(out).await;
                // The workflow sees the result as its current exchange.
                let wf = match (&sent, workflow) {
                    (Ok(s), Some(w)) if s.error.is_none() => {
                        Some(self.workflow_on_result(actor, w, s.exchange_id).await)
                    }
                    _ => None,
                };
                Some((i, plan.payloads, sent, wf))
            }
        });
        let mut stream = futures_util::stream::iter(jobs).buffer_unordered(p.concurrency);
        while let Some(r) = stream.next().await {
            let Some((i, payloads, sent, wf)) = r else { continue };
            let mut st = a.state.lock();
            match sent {
                Ok(s) => {
                    st.rows.push(row(s, Some(i), payloads, &p.grep, &p.extract, wf));
                    let rate = Self::fuzzer_rate(&st, Rate::Limited);
                    self.fuzzer_event(a, &st, rate);
                }
                Err(e) => {
                    // The gate or the target refused mid-attack (rate limit window,
                    // scope change): stop and say why.
                    st.status = AttackStatus::Failed;
                    st.error = Some(e.to_string());
                    a.cancelled.store(true, Ordering::Relaxed);
                    self.fuzzer_event(a, &st, Rate::Always);
                }
            }
        }
        let mut st = a.state.lock();
        if matches!(st.status, AttackStatus::Running | AttackStatus::Paused) {
            st.status = if a.cancelled.load(Ordering::Relaxed) { AttackStatus::Cancelled } else { AttackStatus::Done };
        }
        // The final state and count always go out (also after a cancel, when results were still arriving).
        self.fuzzer_event(a, &st, Rate::Last);
    }

    /// Recursive grep: one request at a time, each payload taken from the
    /// previous response. Stops when nothing is found, a value repeats
    /// (a loop), or a payload would need more than the approved tier.
    async fn fuzzer_recursive(&self, actor: &Actor, p: &Prepared, r: &Recursive, a: &Attack) {
        let mut payload = r.rule.first.clone();
        let mut seen = std::collections::HashSet::new();
        let mut stop: Option<String> = None;
        for i in 0..r.rule.count {
            while a.paused.load(Ordering::Relaxed) && !a.cancelled.load(Ordering::Relaxed) {
                tokio::time::sleep(std::time::Duration::from_millis(150)).await;
            }
            if a.cancelled.load(Ordering::Relaxed) {
                break;
            }
            if p.throttle_ms > 0 {
                tokio::time::sleep(std::time::Duration::from_millis(p.throttle_ms)).await;
            }
            let mut out = match self.outgoing(actor, r.endpoint.clone(), r.template.fill(&[&payload]).as_bytes(), true)
            {
                Ok(o) => o,
                Err(e) => {
                    stop = Some(format!("request {}: {e}", i + 1));
                    break;
                }
            };
            out.hypothesis_id = p.baseline.hypothesis_id;
            // Response content is untrusted: it can't take the attack past what was approved.
            let (tier, why) = Tier::for_http_request(&out.raw);
            if tier > r.tier {
                stop = Some(format!(
                    "stopped before request {}: the value from the last response would need a higher risk tier ({})",
                    i + 1,
                    why.join("; ")
                ));
                break;
            }
            let sent = match self.send_as(actor, &out, p.identity.as_deref(), p.fix_cl, "fuzzer").await {
                Ok((s, _)) => s,
                Err(e) => {
                    let mut st = a.state.lock();
                    st.status = AttackStatus::Failed;
                    st.error = Some(e.to_string());
                    self.fuzzer_event(a, &st, Rate::Last);
                    return;
                }
            };
            let next = r.rule.extract.find(r.re.as_ref(), &response_text(sent.response.as_deref()));
            let wf = match &p.workflow {
                Some(w) if sent.error.is_none() => Some(self.workflow_on_result(actor, w, sent.exchange_id).await),
                _ => None,
            };
            {
                let mut st = a.state.lock();
                st.rows.push(row(sent, Some(i), vec![Some(payload.clone())], &p.grep, &p.extract, wf));
                let rate = Self::fuzzer_rate(&st, Rate::Limited);
                self.fuzzer_event(a, &st, rate);
            }
            seen.insert(payload.clone());
            match next {
                Some(v) if v.is_empty() => {
                    stop = Some(format!("response {} had an empty value: stopped", i + 1));
                    break;
                }
                Some(v) if seen.contains(&v) => {
                    stop = Some(format!("response {} repeated an earlier value: stopped", i + 1));
                    break;
                }
                Some(v) => payload = v,
                None if i + 1 < r.rule.count => {
                    stop = Some(format!("response {} had no value for the next request: stopped", i + 1));
                    break;
                }
                None => {}
            }
        }
        let mut st = a.state.lock();
        if matches!(st.status, AttackStatus::Running | AttackStatus::Paused) {
            st.status = if a.cancelled.load(Ordering::Relaxed) { AttackStatus::Cancelled } else { AttackStatus::Done };
        }
        st.note = stop;
        self.fuzzer_event(a, &st, Rate::Last);
    }

    /// Runs an attack to the end and returns every result.
    pub async fn fuzzer_run(&self, actor: &Actor, req: FuzzerRequest) -> Result<FuzzerResult> {
        self.require_actor(actor, Perm::SendTraffic)?;
        let p = match self.fuzzer_prepare(actor, &req)? {
            Ok(p) => p,
            Err(outcome) => return Ok(outcome),
        };
        let a = self.new_attack(actor, &req, p.total());
        self.fuzzer_execute(actor, p, &a).await;
        let st = a.state.lock();
        if let Some(e) = &st.error {
            return Err(ServiceError::Invalid(format!("the attack stopped: {e}")));
        }
        let mut results = st.rows.clone();
        results.sort_by_key(|r| r.index);
        let baseline = st.baseline.clone().ok_or_else(|| invalid("no baseline"))?;
        let anomalies = anomalies_of(Some(&baseline), &results);
        Ok(FuzzerResult::Done { baseline, results, anomalies, note: st.note.clone() })
    }

    /// Starts an attack in the background; poll it with `fuzzer_status`.
    pub fn fuzzer_start(self: &Arc<Self>, actor: &Actor, req: FuzzerRequest) -> Result<FuzzerStart> {
        self.require_actor(actor, Perm::SendTraffic)?;
        let p = match self.fuzzer_prepare(actor, &req)? {
            Ok(p) => p,
            Err(FuzzerResult::PendingApproval { approval_id, summary, reasons }) => {
                return Ok(FuzzerStart::PendingApproval { approval_id, summary, reasons });
            }
            Err(FuzzerResult::Denied { reasons }) => return Ok(FuzzerStart::Denied { reasons }),
            Err(FuzzerResult::Done { .. }) => unreachable!("prepare never runs the attack"),
        };
        let total = p.total();
        let a = self.new_attack(actor, &req, total);
        let (svc, actor2, a2) = (self.clone(), actor.clone(), a.clone());
        tokio::spawn(async move { svc.fuzzer_execute(&actor2, p, &a2).await });
        Ok(FuzzerStart::Started { attack_id: a.id.clone(), total })
    }

    fn attack(&self, actor: &Actor, id: &str) -> Result<Arc<Attack>> {
        let a = self
            .attacks
            .lock()
            .iter()
            .find(|a| a.id == id)
            .cloned()
            .ok_or_else(|| ServiceError::NotFound(format!("attack {id}")))?;
        // People see every attack; agents and plugins only their own.
        if !self.principal_of(actor).allows(Perm::RunsReadAll) && a.actor != actor.id() {
            return Err(ServiceError::NotFound(format!("attack {id}")));
        }
        Ok(a)
    }

    /// An attack's progress, with results from `from` on (completion order).
    pub fn fuzzer_status(&self, actor: &Actor, id: &str, from: usize) -> Result<AttackView> {
        self.require_actor(actor, Perm::RunsRead)?;
        let a = self.attack(actor, id)?;
        let st = a.state.lock();
        Ok(AttackView {
            attack_id: a.id.clone(),
            summary: a.summary.clone(),
            actor: a.actor.clone(),
            created_ms: a.created_ms,
            status: st.status,
            total: a.total,
            done: st.rows.len(),
            extract_columns: a.extract_columns.clone(),
            baseline: st.baseline.clone(),
            rows: st.rows.iter().skip(from).cloned().collect(),
            anomalies: anomalies_of(st.baseline.as_ref(), &st.rows),
            error: st.error.clone(),
            note: st.note.clone(),
        })
    }

    /// pause, resume or cancel.
    pub fn fuzzer_control(&self, actor: &Actor, id: &str, action: &str) -> Result<AttackStatus> {
        self.require_actor(actor, Perm::SendTraffic)?;
        let a = self.attack(actor, id)?;
        let mut st = a.state.lock();
        if !matches!(st.status, AttackStatus::Running | AttackStatus::Paused) {
            return Ok(st.status);
        }
        match action {
            "pause" => {
                a.paused.store(true, Ordering::Relaxed);
                st.status = AttackStatus::Paused;
            }
            "resume" => {
                a.paused.store(false, Ordering::Relaxed);
                st.status = AttackStatus::Running;
            }
            "cancel" => {
                a.cancelled.store(true, Ordering::Relaxed);
                a.paused.store(false, Ordering::Relaxed);
                st.status = AttackStatus::Cancelled;
            }
            other => return Err(invalid(format!("unknown action {other}; use pause, resume or cancel"))),
        }
        let rate = Self::fuzzer_rate(&st, Rate::Always);
        self.fuzzer_event(&a, &st, rate);
        Ok(st.status)
    }

    /// Recent attacks, newest first.
    pub fn fuzzer_list(&self, actor: &Actor) -> Vec<AttackSummary> {
        if self.require_actor(actor, Perm::RunsRead).is_err() {
            return Vec::new();
        }
        let all = self.principal_of(actor).allows(Perm::RunsReadAll);
        self.attacks
            .lock()
            .iter()
            .rev()
            .filter(|a| all || a.actor == actor.id())
            .map(|a| {
                let st = a.state.lock();
                AttackSummary {
                    attack_id: a.id.clone(),
                    summary: a.summary.clone(),
                    actor: a.actor.clone(),
                    created_ms: a.created_ms,
                    status: st.status,
                    total: a.total,
                    done: st.rows.len(),
                }
            })
            .collect()
    }
}

/// Anomalies over rows in any order; `index` in the result is each row's attack index.
fn anomalies_of(baseline: Option<&FuzzerRow>, rows: &[FuzzerRow]) -> Vec<pm_fuzz::Anomaly> {
    let observe = |r: &FuzzerRow| Observed {
        status: r.status,
        body_length: r.body_length,
        elapsed_ms: r.elapsed_ms,
        matches: r.matches.clone(),
        reflected: r.reflected,
    };
    let observed: Vec<Observed> = rows.iter().map(observe).collect();
    let base = baseline.map(observe);
    pm_fuzz::anomalies(base.as_ref(), &observed)
        .into_iter()
        .map(|mut an| {
            an.index = rows[an.index].index.unwrap_or(an.index);
            an
        })
        .collect()
}

/// A response's head and decoded body, as text.
fn response_text(response: Option<&[u8]>) -> String {
    let Some(r) = response else { return String::new() };
    let (head, body) = pm_http::split_message(r);
    let decoded = match pm_http::parse_response_head(head) {
        Ok(h) => pm_ai::body::decode(&h.headers, body).bytes,
        Err(_) => body.to_vec(),
    };
    let mut t = String::from_utf8_lossy(head).into_owned();
    t.push_str(&String::from_utf8_lossy(&decoded));
    t
}

fn row(
    sent: crate::replay::Sent,
    index: Option<usize>,
    payloads: Vec<Option<String>>,
    grep: &Grep,
    extract: &[(Extract, Option<regex::Regex>)],
    workflow: Option<crate::FuzzerWorkflow>,
) -> FuzzerRow {
    // Head and decoded body: extract rules may look at headers too.
    let text = response_text(sent.response.as_deref());
    let body = sent.response.as_deref().map_or(0, |r| pm_http::split_message(r).1.len());
    let lower = text.to_lowercase();
    let matches = grep.matches(&text, &lower);
    let extracted = extract.iter().map(|(e, re)| e.find(re.as_ref(), &text)).collect();
    // Reflection matters for payloads with markup or quotes (or long unique
    // strings); an id echoed back in JSON is not interesting.
    let reflected = payloads.iter().flatten().any(|p| {
        let plain = pm_policy::payload::normalise(p);
        let telling = plain.len() >= 8 || plain.chars().any(|c| !c.is_alphanumeric() && c != ' ');
        telling && plain.len() >= 3 && (lower.contains(&p.to_lowercase()) || lower.contains(&plain))
    });
    FuzzerRow {
        index,
        exchange_id: sent.exchange_id,
        payloads,
        status: sent.status,
        body_length: body,
        elapsed_ms: sent.elapsed_ms,
        matches,
        extracted,
        reflected,
        error: sent.error,
        workflow: workflow.map(Box::new),
    }
}
