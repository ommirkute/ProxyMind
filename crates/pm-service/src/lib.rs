//! The service layer: the one place where actions happen (ADR-0005).
//!
//! REST, MCP, the CLI and the UI all call this crate. Every action is
//! checked by the policy gate and written to the audit log, whether it is
//! allowed, sent for approval or denied.

pub mod access;
mod ai_scan;
pub mod api_types;
mod approvals;
mod assignments;
mod assistant;
mod attack_paths;
mod audit_log;
mod authz;
mod authz_matrix;
mod auto;
mod browser;
pub mod capture;
pub mod capture_frame;
pub mod capture_sync;
mod changes;
mod ci;
mod collaborator;
mod comments;
mod crawl;
mod custom_checks;
mod devices;
mod discover;
mod dom_test;
mod egress;
mod engage;
mod events;
mod evidence;
mod export;
mod findings;
mod fuzzer;
mod graphql;
mod graphql_authz;
mod group;
mod hidden_paths;
mod history;
mod hosted;
mod identity;
mod import;
mod integration_events;
mod integration_payload;
mod integration_send;
mod integrations;
mod intercept;
mod login_record;
pub mod mcp_args;
mod memory;
mod mobile;
mod own_addresses;
pub use mobile::qr_svg;
pub use own_addresses::{host_name, own_addresses};
mod model;
mod network;
mod openapi;
mod organizer;
mod plugins;
mod presence;
mod proof;
mod protobuf;
mod prove_auto;
mod race;
mod recon;
mod regress;
mod replay;
mod report;
mod report_template;
mod roe;
mod runtime;
pub use runtime::{BackgroundOptions, CancelToken, ProxyOptions, ProxyRunning, Runtime, ShutdownReport, TASK_GRACE};
mod rules;
mod scan;
mod scan_profile;
mod scan_schedule;
mod scan_task;
mod search;
mod session;
mod skills;
mod streams;
mod tools;
mod traffic;
mod trust;
mod update;
mod workflow;
mod workflow_service;
mod write_checks;
mod ws;
mod ws_replay;

pub use ai_scan::{AiScan, AiScanLog, AiScanRequest, ai_scan_tool_definitions, scan_actor, scan_of, worker_actor};
pub use assignments::{ASSIGNMENT_STATES, AssignableMember, AssignmentSet, AssignmentView, AssignmentsQuery};
pub use assistant::{AssistantConfig, Chat, ChatSummary, KeyStatus, ProviderKind, ToolProfile};
pub use attack_paths::{AttackGraph, AttackPath, AttackStep, GraphEdge, GraphNode, NewAttackPath};
pub use audit_log::{
    AuditCheckpointStatus, AuditSecurity, AuditVerification, AuditVerifyOptions, CHECKPOINT_KEY_FILE,
    checkpoint_signer_public, load_or_create_signing_key, verify_audit_report,
};
pub use authz::{AuthzCheckRequest, AuthzReport};
pub use authz_matrix::{AuthzMatrix, AuthzMatrixRequest, MatrixCell, MatrixFlag, MatrixRow};
pub use auto::{AutoProven, AutoReport, DiscoverSweep, ScanLead, ScanSweep};
pub use browser::{BrowserOpenRequest, BrowserOpened, ProxyInfo};
pub use changes::{ModelChanges, OpChange, OpShape, RetestItem, SnapshotInfo};
pub use ci::{CiOptions, CiRun};
pub use collaborator::{CollaboratorInteraction, CollaboratorPayload, CollaboratorProbe, CollaboratorStatus};
pub use comments::{
    CommentCheck, CommentCheckRequest, CommentCounts, CommentCountsQuery, CommentDeleteQuery, CommentEdit,
    CommentRevisionView, CommentView, CommentsQuery, Member, MemberDirectory, NewCommentRequest, issue_key_of,
};
pub use crawl::{CrawlRequest, CrawlResult};
pub use custom_checks::{CustomFinding, CustomScanRequest, CustomScanResult, SavedCustomCheck};
pub use discover::{DiscoverRequest, DiscoverResult, Found};
pub use dom_test::{DomTestRequest, DomTestResult};
pub use engage::{EngageFilter, FoundComment, FoundEndpoint, FoundScript, LogicReport, TargetAnalysis, TriageItem};
pub use events::{CounterTracker, Delivery, EVENT_BUFFER, Event, Published, Subscription, Topic};
pub use evidence::{Check, CoverageCellProof, CoverageProof, EvidenceVerification, PACK_FORMAT, verify_evidence};
pub use export::{ProjectExportOptions, ProjectExported, ScrubReport, remove_with_companions, scrub_secrets};
pub use findings::{FindingUpdate, HUMAN_STATUSES, NewFinding, Retest};
pub use fuzzer::{AttackStatus, AttackSummary, AttackView, FuzzerRequest, FuzzerResult, FuzzerRow, FuzzerStart};
pub use graphql::{GraphQlImportRequest, GraphQlImportResult, GraphQlOperation};
pub use group::{GroupItem, GroupItemResult, GroupMode, GroupRequest, GroupResult, MAX_GROUP};
pub use hidden_paths::JsSweep;
pub use history::{ExchangePage, UI_STATE_MAX};
pub use hosted::{RunAsCheck, Slot, SlotPool, StorageState};
pub use identity::{IdentityCheck, IdentityInfo};
pub use import::{
    ImportedSegmentStatus, ProjectImportOptions, check_source_audit, import_project_file, imported_record_detail,
    setting_rule, verify_imported_segments,
};
pub use integration_payload::{
    WEBHOOK_VERSION, WebhookAssignment, WebhookComment, WebhookCount, WebhookData, WebhookFinding, WebhookIssue,
    WebhookLink, WebhookPayload, WebhookProof, WebhookScan, WebhookSummary, WebhookTop,
};
pub use integrations::{
    DEFAULT_RATE, DeliveriesQuery, HeaderInput, INTEGRATIONS_SETTING, Integration, IntegrationEnabledBody,
    IntegrationEvent, IntegrationInput, IntegrationKind, IntegrationName, IntegrationTuning, IntegrationView,
    IssueLink, LastError, MAX_INTEGRATIONS, MAX_RATE, SecretStatus, SendFindingBody,
};
pub use intercept::InterceptState;
pub use login_record::{LoggedOutLearned, LoginRecording, RecordedStep};
pub use memory::{FindingVerdict, MEMORY_KINDS, Memory};
pub use model::{HypothesisUpdate, ModelFilter, NewHypothesis};
pub use network::{
    LISTENERS_SETTING, ListenersView, NETWORK_SETTING, RECORDING_SETTING, RecordingSettings, load_listeners,
    load_network, sync_listeners, sync_listeners_gated, sync_network, sync_network_gated, watch_project,
};
pub use openapi::{OpenApiImportRequest, OpenApiImportResult, SentExample};
pub use organizer::{ORGANIZER_STATUSES, OrganizerItem, OrganizerUpdate};
pub use plugins::{HookInfo, PluginCheckIssue, PluginCheckRequest, PluginCheckResult, PluginInfo, PluginsView};
pub use pm_store::ApprovalRow;
pub use presence::{
    PRESENCE_ENTRIES_MAX, PRESENCE_OBJECT_KINDS, PRESENCE_PAGES, PRESENCE_SETTING, PRESENCE_STALE,
    PRESENCE_STREAMS_PER_PERSON, PresenceGuard, PresenceList, PresenceObject, PresenceRow, PresenceSettings,
    PresenceState, PresenceUpdate, PresenceView,
};
pub use proof::{ProofRequest, ProofResult};
pub use prove_auto::{FindingProve, ProveSweep};
pub use race::{RaceGroup, RaceModeChoice, RaceRequest, RaceResult};
pub use recon::{DnsReport, WaybackCapture, WaybackReport};
pub use regress::{RegressionExport, RegressionResult, Skipped, junit, run_regression};
pub use replay::{ReplayRequest, ReplayResult};
pub use report::{
    Report, ReportEvidence, ReportFinding, ReportIssue, ReportIssueGroup, ReportOptions, ReportOwaspGroup, ReportProof,
    SeverityCount,
};
pub use report_template::{Rendered, ReportTemplate, TEMPLATES_SETTING, builtin_templates};
pub use roe::{ROE_SETTING, RoeView, watch_roe};
pub use rules::{RULES_SETTING, load_rules, sync_rules};
pub use scan::{ActiveFinding, ActiveScanRequest, ActiveScanResult, ScanFilter, ScanIssue};
pub use scan_profile::{PROFILES_SETTING, ScanProfile, builtin_profiles};
pub use scan_schedule::{Every, ScanSchedule, next_run_after};
pub use scan_task::{ScanTaskIssue, ScanTaskRequest, ScanTaskStatus, ScanTaskView};
pub use search::{
    MAX_SCAN, SearchHit, SearchRequest, SearchResult, SiteView, WsSearchHit, WsSearchRequest, WsSearchResult,
    searchable,
};
pub use session::{
    ExtractKind, Extraction, JarCookie, Macro, MacroRun, MacroStep, RunWhen, SESSION_SETTING, SessionConfig,
    SessionRule, SessionView, SetValue, SetWhere, Validity,
};
pub use skills::Skill;
pub use streams::{
    StreamChunkPage, StreamChunkView, StreamDetail, StreamPage, StreamReplayRequest, StreamReplayResult,
};
pub use tools::{DecodeRequest, RequestTransform, TokenAnalyzerRequest, TokenAnalyzerResult};
pub use traffic::{CurlParsed, ExportRequest, ImportRequest, ImportResult, MAX_IMPORT_BYTES};
pub use trust::{
    HeldBack, PROJECT_ID_SETTING, ReviewItem, TRUST_FILE, TrustBackend, TrustConfirmRequest, TrustGate, TrustRecord,
    TrustReview, TrustView, default_person, digest_of, ensure_project_id, legacy_trust_record, project_trusted_in,
    trust_gate_for,
};
pub use update::{UpdateState, UpdateStatus};
pub use workflow::{
    AssertionResult, Condition, DEFAULT_TRIGGER_RATE, Edit, ExtractStep, ExtractType, MAX_RUN_SECS, MAX_SENDS,
    MAX_STEPS, MAX_TRIGGER_RATE, MAX_VALUE_LEN, MAX_VARS, MAX_WORKFLOWS, Pending, RunStatus, SendStep, Side, Step,
    StepRun, StepStatus, TransformStep, Trigger, WORKFLOWS_SETTING, Workflow, WorkflowInput, WorkflowRun,
};
pub use workflow_service::{FuzzerWorkflow, KEEP_RUNS, WorkflowRunRequest, WorkflowSummary};
pub use write_checks::WriteSweep;
pub use ws::{WsHistoryItem, WsHistoryPage, WsMessageView, WsPage};
pub use ws_replay::{WsOut, WsReplayRequest, WsReplayResult};

use pm_ai::Redactor;
use pm_core::now_ms;
use pm_policy::{ActionRequest, Actor, Decision, Policy, RateLimiter, Verdict, audit};
use pm_replay::Sender;
use pm_store::{Store, StoreHandle};
use serde::Serialize;
use serde_json::{Value, json};
use thiserror::Error;

pub use {
    pm_ai, pm_browser, pm_crawl, pm_diff, pm_fuzz, pm_http, pm_identity, pm_ledger, pm_model, pm_oast, pm_openapi,
    pm_plugin, pm_policy, pm_proof, pm_proxy, pm_replay, pm_scan, pm_store, pm_tls, pm_tools,
};

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("{0}")]
    Approval(String),
    #[error("approval {0} is not approved, was already used, or does not cover these parameters")]
    ApprovalMismatch(String),
    #[error("{0}")]
    Invalid(String),
    /// A well-formed request the project's rules refuse (a limit, a secret in a shared comment): the API answers `422`
    /// (`429` for `comment_rate`) with this `code`, and with `preview` when there is a safe text to show.
    #[error("{message}")]
    Unprocessable { code: &'static str, message: String, preview: Option<String> },
    /// The principal's role does not allow this (server mode; single-user mode reports the same refusal as
    /// `Invalid`, as it always has).
    #[error("access denied: {0}")]
    Forbidden(String),
    #[error("not found: {0}")]
    NotFound(String),
    /// The project's file cannot grow: its storage quota is reached, or the server's disk is below its watermark
    /// (ADR-0023). Recording and writes stop; reads and deletes still work. The API answers `507`.
    #[error(
        "this project has no room to store more: its storage quota is reached or the server's disk is nearly full \
         (reads and deletes still work; ask a server administrator to raise the quota, or delete data)"
    )]
    StorageFull,
    #[error("{0:#}")]
    Store(anyhow::Error),
}

impl From<anyhow::Error> for ServiceError {
    fn from(e: anyhow::Error) -> Self {
        if pm_store::is_storage_full(&e) { Self::StorageFull } else { Self::Store(e) }
    }
}

pub type Result<T> = std::result::Result<T, ServiceError>;

/// Outcome of asking to run an action.
#[derive(Debug, Clone, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum Authorization {
    /// Go ahead.
    Allowed { reasons: Vec<String> },
    /// Waiting for a human. Retry with `run_approved` once approved.
    PendingApproval { approval_id: String, summary: String, reasons: Vec<String> },
    /// Refused.
    Denied { reasons: Vec<String> },
}

pub struct Service {
    /// Shared with the proxy's scope checks, so ROE changes reach them too.
    policy: std::sync::Arc<Policy>,
    store: std::sync::Arc<StoreHandle>,
    sender: Sender,
    limiter: RateLimiter,
    /// One redactor per user (placeholders are not shared between people, ADR-0022, F-5); single-user mode has one.
    redactors: parking_lot::Mutex<std::collections::HashMap<String, std::sync::Arc<Redactor>>>,
    intercept: std::sync::OnceLock<std::sync::Arc<pm_proxy::InterceptQueue>>,
    rewriter: std::sync::OnceLock<std::sync::Arc<pm_proxy::Rewriter>>,
    /// The ROE text in force (to notice changes saved by other processes).
    roe_text: parking_lot::Mutex<Option<String>>,
    /// Passive-check plugins the user installed (never from the project).
    plugins: parking_lot::RwLock<Vec<pm_plugin::Installed>>,
    /// The Collaborator callback listener this process runs, if any.
    oast_listening: std::sync::OnceLock<std::net::SocketAddr>,
    smtp_listening: std::sync::OnceLock<std::net::SocketAddr>,
    /// The user's home directory, whose plugin registry is read when used.
    plugin_home: std::sync::OnceLock<std::path::PathBuf>,
    /// Keyed chain and signed checkpoints (server mode); the default is neither.
    audit_security: parking_lot::RwLock<audit_log::AuditSecurity>,
    /// The proxy's plugin hook engine (ADR-0020), when this process runs the proxy.
    hook_engine: std::sync::OnceLock<std::sync::Arc<pm_plugin::hooks::HookEngine>>,
    /// Recent Fuzzer attacks (running ones keep going in the background).
    attacks: parking_lot::Mutex<Vec<std::sync::Arc<fuzzer::Attack>>>,
    /// This process's proxy, for the built-in browser.
    proxy_info: std::sync::OnceLock<browser::ProxyInfo>,
    /// Recent crawl-and-audit tasks.
    scan_tasks: parking_lot::Mutex<Vec<std::sync::Arc<scan_task::ScanTask>>>,
    /// Caps a project host puts on this project (scan tasks, outbound connections); none in single-user mode.
    limits: std::sync::Arc<hosted::HostedLimits>,
    /// Extra proxy listeners, when this process runs the proxy (cleared by [`Service::shutdown`]: they hold the proxy,
    /// and the proxy holds the recorder's queue).
    listeners: parking_lot::RwLock<Option<std::sync::Arc<pm_proxy::Listeners>>>,
    /// Session handling: cookie jar, macro variables.
    session: parking_lot::Mutex<session::SessionState>,
    /// One macro run at a time.
    session_lock: tokio::sync::Mutex<()>,
    /// Automatic logins after an identity looked logged out, per identity.
    relogins: parking_lot::Mutex<std::collections::HashMap<String, replay::Relogins>>,
    /// The proxy records only in-scope exchanges.
    record_in_scope_only: std::sync::atomic::AtomicBool,
    /// With any entries: the proxy records only traffic from these client IPs.
    record_devices: parking_lot::RwLock<std::collections::HashSet<String>>,
    /// Typed events published after writes commit (ADR-0018).
    bus: std::sync::Arc<events::Bus>,
    /// Per-exchange workflow triggers: cached list, rate windows, counters.
    workflows: parking_lot::Mutex<workflow_service::Runtime>,
    /// Limits of a `proxymind ci` run: request and time caps, and what a project file may not change.
    run_guard: parking_lot::Mutex<ci::RunGuard>,
    /// Integrations (roadmap 3.5): trust without a home, rate buckets, sends in flight, the sender.
    integrations: parking_lot::Mutex<integrations::Runtime>,
    /// Whether this installation trusts the project file (safe mode, threat model F-2).
    trust: TrustGate,
    /// Server-mode access control and the registry of what is known about each actor (`access.rs`).
    access: parking_lot::RwLock<access::AccessState>,
    /// This project's id (setting `project_id`, made when the project was first opened). Read once: `require` and the
    /// audit writer compare it with the project a principal belongs to (ADR-0023).
    project_id: String,
    /// Which server each model key name is bound to, when there is no home folder to keep that in.
    key_hosts_mem: parking_lot::Mutex<std::collections::BTreeMap<String, String>>,
    /// The full-text indexer thread of a file project, stopped by [`Service::shutdown`].
    indexer: parking_lot::Mutex<Option<Indexer>>,
    /// What [`Service::start_background`] started, until [`Service::shutdown`] stops it.
    runtime: parking_lot::Mutex<Option<std::sync::Arc<runtime::RuntimeInner>>>,
    /// Set by the first [`Service::shutdown`]; later calls return at once.
    closed: std::sync::atomic::AtomicBool,
    /// Comments (ADR-0025): the member directory, rate windows and the scanner leads seen (`comments.rs`).
    comments: comments::CommentState,
    /// Who is here now (ADR-0025 step 3): in memory, no table (`presence.rs`).
    presence: std::sync::Arc<presence::PresenceHub>,
    /// Capture upload (ADR-0023 step 7): the rate buckets per uploader.
    capture: capture::CaptureState,
    /// The folder `capture.json` is in, once the background capture sync was started with one (for the Setup page).
    capture_home: std::sync::OnceLock<std::path::PathBuf>,
}

/// The handle of a project's indexer thread: a flag and a wake-up for it to stop, and the thread to wait for.
struct Indexer {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    wake: std::sync::mpsc::Sender<()>,
    thread: std::thread::JoinHandle<()>,
}

impl Indexer {
    /// Asks the thread to stop and waits for it (it finishes the batch it is on, a few milliseconds of work).
    fn stop(self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = self.wake.send(());
        let _ = self.thread.join();
    }
}

/// Keeps the full-text index current and checkpoints the WAL (ADR-0017). A project file gets one long-lived
/// thread that writes through the shared handle, like the recorder and every `Service` write: it indexes the tail
/// the recorder wrote (the recorder doesn't index), then a batch of the old backlog, checkpoints about every
/// 200 ms, sleeps, and repeats. Batches are small and the thread yields between them, so the recorder's
/// transactions interleave. It holds only a `Weak` handle and exits when the last `Arc` is gone. Returns false if
/// the thread could not start. An in-memory store indexes inline, so only its backlog needs a synchronous pass.
/// Errors only leave search on the slower path. [`Service::shutdown`] stops the thread through the returned
/// [`Indexer`] instead of waiting for the last handle to go.
fn start_text_indexer(handle: &std::sync::Arc<StoreHandle>, file_project: bool) -> Option<Indexer> {
    /// First batch size, adjusted to `TARGET` of lock time per batch.
    const BATCH: usize = 100;
    const TARGET: std::time::Duration = std::time::Duration::from_millis(3);
    const CYCLE: std::time::Duration = std::time::Duration::from_millis(200);
    const YIELD: std::time::Duration = std::time::Duration::from_millis(2);
    if !file_project {
        while !matches!(handle.write(|s| s.text_index_backfill(500)), Ok(true) | Err(_)) {}
        return None;
    }
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stopped = stop.clone();
    let (wake, sleep) = std::sync::mpsc::channel::<()>();
    let weak = std::sync::Arc::downgrade(handle);
    let path = handle.read(|s| s.path());
    let spawned = std::thread::Builder::new().name("text-indexer".into()).spawn(move || {
        let stopped = || stopped.load(std::sync::atomic::Ordering::Relaxed);
        let mut last_checkpoint = std::time::Instant::now();
        let mut batch = BATCH;
        let mut checkpointer = path.as_deref().and_then(|p| match Store::open_checkpointer(p) {
            Ok(c) => Some(c),
            Err(e) => {
                tracing::warn!("checkpoints will run on the shared write connection: {e:#}");
                None
            }
        });
        loop {
            let pause = {
                let Some(h) = weak.upgrade() else { return };
                let mut step = || -> anyhow::Result<()> {
                    // Each batch holds the write lock, so its size follows how long the last one took (debug
                    // builds and big bodies are slow): about `TARGET` of lock time, then the recorder gets a turn.
                    let timed = |batch: &mut usize, run: &dyn Fn(usize) -> anyhow::Result<usize>| {
                        let t = std::time::Instant::now();
                        let n = run(*batch)?;
                        let took = t.elapsed().as_secs_f64().max(1e-4);
                        // Only a batch that did work says how long a row takes (an idle poll takes microseconds).
                        if n > 0 {
                            *batch = ((n as f64) * TARGET.as_secs_f64() / took).clamp(5.0, 500.0) as usize;
                        }
                        Ok::<usize, anyhow::Error>(n)
                    };
                    // Checkpoints run in this thread's turn but on their own connection: a PASSIVE checkpoint
                    // takes SQLite's checkpoint lock, not its write lock, so the recorder keeps inserting while
                    // pages are copied and synced (done under the shared mutex, it stalled the recorder ~80 ms).
                    let mut checkpoint = |last: &mut std::time::Instant| -> anyhow::Result<()> {
                        if last.elapsed() >= CYCLE {
                            match checkpointer.as_mut() {
                                Some(c) => c.checkpoint_passive()?,
                                None => h.write(|s| s.checkpoint_passive())?,
                            }
                            *last = std::time::Instant::now();
                        }
                        Ok(())
                    };
                    while timed(&mut batch, &|n| h.write(|s| s.text_index_catch_up(n)))? > 0 {
                        checkpoint(&mut last_checkpoint)?;
                        std::thread::sleep(YIELD);
                        if stopped() {
                            return Ok(());
                        }
                    }
                    if !h.read(|s| s.text_index_complete())? {
                        loop {
                            let finished = std::cell::Cell::new(false);
                            timed(&mut batch, &|n| {
                                let done = h.write(|s| s.text_index_backfill(n))?;
                                finished.set(done);
                                Ok(if done { 0 } else { n })
                            })?;
                            if finished.get() || stopped() {
                                break;
                            }
                            checkpoint(&mut last_checkpoint)?;
                            std::thread::sleep(YIELD);
                            // New traffic comes first: the tail is what searches need soonest.
                            if timed(&mut batch, &|n| h.write(|s| s.text_index_catch_up(n)))? > 0 {
                                std::thread::sleep(YIELD);
                            }
                        }
                    }
                    checkpoint(&mut last_checkpoint)
                };
                match step() {
                    Ok(()) => CYCLE,
                    // A project whose file cannot grow (its quota, a low disk) cannot index either: wait quietly.
                    Err(e) if pm_store::is_storage_full(&e) => std::time::Duration::from_secs(10),
                    Err(e) => {
                        tracing::warn!("full-text indexing failed (will retry): {e:#}");
                        std::time::Duration::from_secs(2)
                    }
                }
            }; // the Arc is released before sleeping, so a dropped Service closes its connections promptly
            // A stop request (or the handle being dropped) wakes the sleep and ends the thread.
            if stopped() || !matches!(sleep.recv_timeout(pause), Err(std::sync::mpsc::RecvTimeoutError::Timeout)) {
                return;
            }
        }
    });
    match spawned {
        Ok(thread) => Some(Indexer { stop, wake, thread }),
        Err(e) => {
            tracing::warn!("full-text indexer not started: {e}");
            None
        }
    }
}

impl Service {
    pub fn new(store: Store, policy: Policy) -> Result<Self> {
        Self::with_sender(store, policy, Sender::new(false)?)
    }

    pub fn with_sender(store: Store, policy: Policy, sender: Sender) -> Result<Self> {
        Self::build(store, policy, sender, None)
    }

    /// The `Service` of one project on a project server (ADR-0023): hosted from the start, with its trust records in
    /// the server's table (`trust`). Nothing here reads or writes the install's home folder: the caller gives the
    /// project's own home with [`Service::attach_plugin_home`].
    pub fn new_hosted(store: Store, policy: Policy, trust: std::sync::Arc<dyn TrustBackend>) -> Result<Self> {
        Self::build(store, policy, Sender::new(false)?, Some(trust))
    }

    fn build(
        mut store: Store,
        policy: Policy,
        sender: Sender,
        trust_backend: Option<std::sync::Arc<dyn TrustBackend>>,
    ) -> Result<Self> {
        store.set_text_extractor(search::searchable);
        let file_project = store.path().is_some();
        if file_project {
            // Checkpoints happen in the indexer's turn, never inside a recorder insert (ADR-0017). Only this one
            // write connection stops auto-checkpointing, and only while the indexer thread runs (below).
            if let Err(e) = store.set_wal_autocheckpoint(false) {
                tracing::warn!("could not move WAL checkpoints to the indexer: {e}");
            }
        }
        let limits = policy.roe().limits;
        // Every project has an id (trust is filed under it); a project this process just created is trusted.
        let project_id = trust::ensure_project_id(&mut store)?;
        let trust = match trust_backend {
            Some(b) => TrustGate::with_backend(store.path().is_none(), b),
            None => TrustGate::new(store.path().is_none()),
        };
        trust.note_creation(&store);
        // Saved network settings apply from the start unless the project is not trusted here (safe mode); a bad
        // entry (say, a moved certificate file) is reported but doesn't stop the project opening.
        if let Err(e) = network::sync_network_gated(&store, sender.network(), &trust) {
            tracing::warn!("network settings not applied: {e}");
        }
        let store = std::sync::Arc::new(StoreHandle::new(store));
        let indexer = start_text_indexer(&store, file_project);
        if file_project && indexer.is_none() {
            // Nobody would checkpoint: go back to SQLite's automatic checkpoints.
            if let Err(e) = store.write(|s| s.set_wal_autocheckpoint(true)) {
                tracing::warn!("could not restore automatic WAL checkpoints: {e}");
            }
        }
        // Exchanges committed through the shared handle (service inserts and the proxy recorder) publish one event
        // per row, in commit order. The observer only touches the bus, which never blocks.
        let bus = std::sync::Arc::new(events::Bus::new(EVENT_BUFFER));
        let observer_bus = bus.clone();
        store.set_on_exchanges(Box::new(move |rows| observer_bus.publish_exchanges(rows)));
        let ws_bus = bus.clone();
        store.set_on_ws_messages(Box::new(move |rows| ws_bus.publish_ws(rows)));
        let stream_bus = bus.clone();
        store.set_on_streams(Box::new(move |rows| stream_bus.publish_streams(rows)));
        // The egress floor (ADR-0023) rides on the network settings every sender of this project shares (the proxy,
        // the integration, assistant and OIDC senders too): it reads the policy's floor each time, and does nothing
        // until a server sets one.
        let policy = std::sync::Arc::new(policy);
        let hosted_limits = std::sync::Arc::new(hosted::HostedLimits::default());
        egress::attach(sender.network(), &policy, &hosted_limits);
        let svc = Self {
            limits: hosted_limits,
            limiter: RateLimiter::new(limits.max_rps_per_host, limits.max_concurrency),
            policy,
            store,
            sender,
            redactors: parking_lot::Mutex::default(),
            intercept: std::sync::OnceLock::new(),
            rewriter: std::sync::OnceLock::new(),
            roe_text: parking_lot::Mutex::new(None),
            plugins: parking_lot::RwLock::new(Vec::new()),
            plugin_home: std::sync::OnceLock::new(),
            audit_security: parking_lot::RwLock::default(),
            hook_engine: std::sync::OnceLock::new(),
            oast_listening: std::sync::OnceLock::new(),
            smtp_listening: std::sync::OnceLock::new(),
            attacks: parking_lot::Mutex::new(Vec::new()),
            scan_tasks: parking_lot::Mutex::new(Vec::new()),
            proxy_info: std::sync::OnceLock::new(),
            listeners: parking_lot::RwLock::new(None),
            indexer: parking_lot::Mutex::new(indexer),
            runtime: parking_lot::Mutex::new(None),
            closed: std::sync::atomic::AtomicBool::new(false),
            capture: capture::CaptureState::default(),
            capture_home: std::sync::OnceLock::new(),
            session: parking_lot::Mutex::default(),
            session_lock: tokio::sync::Mutex::new(()),
            relogins: Default::default(),
            record_in_scope_only: std::sync::atomic::AtomicBool::new(false),
            record_devices: parking_lot::RwLock::new(std::collections::HashSet::new()),
            presence: presence::PresenceHub::new(bus.clone()),
            bus,
            workflows: parking_lot::Mutex::default(),
            run_guard: parking_lot::Mutex::default(),
            integrations: parking_lot::Mutex::default(),
            trust,
            access: parking_lot::RwLock::default(),
            project_id,
            key_hosts_mem: parking_lot::Mutex::default(),
            comments: comments::CommentState::default(),
        };
        svc.load_scan_tasks();
        Ok(svc)
    }

    /// The project's shared write connection (ADR-0017), for the proxy's recorder to write through
    /// (`pm_proxy::Recorder::spawn_shared`) so that recording, indexing and service writes take turns on one lock.
    /// This is wiring only: clients (API, MCP, CLI, UI) still act through `Service` methods, so every action goes
    /// through `pm-policy` (ADR-0005).
    pub fn store_handle(&self) -> std::sync::Arc<StoreHandle> {
        self.store.clone()
    }

    /// Sets the passive-check plugins to run with the passive scan. Callers
    /// pass the user's registry (`pm_plugin::Registry`), never the project's.
    pub fn set_plugins(&self, plugins: Vec<pm_plugin::Installed>) {
        *self.plugins.write() = plugins;
    }

    /// Whether content shown to this actor should have secrets replaced. Agents (and every other non-person) follow
    /// the ROE setting; people with a working role see real values; a viewer always sees placeholders, as an agent
    /// does (owner decision, ADR-0022).
    pub fn redacts_for(&self, actor: &Actor) -> bool {
        let p = self.principal_of(actor);
        p.role == access::Role::Viewer
            || (actor.kind != pm_policy::ActorKind::Human && self.policy.roe().data.redact_before_llm)
    }

    /// The redactor whose placeholders `actor` sees and may send back: one per user and project, so a placeholder
    /// another user was shown means nothing to this one. A token shares its owner's; single-user mode shares one.
    ///
    /// The redactors are made once per user and owned by this `Service` (a closed project frees them with it);
    /// a caller that keeps one across an `await` holds the `Arc`.
    pub(crate) fn redactor_of(&self, actor: &Actor) -> std::sync::Arc<Redactor> {
        let p = self.principal_of(actor);
        let key = match (&p.user_id, self.access_control()) {
            (Some(u), _) => format!("user:{u}"),
            (None, true) => format!("actor:{}", actor.id()),
            (None, false) => "local".to_string(),
        };
        self.redactors.lock().entry(key).or_default().clone()
    }

    pub(crate) fn redactor_for(&self, actor: &Actor) -> Option<std::sync::Arc<Redactor>> {
        self.redacts_for(actor).then(|| self.redactor_of(actor))
    }

    /// A redactor for work that is not one user's (what is written to an integration's payload): its placeholders are
    /// never sent back, so it is shared by this `Service`.
    pub(crate) fn redactor_scope(&self, key: &str) -> std::sync::Arc<Redactor> {
        self.redactors.lock().entry(format!("scope:{key}")).or_default().clone()
    }

    /// A stored result (finding, proof) as `actor` may see it: for agents,
    /// secrets in every string are replaced by placeholders and evidence
    /// fields are tagged as untrusted target content.
    pub fn json_for(&self, actor: &Actor, mut v: serde_json::Value) -> serde_json::Value {
        fn walk(v: &mut serde_json::Value, r: Option<&Redactor>, wrap: bool, key: &str) {
            match v {
                serde_json::Value::String(s) => {
                    if let Some(r) = r {
                        *s = r.redact(s);
                    }
                    if wrap && key == "evidence" && !s.is_empty() && !s.starts_with("<untrusted_target_content>") {
                        *s = pm_ai::wrap_untrusted(s);
                    }
                }
                serde_json::Value::Array(a) => a.iter_mut().for_each(|x| walk(x, r, wrap, key)),
                serde_json::Value::Object(o) => o.iter_mut().for_each(|(k, x)| walk(x, r, wrap, k)),
                _ => {}
            }
        }
        let wrap = actor.kind == pm_policy::ActorKind::Agent;
        walk(&mut v, self.redactor_for(actor).as_deref(), wrap, "");
        v
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    /// Evaluates without recording anything. For "what would happen if"
    /// questions from the UI or CLI.
    pub fn dry_run(&self, req: &ActionRequest) -> Verdict {
        self.policy.evaluate(req, jiff::Timestamp::now())
    }

    /// Appends one audit record with the single-user context (`local`, this project). See
    /// [`Service::audit_with`] for a record that names a user, token, session or address.
    fn audit(&self, actor: &str, action: &str, detail: Value, decision: &str) -> Result<()> {
        self.audit_with(None, actor, action, detail, decision)
    }

    fn detail(req: &ActionRequest, params: &Value, verdict: &Verdict) -> Value {
        // Keep audit records small: large parameters (e.g. request bodies)
        // are cut, and the full hash is kept so they can still be matched.
        let text = params.to_string();
        let params = if text.len() > 4096 {
            let cut = text.char_indices().take_while(|(i, _)| *i < 4096).map(|(_, c)| c).collect::<String>();
            // What the action was asked to do (e.g. a scan's checks) stays whole: coverage reads it.
            let extra = params.get("extra").filter(|e| e.to_string().len() <= 4096).cloned();
            json!({ "preview": cut, "blake3": blake3_hex(&text), "extra": extra })
        } else {
            params.clone()
        };
        json!({
            "tier": req.tier,
            "target": req.target.as_ref().map(|t| format!("{}://{}:{}{}", t.scheme, t.host, t.port, t.path)),
            "summary": req.summary,
            "params": params,
            "reasons": verdict.reasons,
        })
    }

    /// Asks to run an action with these exact parameters. Always audited.
    pub fn authorize(&self, req: ActionRequest, params: &Value) -> Result<Authorization> {
        // Safe mode: the rules of engagement of a project this installation does not trust are the file's own, so
        // nothing but a person acts on them (threat model F-2).
        if let Some(reason) = self.safe_mode_refusal(&req.actor) {
            let detail = json!({ "tier": req.tier, "summary": req.summary, "reasons": [reason] });
            self.audit(&req.actor.id(), &req.action, detail, "deny")?;
            return Ok(Authorization::Denied { reasons: vec![reason] });
        }
        let verdict = self.policy.evaluate(&req, jiff::Timestamp::now());
        let detail = Self::detail(&req, params, &verdict);
        let actor = req.actor.id();
        let action = req.action.clone();
        let auth = match verdict.decision {
            Decision::Allow => Authorization::Allowed { reasons: verdict.reasons },
            Decision::Deny => Authorization::Denied { reasons: verdict.reasons },
            Decision::Approve => {
                let id = self.submit_approval(&req, params)?;
                Authorization::PendingApproval {
                    approval_id: id,
                    summary: req.summary.clone(),
                    reasons: verdict.reasons,
                }
            }
        };
        let decision = match &auth {
            Authorization::Allowed { .. } => "allow".to_string(),
            Authorization::Denied { .. } => "deny".to_string(),
            Authorization::PendingApproval { approval_id, .. } => format!("pending:{approval_id}"),
        };
        self.audit(&actor, &action, detail, &decision)?;
        Ok(auth)
    }
}

/// Counters the UI watches for live updates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Default)]
pub struct Counters {
    pub exchanges: i64,
    pub last_exchange_id: i64,
    pub pending_approvals: usize,
    pub findings: usize,
    pub audit_records: usize,
    pub intercepted: usize,
}

impl Service {
    pub fn counters(&self) -> Result<Counters> {
        // COUNT and MAX queries only: no rows are loaded.
        self.store.read(|store| {
            Ok(Counters {
                exchanges: store.count_exchanges()?,
                last_exchange_id: store.last_exchange_id()?,
                pending_approvals: store.count_approvals(Some("pending"))? as usize,
                findings: store.count_rows("findings", None)? as usize,
                audit_records: store.last_audit_seq()? as usize,
                intercepted: self.intercept_held_count(),
            })
        })
    }

    /// Audit records, newest first.
    pub fn audit_list(&self, limit: usize) -> Result<Vec<pm_store::AuditRecord>> {
        let mut r = self.store.read(|db| db.audit_records())?;
        r.reverse();
        r.truncate(limit);
        Ok(r)
    }

    /// Checks the whole audit log (chain, key when one is set, stored checkpoints); the number of records.
    pub fn audit_verify(&self) -> Result<usize> {
        let v = self.audit_verify_report(Vec::new(), None);
        if v.intact {
            Ok(v.records)
        } else {
            Err(ServiceError::Store(anyhow::anyhow!(v.error.unwrap_or_else(|| "audit log failed verification".into()))))
        }
    }

    /// The raw bytes of an exchange as text, for humans (no redaction).
    pub fn exchange_raw(&self, id: i64) -> Result<pm_store::Exchange> {
        self.store.read(|db| db.get_exchange(id))?.ok_or_else(|| ServiceError::NotFound(format!("exchange {id}")))
    }
}

fn blake3_hex(s: &str) -> String {
    pm_policy::audit::content_hash(s.as_bytes())
}

/// Checks the audit chain of a project. Returns the number of records.
pub fn verify_audit(store: &Store) -> Result<usize> {
    let records = store.audit_records()?;
    audit::verify(&records).map_err(|e| ServiceError::Store(anyhow::anyhow!(e)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pm_policy::{Roe, Target, Tier};

    const ROE: &str = r#"
version: 1
scope:
  include: ["https://app.example.com/"]
"#;

    fn service() -> Service {
        Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap()
    }

    fn req(actor: &str, tier: Tier, url: &str) -> ActionRequest {
        ActionRequest {
            actor: Actor::parse(actor).unwrap(),
            action: "replay_send".into(),
            tier,
            target: Some(Target::from_url(url).unwrap()),
            summary: format!("send to {url}"),
        }
    }

    #[test]
    fn approval_flow_is_enforced_and_audited() {
        let s = service();
        let params = json!({"raw": "POST /x HTTP/1.1"});
        let auth = s.authorize(req("agent:a", Tier::ActiveIntrusive, "https://app.example.com/x"), &params).unwrap();
        let Authorization::PendingApproval { approval_id, .. } = auth else { panic!("expected pending: {auth:?}") };
        let agent_a = Actor::parse("agent:a").unwrap();

        // Not approved yet.
        assert!(s.run_approved(&agent_a, "replay_send", &approval_id, &params).is_err());
        // Agents can't approve.
        assert!(s.decide_approval(&approval_id, &Actor::parse("agent:a").unwrap(), true).is_err());
        s.decide_approval(&approval_id, &Actor::parse("human:alice").unwrap(), true).unwrap();
        // Another actor, or another action, can't use it.
        assert!(s.run_approved(&Actor::parse("agent:b").unwrap(), "replay_send", &approval_id, &params).is_err());
        assert!(s.run_approved(&agent_a, "race_send", &approval_id, &params).is_err());
        // Changed parameters are not covered by the approval.
        assert!(s.run_approved(&agent_a, "replay_send", &approval_id, &json!({"raw": "DELETE /x HTTP/1.1"})).is_err());
        assert!(matches!(
            s.run_approved(&agent_a, "replay_send", &approval_id, &params).unwrap(),
            Authorization::Allowed { .. }
        ));
        // Single use.
        assert!(s.run_approved(&agent_a, "replay_send", &approval_id, &params).is_err());

        // authorize, run(not approved), decide(rejected), decide(approved), run(other actor), run(other action),
        // run(mismatch), run(ok), run(used)
        assert_eq!(s.store.read(verify_audit).unwrap(), 9);
    }

    #[test]
    fn agent_results_are_redacted_and_tagged() {
        let s = service();
        let jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJhbGljZSJ9.c2lnbmF0dXJl";
        let v = json!({ "evidence": format!("token {jwt}"), "proofs": [{ "note": jwt }], "id": 3 });
        let agent = s.json_for(&Actor::parse("agent:a").unwrap(), v.clone());
        let text = agent.to_string();
        assert!(!text.contains(jwt), "{text}");
        assert!(agent["evidence"].as_str().unwrap().starts_with("<untrusted_target_content>"));
        assert_eq!(s.json_for(&Actor::parse("agent:a").unwrap(), agent.clone()), agent, "applied once");
        assert_eq!(s.json_for(&Actor::parse("human:h").unwrap(), v.clone()), v);
    }

    #[test]
    fn denials_are_audited_too() {
        let s = service();
        let auth = s.authorize(req("agent:a", Tier::ActiveSafe, "https://evil.com/"), &json!({})).unwrap();
        assert!(matches!(auth, Authorization::Denied { .. }));
        let auth = s.authorize(req("agent:a", Tier::Destructive, "https://app.example.com/x"), &json!({})).unwrap();
        assert!(matches!(auth, Authorization::Denied { .. }));
        let records = s.store.read(|db| db.audit_records()).unwrap();
        assert_eq!(records.iter().map(|r| r.decision.as_str()).collect::<Vec<_>>(), ["deny", "deny"]);
    }

    #[test]
    fn direct_file_tampering_is_detected() {
        let path = std::env::temp_dir().join(format!("pm-service-tamper-{}.pmproj", std::process::id()));
        let _ = std::fs::remove_file(&path);
        {
            let s = Service::new(Store::open(&path).unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
            for url in ["https://app.example.com/a", "https://evil.com/", "https://app.example.com/b"] {
                s.authorize(req("agent:a", Tier::ActiveSafe, url), &json!({})).unwrap();
            }
            assert_eq!(s.store.read(verify_audit).unwrap(), 3);
        }
        // Someone edits the file outside ProxyMind: removes the guard
        // triggers and flips the denial to an allow.
        let conn = rusqlite::Connection::open(&path).unwrap();
        conn.execute_batch("DROP TRIGGER audit_log_no_update; UPDATE audit_log SET decision = 'allow' WHERE seq = 2;")
            .unwrap();
        drop(conn);
        let err = verify_audit(&Store::open(&path).unwrap()).unwrap_err().to_string();
        assert!(err.contains("record 2"), "{err}");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn approvals_are_shared_between_processes() {
        let path = std::env::temp_dir().join(format!("pm-service-shared-{}.pmproj", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let open = || Service::new(Store::open(&path).unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
        let (mcp, cli) = (open(), open());
        let params = json!({"raw": "POST /x"});
        let auth = mcp.authorize(req("agent:a", Tier::ActiveIntrusive, "https://app.example.com/x"), &params).unwrap();
        let Authorization::PendingApproval { approval_id, .. } = auth else { panic!("{auth:?}") };

        assert_eq!(cli.approvals(Some("pending"), 10).unwrap()[0].id, approval_id);
        cli.decide_approval(&approval_id, &Actor::parse("human:omkar").unwrap(), true).unwrap();
        assert!(cli.decide_approval(&approval_id, &Actor::parse("human:other").unwrap(), false).is_err());
        assert!(matches!(
            mcp.run_approved(&Actor::parse("agent:a").unwrap(), "replay_send", &approval_id, &params).unwrap(),
            Authorization::Allowed { .. }
        ));
        assert_eq!(cli.approval(&approval_id).unwrap().unwrap().status, "used");
        drop((mcp, cli));
        for ext in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{ext}", path.display()));
        }
    }
}
