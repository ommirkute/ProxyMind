//! Project storage.
//!
//! One SQLite file per project. Request and response bytes are stored as
//! zstd-compressed blobs keyed by their blake3 hash, so identical bodies
//! (static files, repeated replays) are stored once.

mod assignments;
mod capture;
mod comments;
mod import;
mod integrations;
mod scrub;
mod storage;
mod streams;
mod workflow_runs;

use std::path::Path;

use anyhow::{Context, Result};
pub use assignments::*;
pub use capture::*;
pub use comments::*;
pub use import::*;
pub use integrations::*;
use rusqlite::{Connection, OptionalExtension, params};
pub use scrub::*;
use serde::Serialize;
pub use storage::{PageStats, is_storage_full, needs_migration, snapshot, verify_project_file};
pub use streams::*;
pub use workflow_runs::*;

/// Schema migrations, applied in order. Never edit a released entry;
/// add a new one instead.
const MIGRATIONS: &[&str] = &[
    r#"
CREATE TABLE blobs (
    hash      BLOB PRIMARY KEY,
    raw_len   INTEGER NOT NULL,
    zstd_data BLOB NOT NULL
) WITHOUT ROWID;

CREATE TABLE exchanges (
    id          INTEGER PRIMARY KEY,
    ts_ms       INTEGER NOT NULL,
    duration_ms INTEGER,
    source      TEXT NOT NULL,      -- proxy | replay | agent | scanner | plugin
    actor_id    TEXT NOT NULL,      -- e.g. human:local, agent:claude-1
    scheme      TEXT NOT NULL,
    host        TEXT NOT NULL,
    port        INTEGER NOT NULL,
    method      TEXT NOT NULL,
    path        TEXT NOT NULL,
    status      INTEGER,
    req_hash    BLOB NOT NULL REFERENCES blobs(hash),
    resp_hash   BLOB REFERENCES blobs(hash),
    req_len     INTEGER NOT NULL,
    resp_len    INTEGER,
    error       TEXT,
    tags        TEXT NOT NULL DEFAULT '[]',
    notes       TEXT
);
CREATE INDEX exchanges_host ON exchanges(host);
CREATE INDEX exchanges_ts ON exchanges(ts_ms);
"#,
    r#"
-- Append-only, hash-chained audit log (see pm-policy::audit).
CREATE TABLE audit_log (
    seq       INTEGER PRIMARY KEY,
    ts_ms     INTEGER NOT NULL,
    actor     TEXT NOT NULL,
    action    TEXT NOT NULL,
    detail    TEXT NOT NULL,
    decision  TEXT NOT NULL,
    prev_hash BLOB NOT NULL,
    hash      BLOB NOT NULL
);
CREATE TRIGGER audit_log_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
CREATE TRIGGER audit_log_no_delete BEFORE DELETE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit_log is append-only'); END;
"#,
    r#"
-- Actions waiting for (or decided by) a human. Shared between processes,
-- so an MCP server and a human's CLI or UI see the same queue.
CREATE TABLE approvals (
    id          TEXT PRIMARY KEY,
    created_ms  INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    action      TEXT NOT NULL,
    tier        TEXT NOT NULL,
    target      TEXT,
    summary     TEXT NOT NULL,
    params      TEXT NOT NULL,
    params_hash TEXT NOT NULL,
    status      TEXT NOT NULL,      -- pending | approved | denied | used
    decided_by  TEXT,
    decided_ms  INTEGER
);
CREATE INDEX approvals_status ON approvals(status);
"#,
    r#"
-- Project settings shared by every process, e.g. the rules of engagement.
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
"#,
    r#"
-- Test identities (users/roles) and their credentials.
CREATE TABLE identities (
    name       TEXT PRIMARY KEY,
    role       TEXT NOT NULL,
    data       TEXT NOT NULL,      -- JSON: auth material, health check, login recipe
    created_by TEXT NOT NULL,
    status     TEXT NOT NULL DEFAULT 'unknown',  -- unknown | ok | logged_out
    updated_ms INTEGER NOT NULL
);
-- Which identity's credentials an exchange was sent with.
ALTER TABLE exchanges ADD COLUMN identity TEXT;
-- Results of authorization checks: one row per (exchange, identity) test.
CREATE TABLE authz_results (
    id            INTEGER PRIMARY KEY,
    exchange_id   INTEGER NOT NULL,
    method        TEXT NOT NULL,
    url           TEXT NOT NULL,
    identity      TEXT NOT NULL,
    verdict       TEXT NOT NULL,   -- denied | same_as_owner | allowed_different | inconclusive | error
    status        INTEGER,
    similarity    REAL,
    evidence_id   INTEGER,
    summary       TEXT NOT NULL,
    checked_by    TEXT NOT NULL,
    checked_ms    INTEGER NOT NULL
);
CREATE INDEX authz_results_exchange ON authz_results(exchange_id);
"#,
    r#"
-- Hypothesis ledger.
CREATE TABLE hypotheses (
    id         INTEGER PRIMARY KEY,
    operation  TEXT NOT NULL,
    param      TEXT NOT NULL DEFAULT '',
    vuln_class TEXT NOT NULL,
    rationale  TEXT NOT NULL,
    status     TEXT NOT NULL,
    actor      TEXT NOT NULL,
    notes      TEXT NOT NULL DEFAULT '[]',
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
-- Which hypothesis an exchange was sent to test.
ALTER TABLE exchanges ADD COLUMN hypothesis_id INTEGER;
CREATE INDEX exchanges_hypothesis ON exchanges(hypothesis_id);
-- Proof runs: inputs are kept so any proof can be re-run.
CREATE TABLE proofs (
    id           INTEGER PRIMARY KEY,
    oracle       TEXT NOT NULL,
    inputs       TEXT NOT NULL,
    proven       INTEGER NOT NULL,
    confidence   TEXT NOT NULL,
    reasons      TEXT NOT NULL,
    details      TEXT NOT NULL,
    exchange_ids TEXT NOT NULL,
    finding_id   INTEGER,
    actor        TEXT NOT NULL,
    created_ms   INTEGER NOT NULL
);
CREATE TABLE findings (
    id            INTEGER PRIMARY KEY,
    title         TEXT NOT NULL,
    vuln_class    TEXT NOT NULL,
    severity      TEXT NOT NULL,
    status        TEXT NOT NULL,   -- suspected | proven | confirmed | false_positive | reported
    url           TEXT NOT NULL,
    description   TEXT NOT NULL,
    hypothesis_id INTEGER,
    proof_id      INTEGER,
    evidence      TEXT NOT NULL DEFAULT '[]',
    actor         TEXT NOT NULL,
    created_ms    INTEGER NOT NULL,
    updated_ms    INTEGER NOT NULL
);
CREATE TABLE oast_interactions (
    id       INTEGER PRIMARY KEY,
    token    TEXT NOT NULL,
    protocol TEXT NOT NULL,
    remote   TEXT NOT NULL,
    method   TEXT NOT NULL,
    path     TEXT NOT NULL,
    raw      TEXT NOT NULL,
    ts_ms    INTEGER NOT NULL
);
CREATE INDEX oast_interactions_token ON oast_interactions(token);
"#,
    r#"
-- WebSocket messages seen on an upgraded exchange.
CREATE TABLE ws_messages (
    id          INTEGER PRIMARY KEY,
    exchange_id INTEGER NOT NULL REFERENCES exchanges(id),
    ts_ms       INTEGER NOT NULL,
    from_client INTEGER NOT NULL,
    opcode      INTEGER NOT NULL,
    len         INTEGER NOT NULL,
    payload     BLOB NOT NULL,
    truncated   INTEGER NOT NULL,
    compressed  INTEGER NOT NULL
);
CREATE INDEX ws_messages_exchange ON ws_messages(exchange_id, id);
"#,
    r#"
-- Conversations with the built-in assistant (messages as JSON).
CREATE TABLE assistant_chats (
    id         INTEGER PRIMARY KEY,
    title      TEXT NOT NULL,
    messages   TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
"#,
    r#"
-- Crawl-and-audit tasks (request, progress and operations done as JSON),
-- so they can be resumed after a restart.
CREATE TABLE scan_tasks (
    id         TEXT PRIMARY KEY,
    actor      TEXT NOT NULL,
    status     TEXT NOT NULL,
    data       TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    updated_ms INTEGER NOT NULL
);
-- Scans that start on their own (definition as JSON).
CREATE TABLE scan_schedules (
    id          INTEGER PRIMARY KEY,
    created_by  TEXT NOT NULL,
    data        TEXT NOT NULL,
    enabled     INTEGER NOT NULL,
    next_run_ms INTEGER NOT NULL
);
"#,
    r#"
-- Finding workflow: the last retest (JSON) and how many duplicates were merged in.
ALTER TABLE findings ADD COLUMN retest TEXT NOT NULL DEFAULT '';
ALTER TABLE findings ADD COLUMN duplicates INTEGER NOT NULL DEFAULT 0;
"#,
    r#"
-- Collaborator payloads: tokens handed out for out-of-band tests, so
-- interactions can be shown under the payload that caused them.
CREATE TABLE oast_payloads (
    id         INTEGER PRIMARY KEY,
    token      TEXT NOT NULL UNIQUE,
    note       TEXT NOT NULL DEFAULT '',
    actor      TEXT NOT NULL,
    created_ms INTEGER NOT NULL
);
-- Organizer: exchanges kept aside for later, with a status and a note.
CREATE TABLE organizer (
    id          INTEGER PRIMARY KEY,
    exchange_id INTEGER NOT NULL,
    status      TEXT NOT NULL DEFAULT 'new',
    note        TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    updated_ms  INTEGER NOT NULL
);
CREATE INDEX organizer_exchange ON organizer(exchange_id);
"#,
    r#"
-- Out-of-band probes the scanner sent: a callback that arrives after the
-- scan stopped waiting still becomes a finding (see Service::record_oast).
CREATE TABLE oast_probes (
    id          INTEGER PRIMARY KEY,
    token       TEXT NOT NULL,
    check_name  TEXT NOT NULL,
    vuln_class  TEXT NOT NULL,
    title       TEXT NOT NULL,
    severity    TEXT NOT NULL,
    url         TEXT NOT NULL DEFAULT '',
    point       TEXT NOT NULL DEFAULT '',
    payload     TEXT NOT NULL DEFAULT '',
    exchange_id INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    deadline_ms INTEGER NOT NULL,
    finding_id  INTEGER,
    created_ms  INTEGER NOT NULL
);
CREATE INDEX oast_probes_token ON oast_probes(token);
"#,
    r#"
-- AI scans: an agent assessing the target on its own, through the policy
-- gate. The transcript is an assistant chat; this keeps the run's state.
CREATE TABLE ai_scans (
    id          INTEGER PRIMARY KEY,
    target      TEXT NOT NULL,
    focus       TEXT NOT NULL DEFAULT '',
    status      TEXT NOT NULL,
    phase       TEXT NOT NULL DEFAULT 'recon',
    chat_id     INTEGER,
    model       TEXT NOT NULL DEFAULT '',
    steps       INTEGER NOT NULL DEFAULT 0,
    max_steps   INTEGER NOT NULL,
    deadline_ms INTEGER NOT NULL,
    log         TEXT NOT NULL DEFAULT '[]',
    report      TEXT NOT NULL DEFAULT '',
    error       TEXT NOT NULL DEFAULT '',
    actor       TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    updated_ms  INTEGER NOT NULL
);
"#,
    r#"
-- Attack paths: findings and observations chained into a route to impact,
-- recorded by agents (an AI scan's, or any other) or people. `steps` is
-- JSON: [{text, finding_id?, exchange_id?}]. Messages a person sends a
-- running AI scan wait in `inbox` until its next step.
CREATE TABLE attack_paths (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER,
    title       TEXT NOT NULL,
    impact      TEXT NOT NULL,
    severity    TEXT NOT NULL,
    steps       TEXT NOT NULL,
    actor       TEXT NOT NULL,
    created_ms  INTEGER NOT NULL
);
ALTER TABLE ai_scans ADD COLUMN inbox TEXT NOT NULL DEFAULT '[]';
"#,
    r#"
-- Model usage and a cost budget per AI scan (cost in millionths of a USD,
-- 0 = no budget), and a model-written explanation and fix per finding.
ALTER TABLE ai_scans ADD COLUMN tokens_in INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_scans ADD COLUMN tokens_out INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_scans ADD COLUMN cost_micros INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ai_scans ADD COLUMN max_cost_micros INTEGER NOT NULL DEFAULT 0;
ALTER TABLE findings ADD COLUMN explanation TEXT NOT NULL DEFAULT '';
"#,
    r#"
-- Agent memory: notes one scan of a host leaves for the next (a login
-- that works, an endpoint, a dead end, a technique). Agents write them;
-- people delete them.
CREATE TABLE agent_memory (
    id          INTEGER PRIMARY KEY,
    host        TEXT NOT NULL,
    kind        TEXT NOT NULL,
    text        TEXT NOT NULL,
    actor       TEXT NOT NULL,
    created_ms  INTEGER NOT NULL
);
CREATE INDEX agent_memory_host ON agent_memory(host);
"#,
    r#"
-- Saved snapshots of the app model (operations, parameters, statuses), to
-- compare a later engagement with ("what changed since the last test").
CREATE TABLE model_snapshots (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL,
    created_ms  INTEGER NOT NULL,
    actor       TEXT NOT NULL,
    data        TEXT NOT NULL
);
"#,
    r#"
-- Finding de-duplication looks up findings by URL (see Store::findings_at_url).
CREATE INDEX findings_url ON findings(url);
"#,
    r#"
-- Full-text index that pre-filters plain-text content search (Store::text_candidates).
-- Contentless trigram index of the decoded request text, a newline, then the response
-- text; rowid = exchange id. It only narrows candidates; every candidate is verified.
CREATE VIRTUAL TABLE exchange_text USING fts5(
    text, content='', contentless_delete=1, tokenize='trigram', detail='none'
);
-- Every exchange with id >= indexed_from is indexed; older ones wait for a backfill.
CREATE TABLE text_index_state (
    id           INTEGER PRIMARY KEY CHECK (id = 1),
    indexed_from INTEGER NOT NULL
);
INSERT INTO text_index_state VALUES (1, (SELECT COALESCE(MAX(id), 0) + 1 FROM exchanges));
-- Exchanges whose indexed text may be incomplete (cut at the size cap, or written
-- without a text extractor): always returned as candidates, so they are verified.
CREATE TABLE text_index_truncated (id INTEGER PRIMARY KEY);
"#,
    r#"
-- Index writes move off the recording path: a background indexer (Store::text_index_catch_up)
-- indexes new rows in batches. Invariant: every exchange with indexed_from <= id <= indexed_through
-- is in exchange_text (or in text_index_truncated); ids above indexed_through are the unindexed
-- tail (always search candidates); ids below indexed_from are the old backlog (Store::text_index_backfill).
ALTER TABLE text_index_state ADD COLUMN indexed_through INTEGER NOT NULL DEFAULT 0;
UPDATE text_index_state SET indexed_through = (SELECT COALESCE(MAX(id), 0) FROM exchanges);
"#,
    r#"
-- The client (peer) address of each proxied exchange: the IP only, no port. NULL for rows recorded before this
-- column existed and for exchanges ProxyMind sent itself. Used to tell phones and tablets apart in history.
ALTER TABLE exchanges ADD COLUMN client_addr TEXT;
CREATE INDEX exchanges_client ON exchanges(client_addr);
"#,
    r#"
-- Traffic that rules or the intercept editor changed keeps both ends. req_hash and resp_hash stay what the target
-- saw and produced (the request as sent to the server, the response as the server sent it). Extras (blob hashes,
-- stored and compressed like those; NULL when unchanged): req_orig_hash is the request as the client sent it,
-- resp_deliv_hash the response as delivered to the client. changes is a JSON list of what changed them (NULL when
-- nothing did).
ALTER TABLE exchanges ADD COLUMN req_orig_hash BLOB REFERENCES blobs(hash);
ALTER TABLE exchanges ADD COLUMN resp_deliv_hash BLOB REFERENCES blobs(hash);
ALTER TABLE exchanges ADD COLUMN changes TEXT;
"#,
    r#"
-- Raw TCP and TLS streams the proxy relayed (roadmap 2.6): one row per connection, its chunks in order. Chunk bytes
-- are stored like bodies (zstd, deduplicated, in `blobs`; NULL when none were kept). `end_ms`, `ended` are NULL while
-- the stream is open. `truncated` says the recording cap was reached: later bytes were relayed and counted only.
CREATE TABLE streams (
    id              INTEGER PRIMARY KEY,
    start_ms        INTEGER NOT NULL,
    end_ms          INTEGER,
    host            TEXT NOT NULL,
    port            INTEGER NOT NULL,
    client_addr     TEXT,
    tls             INTEGER NOT NULL,
    sni             TEXT,
    alpn            TEXT,
    source          TEXT NOT NULL,
    actor_id        TEXT NOT NULL,
    bytes_to_server INTEGER NOT NULL DEFAULT 0,
    bytes_to_client INTEGER NOT NULL DEFAULT 0,
    chunk_count     INTEGER NOT NULL DEFAULT 0,
    truncated       INTEGER NOT NULL DEFAULT 0,
    ended           TEXT,
    error           TEXT,
    replay_of       INTEGER REFERENCES streams(id)
);
CREATE INDEX streams_host ON streams(host);
CREATE INDEX streams_start ON streams(start_ms);
CREATE INDEX streams_client ON streams(client_addr);
CREATE TABLE stream_chunks (
    id         INTEGER PRIMARY KEY,
    stream_id  INTEGER NOT NULL REFERENCES streams(id),
    ts_ms      INTEGER NOT NULL,
    to_server  INTEGER NOT NULL,
    len        INTEGER NOT NULL,
    stored_len INTEGER NOT NULL,
    data_hash  BLOB REFERENCES blobs(hash)
);
CREATE INDEX stream_chunks_stream ON stream_chunks(stream_id, id);
"#,
    r#"
-- Workflow runs (roadmap 2.2): one row per run of a saved workflow (the definitions live in the `workflows` setting).
-- `record` is the run as JSON (steps, variables, sent exchanges, assertions, where it paused); the other columns
-- are what lists filter and sort on. Only the newest rows are kept (`Store::prune_workflow_runs`).
CREATE TABLE workflow_runs (
    id             INTEGER PRIMARY KEY AUTOINCREMENT,
    workflow_id    INTEGER NOT NULL,
    workflow_name  TEXT NOT NULL,
    actor          TEXT NOT NULL,
    trigger        TEXT NOT NULL,
    start_exchange INTEGER,
    status         TEXT NOT NULL,
    started_ms     INTEGER NOT NULL,
    duration_ms    INTEGER,
    approval_id    TEXT,
    record         TEXT NOT NULL
);
CREATE INDEX workflow_runs_by_workflow ON workflow_runs(workflow_id, id DESC);
CREATE INDEX workflow_runs_by_approval ON workflow_runs(approval_id) WHERE approval_id IS NOT NULL;
"#,
    r#"
-- Integrations (roadmap 3.5). The configuration is the `integrations` setting (no secrets in it); a finding keeps the
-- issues created for it in other systems (`issue_links`, a JSON list); every send to an integration leaves one row
-- in `integration_deliveries` (never a body, a header or a secret: `detail` is a short note or the issue key).
ALTER TABLE findings ADD COLUMN issue_links TEXT NOT NULL DEFAULT '';
CREATE TABLE integration_deliveries (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    integration TEXT NOT NULL,
    ts_ms       INTEGER NOT NULL,
    kind        TEXT NOT NULL,
    event       TEXT NOT NULL,
    finding_id  INTEGER,
    status      TEXT NOT NULL,
    http_status INTEGER,
    attempts    INTEGER NOT NULL,
    host        TEXT NOT NULL,
    detail      TEXT NOT NULL,
    actor       TEXT NOT NULL
);
CREATE INDEX integration_deliveries_by_name ON integration_deliveries(integration, id DESC);
"#,
    r#"
-- Audit record version 2 (ADR-0022 step 2): who and where, hashed into the record (see pm-policy::audit for the
-- canonical serialization). Existing rows keep version 1 and their old hash; the new columns are NULL for them.
-- `mac` is the HMAC-SHA256 of the record's hash under the server's audit key (server mode only).
ALTER TABLE audit_log ADD COLUMN version INTEGER NOT NULL DEFAULT 1;
ALTER TABLE audit_log ADD COLUMN principal_kind TEXT;
ALTER TABLE audit_log ADD COLUMN user_id TEXT;
ALTER TABLE audit_log ADD COLUMN token_id TEXT;
ALTER TABLE audit_log ADD COLUMN project_id TEXT;
ALTER TABLE audit_log ADD COLUMN session_id TEXT;
ALTER TABLE audit_log ADD COLUMN client_addr TEXT;
ALTER TABLE audit_log ADD COLUMN mac BLOB;
-- Signed checkpoints of the audit chain (head hash, count, time; Ed25519). `body` is the checkpoint's JSON as
-- exported. Append-only like the log, but a copy kept outside the file is what survives someone who can write it.
CREATE TABLE audit_checkpoints (
    seq   INTEGER PRIMARY KEY,
    ts_ms INTEGER NOT NULL,
    body  TEXT NOT NULL
);
CREATE TRIGGER audit_checkpoints_no_update BEFORE UPDATE ON audit_checkpoints
BEGIN SELECT RAISE(ABORT, 'audit_checkpoints is append-only'); END;
CREATE TRIGGER audit_checkpoints_no_delete BEFORE DELETE ON audit_checkpoints
BEGIN SELECT RAISE(ABORT, 'audit_checkpoints is append-only'); END;
"#,
    r#"
-- Who asked (ADR-0022 step 6): the account behind the request and the token it came with, and the role it acted with.
-- NULL for approvals made in single-user mode and before this migration. Decisions on a project server follow them:
-- a tester decides only what their own tokens asked, and `approvals.require_other_person` compares them.
ALTER TABLE approvals ADD COLUMN requested_user TEXT;
ALTER TABLE approvals ADD COLUMN requested_token TEXT;
ALTER TABLE approvals ADD COLUMN requested_role TEXT;
"#,
    r#"
-- The hosts an identity's credentials may be sent to (threat model F-18): a JSON array of host names and IP
-- addresses, each covering itself and its subdomains. NULL for identities saved before this migration: the service
-- fills them in once when the project opens (from the capture exchange in the audit log, the health check and the
-- login recipe) and an identity with no known host then applies nowhere until a person adds one.
ALTER TABLE identities ADD COLUMN hosts TEXT;
"#,
    r#"
-- Imported audit segments (ADR-0023 step 6, F-24). A project file that came from elsewhere is rebuilt, never adopted
-- (`pm_store::import`). Its audit chain cannot join this file's own chain (the records are keyed, if at all, with
-- another server's key), so it is kept whole beside it as a read-only segment, in the form it was received: the
-- records, the signed checkpoints it carried, and one row per segment saying where it came from and its head. The
-- file's own chain starts with a keyed `project_imported` record that names each segment's head and count, so the
-- segment is vouched for by a record only this server could write. Append-only like the log itself. A segment is
-- numbered from 1 in the order the imports happened (a file imported twice carries its earlier segments along).
CREATE TABLE IF NOT EXISTS imported_audit_segments (
    segment             INTEGER PRIMARY KEY,
    original_project_id TEXT,
    imported_ms         INTEGER NOT NULL,
    source_sha256       TEXT NOT NULL,
    records             INTEGER NOT NULL,
    head                TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS imported_audit (
    segment        INTEGER NOT NULL,
    seq            INTEGER NOT NULL,
    ts_ms          INTEGER NOT NULL,
    actor          TEXT NOT NULL,
    action         TEXT NOT NULL,
    detail         TEXT NOT NULL,
    decision       TEXT NOT NULL,
    prev_hash      BLOB NOT NULL,
    hash           BLOB NOT NULL,
    version        INTEGER NOT NULL,
    principal_kind TEXT,
    user_id        TEXT,
    token_id       TEXT,
    project_id     TEXT,
    session_id     TEXT,
    client_addr    TEXT,
    mac            BLOB,
    PRIMARY KEY (segment, seq)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS imported_audit_checkpoints (
    segment INTEGER NOT NULL,
    seq     INTEGER NOT NULL,
    ts_ms   INTEGER NOT NULL,
    body    TEXT NOT NULL,
    PRIMARY KEY (segment, seq)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS imported_audit_segments_no_update BEFORE UPDATE ON imported_audit_segments
BEGIN SELECT RAISE(ABORT, 'imported audit segments are append-only'); END;
CREATE TRIGGER IF NOT EXISTS imported_audit_segments_no_delete BEFORE DELETE ON imported_audit_segments
BEGIN SELECT RAISE(ABORT, 'imported audit segments are append-only'); END;
CREATE TRIGGER IF NOT EXISTS imported_audit_no_update BEFORE UPDATE ON imported_audit
BEGIN SELECT RAISE(ABORT, 'imported audit segments are append-only'); END;
CREATE TRIGGER IF NOT EXISTS imported_audit_no_delete BEFORE DELETE ON imported_audit
BEGIN SELECT RAISE(ABORT, 'imported audit segments are append-only'); END;
CREATE TRIGGER IF NOT EXISTS imported_audit_checkpoints_no_update BEFORE UPDATE ON imported_audit_checkpoints
BEGIN SELECT RAISE(ABORT, 'imported audit segments are append-only'); END;
CREATE TRIGGER IF NOT EXISTS imported_audit_checkpoints_no_delete BEFORE DELETE ON imported_audit_checkpoints
BEGIN SELECT RAISE(ABORT, 'imported audit segments are append-only'); END;
"#,
    r#"
-- Capture upload (ADR-0023 step 7, F-27). A tester's machine replicates its local project to this one; this is what
-- the server remembers about each uploader so that a retry after a cut connection inserts nothing twice.
-- `capture_origins` maps one record of one uploader (the capture token's actor, the local project's `instance` id, the
-- kind of record and its id in the local project) to the row it became here, or to NULL when it was dropped (out of
-- scope): a record is handled once, whatever the outcome. `capture_marks` is the per-uploader high-water mark of
-- handled ids per kind (what `GET /capture/cursor` answers) with the counters of what happened to the records.
CREATE TABLE IF NOT EXISTS capture_origins (
    actor    TEXT NOT NULL,
    instance TEXT NOT NULL,
    kind     TEXT NOT NULL CHECK (kind IN ('exchange', 'ws_message', 'stream')),
    local_id INTEGER NOT NULL,
    row_id   INTEGER,
    PRIMARY KEY (actor, instance, kind, local_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS capture_marks (
    actor      TEXT NOT NULL,
    instance   TEXT NOT NULL,
    kind       TEXT NOT NULL CHECK (kind IN ('exchange', 'ws_message', 'stream')),
    high       INTEGER NOT NULL DEFAULT 0,
    stored     INTEGER NOT NULL DEFAULT 0,
    duplicates INTEGER NOT NULL DEFAULT 0,
    dropped    INTEGER NOT NULL DEFAULT 0,
    rejected   INTEGER NOT NULL DEFAULT 0,
    corrected  INTEGER NOT NULL DEFAULT 0,
    first_at   INTEGER NOT NULL,
    last_at    INTEGER NOT NULL,
    last_addr  TEXT,
    PRIMARY KEY (actor, instance, kind)
) WITHOUT ROWID;
"#,
    r#"
-- Comments on exchanges, findings and scanner leads (ADR-0025 step 1). `comments` is the current head of each comment;
-- `comment_revisions` is every text it ever had, append-only: an UPDATE may only blank the text (an owner's purge, for
-- the day a real secret was posted) and a DELETE is refused. A deleted comment keeps its row as a tombstone
-- (`deleted_ms`, `deleted_by`, empty `body`). `target_kind` is `exchange` or `finding` (`target_id`) or `issue` (a
-- scanner lead named by `issue_key`, `target_id` 0). `author_user` is the account (NULL in single-user mode and for an
-- imported comment); `author_name` is the handle or the token's name. `mentions` is a JSON list of user ids.
CREATE TABLE IF NOT EXISTS comments (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    target_kind TEXT NOT NULL CHECK (target_kind IN ('exchange', 'finding', 'issue')),
    target_id   INTEGER NOT NULL DEFAULT 0,
    issue_key   TEXT NOT NULL DEFAULT '',
    author_user TEXT,
    author_name TEXT NOT NULL,
    author_kind TEXT NOT NULL CHECK (author_kind IN ('human', 'agent')),
    author_role TEXT NOT NULL CHECK (author_role IN ('owner', 'tester', 'viewer')),
    audience    TEXT NOT NULL CHECK (audience IN ('working', 'all')),
    body        TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) <= 8192),
    mentions    TEXT NOT NULL DEFAULT '[]',
    revision    INTEGER NOT NULL DEFAULT 1 CHECK (revision >= 1),
    created_ms  INTEGER NOT NULL,
    edited_ms   INTEGER,
    deleted_ms  INTEGER,
    deleted_by  TEXT,
    CHECK ((target_kind = 'issue') = (issue_key <> ''))
);
CREATE INDEX IF NOT EXISTS comments_target ON comments(target_kind, target_id, issue_key);
CREATE TABLE IF NOT EXISTS comment_revisions (
    comment_id INTEGER NOT NULL REFERENCES comments(id),
    revision   INTEGER NOT NULL CHECK (revision >= 1),
    body       TEXT NOT NULL CHECK (length(CAST(body AS BLOB)) <= 8192),
    audience   TEXT NOT NULL CHECK (audience IN ('working', 'all')),
    actor      TEXT NOT NULL,
    ts_ms      INTEGER NOT NULL,
    PRIMARY KEY (comment_id, revision)
) WITHOUT ROWID;
CREATE TRIGGER IF NOT EXISTS comment_revisions_no_update BEFORE UPDATE ON comment_revisions
WHEN NEW.comment_id IS NOT OLD.comment_id OR NEW.revision IS NOT OLD.revision OR NEW.audience IS NOT OLD.audience
  OR NEW.actor IS NOT OLD.actor OR NEW.ts_ms IS NOT OLD.ts_ms OR NEW.body <> ''
BEGIN SELECT RAISE(ABORT, 'comment revisions are append-only (only a purge may blank the text)'); END;
CREATE TRIGGER IF NOT EXISTS comment_revisions_no_delete BEFORE DELETE ON comment_revisions
BEGIN SELECT RAISE(ABORT, 'comment revisions are append-only'); END;
"#,
    r#"
-- Assignment of findings and Organizer items (ADR-0025 step 2). One current row per target (`target_id` is the finding's
-- or the Organizer item's id); the history is the audit chain, not a second table. `assignee_user` is the member's
-- account id (the actor id `human:local` in single-user mode) and is NULL for an item nobody holds: one that was released
-- (the person was demoted to viewer or removed), unassigned, or imported (a file's people are never trusted, so its rows
-- come in unassigned and `open`). `assignee_name` is the handle, or for an imported row the old handle as a label.
-- `state` is independent of a finding's verdict; an unassigned row is always `open`.
CREATE TABLE IF NOT EXISTS assignments (
    target_kind   TEXT NOT NULL CHECK (target_kind IN ('finding', 'organizer')),
    target_id     INTEGER NOT NULL CHECK (target_id >= 1),
    assignee_user TEXT,
    assignee_name TEXT NOT NULL DEFAULT '',
    state         TEXT NOT NULL DEFAULT 'open' CHECK (state IN ('open', 'in_progress', 'review', 'done')),
    assigned_by   TEXT NOT NULL,
    assigned_ms   INTEGER NOT NULL,
    updated_ms    INTEGER NOT NULL,
    PRIMARY KEY (target_kind, target_id),
    CHECK (assignee_user IS NOT NULL OR state = 'open')
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS assignments_assignee ON assignments(assignee_user, state);
"#,
];

/// Most bytes of one message's text that go into the full-text index.
const INDEX_TEXT_CAP: usize = 256 * 1024;
/// Most distinct trigrams in one index query (FTS5 limits expression depth).
const MAX_QUERY_TRIGRAMS: usize = 100;
/// More candidates than this and the index isn't worth using.
const MAX_CANDIDATES: usize = 200_000;
/// A larger unindexed tail than this means the indexer isn't keeping up (or isn't running):
/// a full scan is the honest fallback.
const MAX_TAIL: usize = 50_000;

/// Text of a raw message by default: the bytes as recorded.
fn raw_text(raw: &[u8]) -> Vec<u8> {
    raw.to_vec()
}

/// A stored row of one of the JSON-ish engagement tables (hypotheses,
/// proofs, findings, OAST interactions): column name → value.
pub type Row = serde_json::Map<String, serde_json::Value>;

/// A stored crawl-and-audit task; `data` is the service's JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanTaskRow {
    pub id: String,
    pub actor: String,
    pub status: String,
    pub data: String,
    pub created_ms: i64,
    pub updated_ms: i64,
}

/// A stored scan schedule; `data` is the service's JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScheduleRow {
    pub id: i64,
    pub created_by: String,
    pub data: String,
    pub enabled: bool,
    pub next_run_ms: i64,
}

/// A stored test identity. `data` holds credentials: never show it to agents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdentityRow {
    pub name: String,
    pub role: String,
    pub data: String,
    pub created_by: String,
    pub status: String,
    pub updated_ms: i64,
    /// The hosts the credentials may be sent to (host names and IP addresses; each also covers its subdomains).
    /// `None` only for a row saved before the column existed and not yet filled in (`pm-service` does that once
    /// when a project opens); that reads as no host.
    pub hosts: Option<Vec<String>>,
}

/// One authorization-check result.
#[derive(Debug, Clone, PartialEq, Serialize, schemars::JsonSchema)]
pub struct AuthzRow {
    pub id: i64,
    pub exchange_id: i64,
    pub method: String,
    pub url: String,
    pub identity: String,
    pub verdict: String,
    pub status: Option<u16>,
    pub similarity: Option<f64>,
    pub evidence_id: Option<i64>,
    pub summary: String,
    pub checked_by: String,
    pub checked_ms: i64,
}

/// An action waiting for, or decided by, a human.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, schemars::JsonSchema)]
pub struct ApprovalRow {
    pub id: String,
    pub created_ms: i64,
    pub actor: String,
    pub action: String,
    pub tier: String,
    /// URL the action targets, if any.
    pub target: Option<String>,
    pub summary: String,
    /// The exact parameters (JSON text) the approval covers.
    pub params: String,
    pub params_hash: String,
    pub status: String,
    pub decided_by: Option<String>,
    pub decided_ms: Option<i64>,
    /// The account (`u_...`) behind the request that asked: the person, or the owner of the token. `None` in
    /// single-user mode.
    #[serde(default)]
    pub requested_user: Option<String>,
    /// The token (`t_...`) the request came with, if it came with one.
    #[serde(default)]
    pub requested_token: Option<String>,
    /// The role the requester acted with (`owner`, `tester`, `viewer`), when known.
    #[serde(default)]
    pub requested_role: Option<String>,
}

/// One audit log entry. Hashing and verification live in `pm-policy`.
///
/// Version 1 records cover only the first eight fields. Version 2 adds the context fields (`principal_kind` to
/// `client_addr`), which are part of the hash, and an optional `mac` (not part of the hash) that proves the record was
/// written by someone holding the audit key. JSON of a version 1 record is unchanged (the new fields are left out).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct AuditRecord {
    pub seq: i64,
    pub ts_ms: i64,
    pub actor: String,
    pub action: String,
    /// JSON text describing the action.
    pub detail: String,
    pub decision: String,
    #[serde(serialize_with = "hex_bytes", deserialize_with = "from_hex")]
    pub prev_hash: Vec<u8>,
    #[serde(serialize_with = "hex_bytes", deserialize_with = "from_hex")]
    pub hash: Vec<u8>,
    /// Record version: 1 (original) or 2 (with context). Left out of JSON when 1.
    #[serde(default = "version_one", skip_serializing_if = "is_version_one")]
    pub version: u8,
    /// How the actor was identified: `local` (single-user mode), `session` or `token`. Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub principal_kind: Option<String>,
    /// The stable account id (`u_...`) of the person; None in single-user mode. Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_id: Option<String>,
    /// The id of the token used (never the secret). Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token_id: Option<String>,
    /// The project's id (setting `project_id`). Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// The first 8 bytes (hex) of the stored hash of the session id. Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_id: Option<String>,
    /// The client's IP address, when known. Version 2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    /// HMAC-SHA256 of `hash` under the audit key (server mode). Not part of the hash.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "opt_hex_bytes",
        deserialize_with = "opt_from_hex"
    )]
    #[schemars(with = "Option<String>")]
    pub mac: Option<Vec<u8>>,
}

fn version_one() -> u8 {
    1
}

fn is_version_one(v: &u8) -> bool {
    *v == 1
}

fn opt_hex_bytes<S: serde::Serializer>(b: &Option<Vec<u8>>, s: S) -> std::result::Result<S::Ok, S::Error> {
    match b {
        Some(b) => hex_bytes(b, s),
        None => s.serialize_none(),
    }
}

fn opt_from_hex<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Option<Vec<u8>>, D::Error> {
    let s: Option<String> = serde::Deserialize::deserialize(d)?;
    s.map(|s| from_hex(serde::de::value::StrDeserializer::<D::Error>::new(&s))).transpose()
}

fn hex_bytes<S: serde::Serializer>(b: &[u8], s: S) -> std::result::Result<S::Ok, S::Error> {
    s.serialize_str(&b.iter().map(|x| format!("{x:02x}")).collect::<String>())
}

fn from_hex<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Vec<u8>, D::Error> {
    let s: String = serde::Deserialize::deserialize(d)?;
    if !s.len().is_multiple_of(2) {
        return Err(serde::de::Error::custom("odd hex length"));
    }
    (0..s.len())
        .step_by(2)
        .map(|i| {
            s.get(i..i + 2)
                .and_then(|h| u8::from_str_radix(h, 16).ok())
                .ok_or_else(|| serde::de::Error::custom("bad hex"))
        })
        .collect()
}

/// One change made to an exchange's traffic in flight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize, schemars::JsonSchema)]
pub struct Change {
    /// Which message changed: `request` or `response`.
    pub phase: String,
    /// What changed it: `rule` (match and replace), `intercept` (edited in the intercept queue) or `hook` (a plugin
    /// hook; the name is `<plugin>/<kind>`). A hook entry whose note starts with `bypassed:` or `failed:` is a note
    /// only: the hook did not change the message.
    pub by: String,
    /// The rule (its comment, or its part and match) or a label for the editor.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// A finished (or failed) request/response pair to record.
#[derive(Debug, Clone, Default)]
pub struct NewExchange {
    pub ts_ms: i64,
    pub duration_ms: Option<i64>,
    pub source: String,
    pub actor_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    pub error: Option<String>,
    /// Identity whose credentials were used (None = as recorded / as given).
    pub identity: Option<String>,
    /// Hypothesis this exchange was sent to test.
    pub hypothesis_id: Option<i64>,
    /// The IP address (no port) of the client that sent it through the proxy; None for exchanges ProxyMind sent
    /// itself.
    pub client_addr: Option<String>,
    /// The request as the client sent it, when a rule or the intercept editor changed it (`request` is then what
    /// was sent to the server).
    pub request_original: Option<Vec<u8>>,
    /// The response as delivered to the client, when a rule or the intercept editor changed it (`response` stays
    /// what the server sent).
    pub response_delivered: Option<Vec<u8>>,
    /// What changed the traffic; empty when nothing did.
    pub changes: Vec<Change>,
}

/// A WebSocket message to record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewWsMessage {
    pub exchange_id: i64,
    pub ts_ms: i64,
    /// Sent by the client (browser) rather than the server.
    pub from_client: bool,
    pub opcode: u8,
    /// Full length (decompressed, when it could be inflated).
    pub len: u64,
    /// The payload, possibly cut short (see `truncated`).
    pub payload: Vec<u8>,
    pub truncated: bool,
    /// Still compressed: permessage-deflate data that couldn't be inflated.
    pub compressed: bool,
}

/// Which exchange a WebSocket message of an [`Store::insert_batch`] belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WsTarget {
    /// An exchange stored earlier, by row id.
    Exchange(i64),
    /// The exchange at this index of the same batch.
    InBatch(usize),
}

/// A stored WebSocket message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WsMessageRow {
    pub id: i64,
    pub exchange_id: i64,
    pub ts_ms: i64,
    pub from_client: bool,
    pub opcode: u8,
    pub len: u64,
    #[serde(skip)]
    pub payload: Vec<u8>,
    pub truncated: bool,
    pub compressed: bool,
}

/// One row of history, without the raw bytes.
#[derive(Debug, Clone, Serialize, schemars::JsonSchema)]
pub struct ExchangeSummary {
    pub id: i64,
    pub ts_ms: i64,
    pub duration_ms: Option<i64>,
    pub source: String,
    pub actor_id: String,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
    pub req_len: i64,
    pub resp_len: Option<i64>,
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub identity: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hypothesis_id: Option<i64>,
    /// Row colour set by a person: red, orange, yellow, green, blue, purple, gray.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub highlight: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub comment: Option<String>,
    /// The IP address of the device that sent it through the proxy (no port); absent for exchanges recorded before
    /// this was tracked and for ones ProxyMind sent itself.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub client_addr: Option<String>,
    /// Rules, the intercept editor or a hook changed the request or response (the client's side is kept beside the
    /// recorded one); see [`Exchange::changes`]. Absent when not. A hook that was bypassed or failed leaves a note in
    /// `changes` but doesn't make the row modified.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub modified: bool,
}

/// A client address seen in history (see [`Store::client_summary`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientSeen {
    pub addr: String,
    pub exchanges: i64,
    pub last_seen_ms: i64,
}

/// The columns the site map needs.
#[derive(Debug, Clone)]
pub struct SiteRow {
    pub id: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
}

/// Row colours for [`Store::annotate`].
pub const HIGHLIGHTS: &[&str] = &["red", "orange", "yellow", "green", "blue", "purple", "gray"];

/// A WebSocket message with its connection's target, for the history across connections.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct WsHistoryRow {
    #[serde(flatten)]
    pub message: WsMessageRow,
    pub host: String,
    pub path: String,
}

/// A full exchange including the raw bytes.
#[derive(Debug, Clone)]
pub struct Exchange {
    pub summary: ExchangeSummary,
    pub request: Vec<u8>,
    pub response: Option<Vec<u8>>,
    /// The request as the client sent it, when it was changed before it went to the server.
    pub request_original: Option<Vec<u8>>,
    /// The response as delivered to the client, when it was changed (`response` is the server's).
    pub response_delivered: Option<Vec<u8>>,
    pub changes: Vec<Change>,
}

/// Filters for searching history. All set fields must match.
#[derive(Debug, Clone, Default, serde::Deserialize, Serialize, schemars::JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct HistoryFilter {
    /// Host contains this text (case-insensitive).
    pub host: Option<String>,
    /// Path (including query) contains this text (case-insensitive).
    pub path: Option<String>,
    /// HTTP method (case-insensitive), e.g. GET.
    pub method: Option<String>,
    /// Exact response status, e.g. 404.
    pub status: Option<u16>,
    /// Where the exchange came from: proxy (browser traffic) or replay (sent via ProxyMind).
    pub source: Option<String>,
    /// Who sent it, e.g. human:local or agent:claude.
    pub actor: Option<String>,
    /// Exchanges sent while testing this hypothesis (its id).
    pub hypothesis_id: Option<i64>,
    /// Exchanges sent with this identity's credentials (the exact identity name).
    pub identity: Option<String>,
    /// Exchanges that came from this client: an IP address, or a device name set on the Proxy setup page.
    pub client: Option<String>,
    /// Only exchanges with an id greater than this (newer ones; for paging forward).
    pub after_id: Option<i64>,
    /// Only exchanges with an id less than this (older ones). For paging back, pass `next_before_id` from the
    /// previous result.
    pub before_id: Option<i64>,
    /// Maximum rows (default 50, max 500).
    #[schemars(range(min = 1, max = 500))]
    pub limit: Option<usize>,
    /// Only these status classes, as digits: "2,3" for 2xx and 3xx, "4,5" for errors, "0" for exchanges with no
    /// response. Combine with `status` and `q` as usual (all must match).
    pub status_class: Option<String>,
    /// File extensions to hide, comma-separated, e.g. "png,jpg,css,js". Matched against the path before any
    /// query; a leading dot is allowed and case is ignored.
    pub hide_ext: Option<String>,
    /// With true: only exchanges that have a highlight or a comment (false is the same as leaving it out).
    pub annotated: Option<bool>,
    /// With true: only targets in scope (the rules of engagement); applied by the service.
    pub in_scope: Option<bool>,
    /// Free text: the host, the path (with query) or the comment contains it (case-insensitive).
    pub text: Option<String>,
    /// A history query (`pm_tools::hql`), applied by the service: field:value terms (all must match), OR, -term,
    /// parentheses; field~regex. Fields: host path url method status ext len reqlen time id source actor identity client
    /// comment highlight mime req resp any reqheader respheader param is. Numbers take >N <=N N..M, status 4xx.
    /// E.g. status:>=500 -ext:js resp~"(?i)sql" respheader:set-cookie. Text terms read messages, so a page may stop
    /// early (see `scanned` and `next_before_id` in the result).
    pub q: Option<String>,
    /// Only these exchange ids (set by the service, never by clients).
    #[serde(skip)]
    pub ids: Option<Vec<i64>>,
    /// Only exchanges from these client IPs: `client` with a device name resolved (set by the service, never by
    /// clients). Without it, `client` itself is matched as an IP address.
    #[serde(skip)]
    pub clients: Option<Vec<String>>,
}

pub struct Store {
    conn: Connection,
    /// Turns a raw message into the text that is indexed for content search.
    text_of: fn(&[u8]) -> Vec<u8>,
    /// Whether `text_of` was set; without it, new rows are marked for verification.
    extractor_set: bool,
    /// Whether `insert_exchange` writes the full-text index in its own transaction (in-memory
    /// stores) or leaves new rows to the background indexer (file stores).
    index_inline: bool,
    /// Exchanges committed since `StoreHandle::write` last drained this (None = nobody observes, nothing is kept).
    committed: Option<Vec<CommittedExchange>>,
    /// Exchange ids that got WebSocket messages since `StoreHandle::write` last drained this (None = nobody observes).
    committed_ws: Option<Vec<i64>>,
    /// Stream changes since `StoreHandle::write` last drained this (None = nobody observes).
    committed_streams: Option<Vec<CommittedStream>>,
}

/// What a commit observer is told about a stored exchange: ids and short summary fields only, never bodies.
/// `scheme`, `port` and `path` are there so a consumer can do the same scope check as the proxy; they are
/// not meant to be forwarded to clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedExchange {
    pub id: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub method: String,
    pub path: String,
    pub status: Option<u16>,
}

/// Called with the exchanges a `StoreHandle::write` committed, in commit order (see [`StoreHandle::set_on_exchanges`]).
pub type ExchangeObserver = Box<dyn Fn(&[CommittedExchange]) + Send + Sync>;

/// An exchange that received WebSocket messages in one `StoreHandle::write`. Like [`CommittedExchange`] it carries
/// ids and the scope fields only, never message payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommittedWs {
    pub exchange_id: i64,
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Called with the exchanges that got WebSocket messages in a `StoreHandle::write`, each once, in first-insert order
/// (see [`StoreHandle::set_on_ws_messages`]).
pub type WsObserver = Box<dyn Fn(&[CommittedWs]) + Send + Sync>;

/// The highlight stored in an exchange's tags (`["highlight:red"]`).
fn highlight_of(tags: &str) -> Option<String> {
    let v: Vec<String> = serde_json::from_str(tags).ok()?;
    v.iter().find_map(|t| t.strip_prefix("highlight:").map(str::to_string))
}

/// Creates a new, empty file only its owner can read (on Unix), for copies
/// of project data. Fails if the file exists.
pub fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    o.open(path)
}

/// Project files this process created, by canonical path.
static CREATED_HERE: std::sync::Mutex<Vec<std::path::PathBuf>> = std::sync::Mutex::new(Vec::new());

fn note_created(path: &Path) {
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    if let Ok(mut v) = CREATED_HERE.lock()
        && !v.contains(&p)
    {
        v.push(p);
    }
}

fn was_created_here(path: &Path) -> bool {
    let p = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    CREATED_HERE.lock().is_ok_and(|v| v.contains(&p))
}

impl Store {
    /// Rejects a sealed project (pm-vault): it must be unlocked first.
    fn reject_locked(path: &Path) -> Result<()> {
        let mut head = [0u8; 8];
        if std::fs::File::open(path).and_then(|mut f| std::io::Read::read_exact(&mut f, &mut head)).is_ok()
            && &head == b"PMLOCK1\0"
        {
            anyhow::bail!(
                "{} is a locked project; run `proxymind project unlock {}` first",
                path.display(),
                path.display()
            );
        }
        Ok(())
    }

    pub fn open(path: &Path) -> Result<Self> {
        Self::reject_locked(path)?;
        // A project holds traffic and credentials: a new one is readable by
        // its owner only (SQLite gives the -wal and -shm files the same mode).
        if !path.exists() && create_private(path).is_ok() {
            note_created(path);
        }
        let conn = Connection::open(path).with_context(|| format!("opening project {}", path.display()))?;
        Self::init(conn)
    }

    /// Whether this process made the project file (it did not exist when `open` was first called on it here).
    /// A file that arrived any other way (a download, a copy, a hand-over) is not "created here", and nothing
    /// inside a file can change that: the answer lives in this process only. Used for threat model F-2 (safe open).
    pub fn created_here(&self) -> bool {
        self.path().is_some_and(|p| was_created_here(&p))
    }

    /// Opens an existing project file for reading only (a read-pool connection, ADR-0017). It does not set the
    /// journal mode (the writer that created the file made it WAL) and does not migrate, so open the writer first.
    /// The text extractor and index mode are defaults: reads never use them.
    pub fn open_read_only(path: &Path) -> Result<Self> {
        use rusqlite::OpenFlags;
        Self::reject_locked(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .with_context(|| format!("opening project {} read-only", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.pragma_update(None, "query_only", "ON")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        Ok(Self {
            conn,
            text_of: raw_text,
            extractor_set: false,
            index_inline: false,
            committed: None,
            committed_ws: None,
            committed_streams: None,
        })
    }

    /// Opens a connection for WAL checkpoints only (ADR-0017): no migration, no pragmas that write. A PASSIVE
    /// checkpoint takes SQLite's checkpoint lock, not the write lock, so running it here never blocks inserts on
    /// the write connection and does not hold `StoreHandle`'s mutex while pages are copied and synced.
    pub fn open_checkpointer(path: &Path) -> Result<Self> {
        use rusqlite::OpenFlags;
        Self::reject_locked(path)?;
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        let conn = Connection::open_with_flags(path, flags)
            .with_context(|| format!("opening project {} for checkpoints", path.display()))?;
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        Ok(Self {
            conn,
            text_of: raw_text,
            extractor_set: false,
            index_inline: false,
            committed: None,
            committed_ws: None,
            committed_streams: None,
        })
    }

    pub fn open_in_memory() -> Result<Self> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self> {
        // The proxy, an MCP server and the CLI may use one project at once.
        conn.busy_timeout(std::time::Duration::from_secs(10))?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        let index_inline = conn.path().is_none_or(str::is_empty);
        let mut store = Self {
            conn,
            text_of: raw_text,
            extractor_set: false,
            index_inline,
            committed: None,
            committed_ws: None,
            committed_streams: None,
        };
        store.migrate()?;
        Ok(store)
    }

    /// Sets how messages become indexed text (decoding bodies needs crates above this one).
    /// Rows written before this is called are marked, so search still verifies them.
    pub fn set_text_extractor(&mut self, f: fn(&[u8]) -> Vec<u8>) {
        self.text_of = f;
        self.extractor_set = true;
    }

    /// Whether `insert_exchange` indexes in its own transaction. On for in-memory stores, off for
    /// files, where `text_index_catch_up` indexes new rows in batches (search covers the gap).
    pub fn set_index_inline(&mut self, inline: bool) {
        self.index_inline = inline;
    }

    /// The database file, if the project is one (None for in-memory).
    pub fn path(&self) -> Option<std::path::PathBuf> {
        self.conn.path().filter(|p| !p.is_empty()).map(std::path::PathBuf::from)
    }

    /// Writes an exchange's row in the full-text index: both messages' text, cut at the cap.
    fn index_exchange(
        tx: &rusqlite::Transaction<'_>,
        text_of: fn(&[u8]) -> Vec<u8>,
        extractor_set: bool,
        id: i64,
        req: &[u8],
        resp: Option<&[u8]>,
    ) -> Result<()> {
        let mut cut = false;
        let mut one = |raw: &[u8]| -> String {
            let bytes = text_of(raw);
            let s = String::from_utf8_lossy(&bytes);
            if s.len() <= INDEX_TEXT_CAP {
                return s.into_owned();
            }
            cut = true;
            let mut end = INDEX_TEXT_CAP;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            s[..end].to_string()
        };
        let mut text = one(req);
        if let Some(r) = resp {
            text.push('\n');
            text.push_str(&one(r));
        }
        tx.execute("INSERT OR REPLACE INTO exchange_text (rowid, text) VALUES (?1, ?2)", params![id, text])?;
        if cut || !extractor_set {
            tx.execute("INSERT OR IGNORE INTO text_index_truncated (id) VALUES (?1)", [id])?;
        }
        Ok(())
    }

    /// Copies the write-ahead log into the database without blocking writers or readers. `&mut self`: a checkpoint
    /// writes the database file, so it must run on the write connection, not a read-only pool connection.
    pub fn checkpoint_passive(&mut self) -> Result<()> {
        self.conn.query_row("PRAGMA wal_checkpoint(PASSIVE)", [], |_| Ok(()))?;
        Ok(())
    }

    /// Folds the whole WAL into the main file and truncates it (`wal_checkpoint(TRUNCATE)`): what a closing project
    /// does so its file is complete on its own. Waits (up to the busy timeout) for readers to finish.
    pub fn checkpoint_truncate(&mut self) -> Result<()> {
        self.conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |_| Ok(()))?;
        Ok(())
    }

    /// Turns SQLite's automatic WAL checkpoint (every 1000 pages, inside the committing statement) off or back on.
    /// Off only makes sense when something else calls [`Store::checkpoint_passive`] regularly, or the WAL grows
    /// without bound.
    pub fn set_wal_autocheckpoint(&mut self, on: bool) -> Result<()> {
        self.conn.pragma_update(None, "wal_autocheckpoint", if on { 1000 } else { 0 })?;
        Ok(())
    }

    /// True when every exchange is in the full-text index.
    pub fn text_index_complete(&self) -> Result<bool> {
        Ok(self.conn.query_row(
            "SELECT indexed_from <= COALESCE((SELECT MIN(id) FROM exchanges), indexed_from) FROM text_index_state",
            [],
            |r| r.get(0),
        )?)
    }

    /// Indexes up to `batch` older exchanges (highest id first). Returns true when
    /// the index is complete. One transaction per call.
    pub fn text_index_backfill(&mut self, batch: usize) -> Result<bool> {
        let (text_of, extractor_set) = (self.text_of, self.extractor_set);
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let from: i64 = tx.query_row("SELECT indexed_from FROM text_index_state", [], |r| r.get(0))?;
        let rows: Vec<(i64, Vec<u8>, Option<Vec<u8>>)> = {
            let mut stmt =
                tx.prepare("SELECT id, req_hash, resp_hash FROM exchanges WHERE id < ?1 ORDER BY id DESC LIMIT ?2")?;
            stmt.query_map(params![from, batch.max(1) as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let Some(lowest) = rows.last().map(|r| r.0) else {
            tx.commit()?;
            return Ok(true);
        };
        for (id, req_hash, resp_hash) in &rows {
            let blob = |hash: &[u8]| -> Result<Vec<u8>> {
                let data: Vec<u8> =
                    tx.query_row("SELECT zstd_data FROM blobs WHERE hash = ?1", [hash], |r| r.get(0))?;
                Ok(zstd::decode_all(data.as_slice())?)
            };
            let req = blob(req_hash)?;
            let resp = resp_hash.as_deref().map(blob).transpose()?;
            Self::index_exchange(&tx, text_of, extractor_set, *id, &req, resp.as_deref())?;
        }
        tx.execute("UPDATE text_index_state SET indexed_from = ?1", [lowest])?;
        tx.commit()?;
        self.text_index_complete()
    }

    /// Indexes up to `batch` exchanges recorded since the last call (the tail above
    /// `indexed_through`), oldest first, in one transaction. Returns how many. Safe to run from
    /// several processes at once: the state is re-read under the write lock.
    pub fn text_index_catch_up(&mut self, batch: usize) -> Result<usize> {
        let (text_of, extractor_set) = (self.text_of, self.extractor_set);
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let through: i64 = tx.query_row("SELECT indexed_through FROM text_index_state", [], |r| r.get(0))?;
        let rows: Vec<(i64, Vec<u8>, Option<Vec<u8>>)> = {
            let mut stmt =
                tx.prepare("SELECT id, req_hash, resp_hash FROM exchanges WHERE id > ?1 ORDER BY id LIMIT ?2")?;
            stmt.query_map(params![through, batch.max(1) as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?
                .collect::<rusqlite::Result<_>>()?
        };
        let Some(highest) = rows.last().map(|r| r.0) else {
            tx.commit()?;
            return Ok(0);
        };
        for (id, req_hash, resp_hash) in &rows {
            let blob = |hash: &[u8]| -> Result<Vec<u8>> {
                let data: Vec<u8> =
                    tx.query_row("SELECT zstd_data FROM blobs WHERE hash = ?1", [hash], |r| r.get(0))?;
                Ok(zstd::decode_all(data.as_slice())?)
            };
            let req = blob(req_hash)?;
            let resp = resp_hash.as_deref().map(blob).transpose()?;
            Self::index_exchange(&tx, text_of, extractor_set, *id, &req, resp.as_deref())?;
        }
        tx.execute("UPDATE text_index_state SET indexed_through = ?1", [highest])?;
        tx.commit()?;
        Ok(rows.len())
    }

    /// Ids of exchanges that may contain `needle` (a superset of those that do), newest
    /// first: index matches, rows whose text may be incomplete, and the unindexed tail. None
    /// when the index can't help: needle under 3 characters, old backlog not indexed, too
    /// many candidates, or a tail so long that the indexer isn't keeping up.
    pub fn text_candidates(&self, needle: &str) -> Result<Option<Vec<i64>>> {
        self.text_candidates_with(needle, MAX_TAIL)
    }

    fn text_candidates_with(&self, needle: &str, max_tail: usize) -> Result<Option<Vec<i64>>> {
        let lowered = needle.to_ascii_lowercase();
        let chars: Vec<char> = lowered.chars().collect();
        if chars.len() < 3 || lowered.contains('\0') || !self.text_index_complete()? {
            return Ok(None);
        }
        // Read before querying: rows up to `through` are in the index, and the tail is read
        // after, so a concurrent catch-up can only add candidates, never drop one.
        let through: i64 = self.conn.query_row("SELECT indexed_through FROM text_index_state", [], |r| r.get(0))?;
        let mut tail: Vec<i64> = Vec::new();
        {
            let mut stmt = self.conn.prepare("SELECT id FROM exchanges WHERE id > ?1 ORDER BY id DESC LIMIT ?2")?;
            let mut rows = stmt.query(params![through, max_tail as i64 + 1])?;
            while let Some(r) = rows.next()? {
                tail.push(r.get(0)?);
            }
        }
        if tail.len() > max_tail {
            return Ok(None);
        }
        let mut seen = std::collections::HashSet::new();
        let mut terms = Vec::new();
        for w in chars.windows(3) {
            let g: String = w.iter().collect();
            if terms.len() < MAX_QUERY_TRIGRAMS && seen.insert(g.clone()) {
                terms.push(format!("\"{}\"", g.replace('"', "\"\"")));
            }
        }
        let query = terms.join(" AND ");
        let mut stmt = self.conn.prepare(
            "SELECT rowid FROM exchange_text WHERE exchange_text MATCH ?1
             UNION SELECT id FROM text_index_truncated ORDER BY 1 DESC",
        )?;
        let mut rows = stmt.query([query])?;
        let mut ids = Vec::new();
        while let Some(r) = rows.next()? {
            if ids.len() >= MAX_CANDIDATES {
                return Ok(None);
            }
            ids.push(r.get(0)?);
        }
        if !tail.is_empty() {
            ids.extend(tail);
            ids.sort_unstable_by(|a, b| b.cmp(a));
            ids.dedup();
        }
        Ok(Some(ids))
    }

    fn migrate(&mut self) -> Result<()> {
        let version: i64 = self.conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
        let version = usize::try_from(version).unwrap_or(0);
        if version > MIGRATIONS.len() {
            anyhow::bail!("project was created by a newer ProxyMind (schema {version})");
        }
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(version) {
            let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch(sql)?;
            tx.pragma_update(None, "user_version", (i + 1) as i64)?;
            tx.commit()?;
        }
        Ok(())
    }

    fn put_blob(tx: &rusqlite::Transaction<'_>, data: &[u8]) -> Result<Vec<u8>> {
        let hash = blake3::hash(data).as_bytes().to_vec();
        let exists: Option<i64> =
            tx.query_row("SELECT 1 FROM blobs WHERE hash = ?1", [&hash], |r| r.get(0)).optional()?;
        if exists.is_none() {
            let compressed = zstd::encode_all(data, 3)?;
            tx.execute(
                "INSERT INTO blobs (hash, raw_len, zstd_data) VALUES (?1, ?2, ?3)",
                params![hash, data.len() as i64, compressed],
            )?;
        }
        Ok(hash)
    }

    fn get_blob(&self, hash: &[u8]) -> Result<Vec<u8>> {
        let data: Vec<u8> = self.conn.query_row("SELECT zstd_data FROM blobs WHERE hash = ?1", [hash], |r| r.get(0))?;
        Ok(zstd::decode_all(data.as_slice())?)
    }

    pub fn insert_exchange(&mut self, ex: &NewExchange) -> Result<i64> {
        let (text_of, extractor_set, index_inline) = (self.text_of, self.extractor_set, self.index_inline);
        // IMMEDIATE takes the write lock up front (waiting on busy_timeout). A
        // deferred one reads first and fails at once (SQLITE_BUSY_SNAPSHOT)
        // if another connection commits in between, losing the exchange.
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let id = Self::insert_exchange_in(&tx, text_of, extractor_set, index_inline, ex)?;
        tx.commit()?;
        self.note_committed(std::slice::from_ref(ex), &[id]);
        Ok(id)
    }

    /// Remembers committed rows for the `StoreHandle` observer. Called only after `COMMIT` succeeded.
    fn note_committed(&mut self, exchanges: &[NewExchange], ids: &[i64]) {
        if let Some(list) = self.committed.as_mut() {
            list.extend(exchanges.iter().zip(ids).map(|(ex, id)| CommittedExchange {
                id: *id,
                scheme: ex.scheme.clone(),
                host: ex.host.clone(),
                port: ex.port,
                method: ex.method.clone(),
                path: ex.path.clone(),
                status: ex.status,
            }));
        }
    }

    /// Inserts several exchanges in one IMMEDIATE transaction (one commit). Stores exactly what
    /// `insert_exchange` would for each, in order; the returned ids are ascending and match `exchanges`. All or
    /// nothing: on an error nothing is stored.
    pub fn insert_exchanges(&mut self, exchanges: &[NewExchange]) -> Result<Vec<i64>> {
        self.insert_batch(exchanges, &[])
    }

    /// Like [`Store::insert_exchanges`], plus WebSocket messages in the same transaction. The exchanges go in first,
    /// in order, then the messages in order; a message may point at an exchange of this batch
    /// ([`WsTarget::InBatch`]) or at one stored earlier ([`WsTarget::Exchange`]). `exchange_id` in each message is
    /// ignored (the target decides). Returns the ids of `exchanges`.
    pub fn insert_batch(&mut self, exchanges: &[NewExchange], ws: &[(WsTarget, NewWsMessage)]) -> Result<Vec<i64>> {
        let (text_of, extractor_set, index_inline) = (self.text_of, self.extractor_set, self.index_inline);
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let mut ids = Vec::with_capacity(exchanges.len());
        for ex in exchanges {
            ids.push(Self::insert_exchange_in(&tx, text_of, extractor_set, index_inline, ex)?);
        }
        let mut ws_ids = Vec::new();
        for (target, m) in ws {
            let exchange_id = match *target {
                WsTarget::Exchange(id) => id,
                WsTarget::InBatch(i) => *ids.get(i).context("WebSocket message points past the batch")?,
            };
            Self::insert_ws_in(&tx, exchange_id, m)?;
            ws_ids.push(exchange_id);
        }
        tx.commit()?;
        self.note_committed(exchanges, &ids);
        self.note_committed_ws(&ws_ids);
        Ok(ids)
    }

    fn insert_exchange_in(
        tx: &rusqlite::Transaction<'_>,
        text_of: fn(&[u8]) -> Vec<u8>,
        extractor_set: bool,
        index_inline: bool,
        ex: &NewExchange,
    ) -> Result<i64> {
        let req_hash = Self::put_blob(tx, &ex.request)?;
        let resp_hash = ex.response.as_deref().map(|r| Self::put_blob(tx, r)).transpose()?;
        let req_orig_hash = ex.request_original.as_deref().map(|r| Self::put_blob(tx, r)).transpose()?;
        let resp_deliv_hash = ex.response_delivered.as_deref().map(|r| Self::put_blob(tx, r)).transpose()?;
        let changes = if ex.changes.is_empty() { None } else { Some(serde_json::to_string(&ex.changes)?) };
        tx.execute(
            "INSERT INTO exchanges (ts_ms, duration_ms, source, actor_id, scheme, host, port, method, path,
                                    status, req_hash, resp_hash, req_len, resp_len, error, identity, hypothesis_id,
                                    client_addr, req_orig_hash, resp_deliv_hash, changes)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
            params![
                ex.ts_ms,
                ex.duration_ms,
                ex.source,
                ex.actor_id,
                ex.scheme,
                ex.host,
                ex.port,
                ex.method,
                ex.path,
                ex.status,
                req_hash,
                resp_hash,
                ex.request.len() as i64,
                ex.response.as_ref().map(|r| r.len() as i64),
                ex.error,
                ex.identity,
                ex.hypothesis_id,
                ex.client_addr,
                req_orig_hash,
                resp_deliv_hash,
                changes,
            ],
        )?;
        let id = tx.last_insert_rowid();
        if index_inline {
            Self::index_exchange(tx, text_of, extractor_set, id, &ex.request, ex.response.as_deref())?;
            // Advance the tail boundary only when no unindexed row sits below this one.
            tx.execute(
                "UPDATE text_index_state SET indexed_through = ?1 WHERE indexed_through < ?1
                 AND NOT EXISTS (SELECT 1 FROM exchanges WHERE id > indexed_through AND id < ?1)",
                [id],
            )?;
        }
        Ok(id)
    }

    const SUMMARY_COLS: &'static str = "id, ts_ms, duration_ms, source, actor_id, scheme, host, port, method, path, \
                                        status, req_len, resp_len, error, identity, hypothesis_id, tags, notes, \
                                        client_addr, (req_orig_hash IS NOT NULL OR resp_deliv_hash IS NOT NULL)";

    fn summary_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ExchangeSummary> {
        Ok(ExchangeSummary {
            id: r.get(0)?,
            ts_ms: r.get(1)?,
            duration_ms: r.get(2)?,
            source: r.get(3)?,
            actor_id: r.get(4)?,
            scheme: r.get(5)?,
            host: r.get(6)?,
            port: r.get(7)?,
            method: r.get(8)?,
            path: r.get(9)?,
            status: r.get(10)?,
            req_len: r.get(11)?,
            resp_len: r.get(12)?,
            error: r.get(13)?,
            identity: r.get(14)?,
            hypothesis_id: r.get(15)?,
            highlight: highlight_of(&r.get::<_, String>(16)?),
            comment: r.get::<_, Option<String>>(17)?.filter(|c| !c.is_empty()),
            client_addr: r.get(18)?,
            modified: r.get(19)?,
        })
    }

    /// Most recent exchanges first, optionally filtered by host substring.
    pub fn list_exchanges(&self, limit: usize, host_contains: Option<&str>) -> Result<Vec<ExchangeSummary>> {
        let sql = format!(
            "SELECT {} FROM exchanges WHERE (?1 IS NULL OR instr(host, ?1) > 0) ORDER BY id DESC LIMIT ?2",
            Self::SUMMARY_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![host_contains, limit as i64], Self::summary_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The client addresses seen in history, with how many exchanges each sent and when the last one was recorded,
    /// most recently seen first.
    pub fn client_summary(&self) -> Result<Vec<ClientSeen>> {
        let mut stmt = self.conn.prepare(
            "SELECT client_addr, count(*), max(ts_ms) FROM exchanges WHERE client_addr IS NOT NULL
             GROUP BY client_addr ORDER BY max(ts_ms) DESC, client_addr",
        )?;
        let rows =
            stmt.query_map([], |r| Ok(ClientSeen { addr: r.get(0)?, exchanges: r.get(1)?, last_seen_ms: r.get(2)? }))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Searches history, newest first.
    pub fn search_exchanges(&self, f: &HistoryFilter) -> Result<Vec<ExchangeSummary>> {
        use rusqlite::types::Value as V;
        let mut conds: Vec<String> = Vec::new();
        let mut args: Vec<V> = Vec::new();
        // `@` marks where the value goes (SQL text may contain `?` itself).
        let mut add = |cond: &str, v: V| {
            args.push(v);
            conds.push(cond.replace('@', &format!("?{}", args.len())));
        };
        let text = |s: &Option<String>| s.as_ref().filter(|x| !x.is_empty()).map(|x| V::Text(x.clone()));
        if let Some(v) = text(&f.host) {
            add("instr(lower(host), lower(@)) > 0", v);
        }
        if let Some(v) = text(&f.path) {
            add("instr(lower(path), lower(@)) > 0", v);
        }
        if let Some(v) = text(&f.method) {
            add("upper(method) = upper(@)", v);
        }
        if let Some(v) = f.status {
            add("status = @", V::Integer(i64::from(v)));
        }
        if let Some(v) = text(&f.source) {
            add("source = @", v);
        }
        if let Some(v) = text(&f.actor) {
            add("actor_id = @", v);
        }
        if let Some(v) = f.after_id {
            add("id > @", V::Integer(v));
        }
        if let Some(v) = f.before_id {
            add("id < @", V::Integer(v));
        }
        if let Some(v) = f.hypothesis_id {
            add("hypothesis_id = @", V::Integer(v));
        }
        if let Some(v) = text(&f.identity) {
            add("identity = @", v);
        }
        if let Some(list) = &f.clients {
            add("client_addr IN (SELECT value FROM json_each(@))", V::Text(serde_json::to_string(list)?));
        } else if let Some(v) = text(&f.client) {
            add("client_addr = @", v);
        }
        if let Some(v) = text(&f.text) {
            add("(instr(lower(host || ' ' || path || ' ' || coalesce(notes, '')), lower(@)) > 0)", v);
        }
        if let Some(classes) = text(&f.status_class) {
            add("instr(@, CAST(coalesce(status / 100, 0) AS TEXT)) > 0", classes);
        }
        if let Some(exts) = f.hide_ext.as_deref() {
            // The path before any query, lower-cased, must not end in .ext.
            for ext in exts.split(',').map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase()) {
                if !ext.is_empty() && ext.len() <= 10 && ext.chars().all(|c| c.is_ascii_alphanumeric()) {
                    add(
                        "lower(substr(path, 1, instr(path || '?', '?') - 1)) NOT LIKE @ ESCAPE '\\'",
                        V::Text(format!("%.{ext}")),
                    );
                }
            }
        }
        if let Some(ids) = &f.ids {
            let json = serde_json::to_string(ids)?;
            add("id IN (SELECT value FROM json_each(@))", V::Text(json));
        }
        if f.annotated == Some(true) {
            conds.push("(tags != '[]' OR coalesce(notes, '') != '')".into());
        }
        let limit = f.limit.unwrap_or(50).clamp(1, 500) as i64;
        args.push(V::Integer(limit));
        let where_ = if conds.is_empty() { "1".to_string() } else { conds.join(" AND ") };
        let sql = format!(
            "SELECT {} FROM exchanges WHERE {where_} ORDER BY id DESC LIMIT ?{}",
            Self::SUMMARY_COLS,
            args.len()
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(args), Self::summary_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Sets (or clears, with None) an exchange's highlight and comment.
    pub fn annotate(&mut self, id: i64, highlight: Option<&str>, comment: Option<&str>) -> Result<bool> {
        if let Some(h) = highlight {
            anyhow::ensure!(HIGHLIGHTS.contains(&h), "unknown highlight {h:?}; use {}", HIGHLIGHTS.join(", "));
        }
        let tags = match highlight {
            Some(h) => serde_json::json!([format!("highlight:{h}")]).to_string(),
            None => "[]".to_string(),
        };
        let comment = comment.map(str::trim).filter(|c| !c.is_empty());
        if let Some(c) = comment {
            anyhow::ensure!(c.len() <= 2000, "comment longer than 2000 characters");
        }
        let n = self
            .conn
            .execute("UPDATE exchanges SET tags = ?1, notes = ?2 WHERE id = ?3", params![tags, comment, id])?;
        Ok(n == 1)
    }

    /// WebSocket messages across all connections, newest first.
    pub fn ws_history(&self, host: Option<&str>, before_id: Option<i64>, limit: usize) -> Result<Vec<WsHistoryRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT m.id, m.exchange_id, m.ts_ms, m.from_client, m.opcode, m.len, m.payload, m.truncated, m.compressed,
                    e.host, e.path
             FROM ws_messages m JOIN exchanges e ON e.id = m.exchange_id
             WHERE (?1 IS NULL OR instr(lower(e.host), lower(?1)) > 0) AND (?2 IS NULL OR m.id < ?2)
             ORDER BY m.id DESC LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![host, before_id, limit.clamp(1, 1000) as i64], |r| {
            Ok(WsHistoryRow {
                message: WsMessageRow {
                    id: r.get(0)?,
                    exchange_id: r.get(1)?,
                    ts_ms: r.get(2)?,
                    from_client: r.get(3)?,
                    opcode: r.get(4)?,
                    len: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                    payload: r.get(6)?,
                    truncated: r.get(7)?,
                    compressed: r.get(8)?,
                },
                host: r.get(9)?,
                path: r.get(10)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// (id, scheme, host, port, method, path, status) of up to `limit` exchanges,
    /// newest first, optionally only hosts containing `host` (for the site map).
    pub fn site_rows(&self, host: Option<&str>, limit: usize) -> Result<Vec<SiteRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, scheme, host, port, method, path, status FROM exchanges
             WHERE (?1 IS NULL OR instr(lower(host), lower(?1)) > 0) ORDER BY id DESC LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![host, limit as i64], |r| {
            Ok(SiteRow {
                id: r.get(0)?,
                scheme: r.get(1)?,
                host: r.get(2)?,
                port: r.get(3)?,
                method: r.get(4)?,
                path: r.get(5)?,
                status: r.get(6)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn get_exchange(&self, id: i64) -> Result<Option<Exchange>> {
        type Hashes = (Vec<u8>, Option<Vec<u8>>, Option<Vec<u8>>, Option<Vec<u8>>, Option<String>);
        let sql = format!(
            "SELECT {}, req_hash, resp_hash, req_orig_hash, resp_deliv_hash, changes FROM exchanges WHERE id = ?1",
            Self::SUMMARY_COLS
        );
        let row = self
            .conn
            .query_row(&sql, [id], |r| {
                let hashes: Hashes = (r.get(20)?, r.get(21)?, r.get(22)?, r.get(23)?, r.get(24)?);
                Ok((Self::summary_from_row(r)?, hashes))
            })
            .optional()?;
        let Some((summary, (req_hash, resp_hash, req_orig, resp_deliv, changes))) = row else {
            return Ok(None);
        };
        Ok(Some(Exchange {
            summary,
            request: self.get_blob(&req_hash)?,
            response: resp_hash.map(|h| self.get_blob(&h)).transpose()?,
            request_original: req_orig.map(|h| self.get_blob(&h)).transpose()?,
            response_delivered: resp_deliv.map(|h| self.get_blob(&h)).transpose()?,
            changes: changes.map(|c| serde_json::from_str(&c)).transpose()?.unwrap_or_default(),
        }))
    }

    /// Appends an audit record. `rec.seq` must be one more than the last.
    pub fn append_audit(&mut self, rec: &AuditRecord) -> Result<()> {
        self.conn.execute(
            "INSERT INTO audit_log (seq, ts_ms, actor, action, detail, decision, prev_hash, hash,
                                    version, principal_kind, user_id, token_id, project_id, session_id, client_addr, mac)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
            params![
                rec.seq,
                rec.ts_ms,
                rec.actor,
                rec.action,
                rec.detail,
                rec.decision,
                rec.prev_hash,
                rec.hash,
                rec.version,
                rec.principal_kind,
                rec.user_id,
                rec.token_id,
                rec.project_id,
                rec.session_id,
                rec.client_addr,
                rec.mac
            ],
        )?;
        Ok(())
    }

    const AUDIT_COLUMNS: &'static str = "seq, ts_ms, actor, action, detail, decision, prev_hash, hash, version, \
        principal_kind, user_id, token_id, project_id, session_id, client_addr, mac";

    fn audit_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<AuditRecord> {
        Ok(AuditRecord {
            seq: r.get(0)?,
            ts_ms: r.get(1)?,
            actor: r.get(2)?,
            action: r.get(3)?,
            detail: r.get(4)?,
            decision: r.get(5)?,
            prev_hash: r.get(6)?,
            hash: r.get(7)?,
            version: r.get(8)?,
            principal_kind: r.get(9)?,
            user_id: r.get(10)?,
            token_id: r.get(11)?,
            project_id: r.get(12)?,
            session_id: r.get(13)?,
            client_addr: r.get(14)?,
            mac: r.get(15)?,
        })
    }

    pub fn last_audit(&self) -> Result<Option<AuditRecord>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {} FROM audit_log ORDER BY seq DESC LIMIT 1", Self::AUDIT_COLUMNS),
                [],
                Self::audit_from_row,
            )
            .optional()?)
    }

    /// All audit records in order. Loads everything; fine for verification
    /// of logs up to a few million entries.
    pub fn audit_records(&self) -> Result<Vec<AuditRecord>> {
        let mut stmt = self.conn.prepare(&format!("SELECT {} FROM audit_log ORDER BY seq", Self::AUDIT_COLUMNS))?;
        let rows = stmt.query_map([], Self::audit_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Stores a signed audit checkpoint (its JSON, as exported). One per sequence number; a second for the same
    /// number is ignored.
    pub fn append_audit_checkpoint(&mut self, seq: i64, ts_ms: i64, body: &str) -> Result<()> {
        self.conn.execute(
            "INSERT OR IGNORE INTO audit_checkpoints (seq, ts_ms, body) VALUES (?1, ?2, ?3)",
            params![seq, ts_ms, body],
        )?;
        Ok(())
    }

    /// Stored audit checkpoints, oldest first: `(seq, ts_ms, JSON)`.
    pub fn audit_checkpoints(&self) -> Result<Vec<(i64, i64, String)>> {
        let mut stmt = self.conn.prepare("SELECT seq, ts_ms, body FROM audit_checkpoints ORDER BY seq")?;
        let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn insert_approval(&mut self, a: &ApprovalRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO approvals (id, created_ms, actor, action, tier, target, summary, params, params_hash, status,
                                    decided_by, decided_ms, requested_user, requested_token, requested_role)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)",
            params![
                a.id,
                a.created_ms,
                a.actor,
                a.action,
                a.tier,
                a.target,
                a.summary,
                a.params,
                a.params_hash,
                a.status,
                a.decided_by,
                a.decided_ms,
                a.requested_user,
                a.requested_token,
                a.requested_role
            ],
        )?;
        Ok(())
    }

    const APPROVAL_COLS: &'static str = "id, created_ms, actor, action, tier, target, summary, params, params_hash, status, decided_by, decided_ms, \
         requested_user, requested_token, requested_role";

    fn approval_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<ApprovalRow> {
        Ok(ApprovalRow {
            id: r.get(0)?,
            created_ms: r.get(1)?,
            actor: r.get(2)?,
            action: r.get(3)?,
            tier: r.get(4)?,
            target: r.get(5)?,
            summary: r.get(6)?,
            params: r.get(7)?,
            params_hash: r.get(8)?,
            status: r.get(9)?,
            decided_by: r.get(10)?,
            decided_ms: r.get(11)?,
            requested_user: r.get(12)?,
            requested_token: r.get(13)?,
            requested_role: r.get(14)?,
        })
    }

    pub fn get_approval(&self, id: &str) -> Result<Option<ApprovalRow>> {
        let sql = format!("SELECT {} FROM approvals WHERE id = ?1", Self::APPROVAL_COLS);
        Ok(self.conn.query_row(&sql, [id], Self::approval_from_row).optional()?)
    }

    /// Approvals with this status (or all), newest first.
    pub fn list_approvals(&self, status: Option<&str>, limit: usize) -> Result<Vec<ApprovalRow>> {
        let sql = format!(
            "SELECT {} FROM approvals WHERE (?1 IS NULL OR status = ?1) ORDER BY created_ms DESC LIMIT ?2",
            Self::APPROVAL_COLS
        );
        let mut stmt = self.conn.prepare(&sql)?;
        let rows = stmt.query_map(params![status, limit as i64], Self::approval_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Moves an approval from `from` to `to` atomically. Returns false if it
    /// was not in state `from` (or, when `params_hash` is given, if the hash
    /// differs), so two processes can't both decide or use it.
    pub fn transition_approval(
        &mut self,
        id: &str,
        from: &str,
        to: &str,
        decided_by: Option<&str>,
        params_hash: Option<&str>,
        now_ms: i64,
    ) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE approvals SET status = ?3,
                    decided_by = COALESCE(?4, decided_by),
                    decided_ms = CASE WHEN ?4 IS NULL THEN decided_ms ELSE ?6 END
             WHERE id = ?1 AND status = ?2 AND (?5 IS NULL OR params_hash = ?5)",
            params![id, from, to, decided_by, params_hash, now_ms],
        )?;
        Ok(n == 1)
    }

    pub fn insert_ws_message(&mut self, m: &NewWsMessage) -> Result<i64> {
        let id = Self::insert_ws_in(&self.conn, m.exchange_id, m)?;
        self.note_committed_ws(&[m.exchange_id]);
        Ok(id)
    }

    /// Remembers which exchanges got WebSocket messages, for the `StoreHandle` observer. Only after the commit.
    fn note_committed_ws(&mut self, exchange_ids: &[i64]) {
        if let Some(list) = self.committed_ws.as_mut() {
            list.extend_from_slice(exchange_ids);
        }
    }

    /// The scope fields of an exchange, for the WebSocket observer.
    fn ws_target(&self, exchange_id: i64) -> Option<CommittedWs> {
        self.conn
            .query_row("SELECT scheme, host, port, path FROM exchanges WHERE id = ?1", [exchange_id], |r| {
                Ok(CommittedWs { exchange_id, scheme: r.get(0)?, host: r.get(1)?, port: r.get(2)?, path: r.get(3)? })
            })
            .ok()
    }

    fn insert_ws_in(conn: &Connection, exchange_id: i64, m: &NewWsMessage) -> Result<i64> {
        conn.execute(
            "INSERT INTO ws_messages (exchange_id, ts_ms, from_client, opcode, len, payload, truncated, compressed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                exchange_id,
                m.ts_ms,
                m.from_client,
                m.opcode,
                i64::try_from(m.len).unwrap_or(i64::MAX),
                m.payload,
                m.truncated,
                m.compressed
            ],
        )?;
        Ok(conn.last_insert_rowid())
    }

    /// Messages of one exchange in order, starting after `after_id`.
    pub fn ws_messages(&self, exchange_id: i64, after_id: Option<i64>, limit: usize) -> Result<Vec<WsMessageRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, exchange_id, ts_ms, from_client, opcode, len, payload, truncated, compressed
             FROM ws_messages WHERE exchange_id = ?1 AND id > ?2 ORDER BY id LIMIT ?3",
        )?;
        let rows = stmt.query_map(params![exchange_id, after_id.unwrap_or(0), limit.clamp(1, 1000) as i64], |r| {
            Ok(WsMessageRow {
                id: r.get(0)?,
                exchange_id: r.get(1)?,
                ts_ms: r.get(2)?,
                from_client: r.get(3)?,
                opcode: r.get(4)?,
                len: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                payload: r.get(6)?,
                truncated: r.get(7)?,
                compressed: r.get(8)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn ws_message_count(&self, exchange_id: i64) -> Result<i64> {
        Ok(self
            .conn
            .query_row("SELECT count(*) FROM ws_messages WHERE exchange_id = ?1", [exchange_id], |r| r.get(0))?)
    }

    pub fn create_chat(&mut self, title: &str, now_ms: i64) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO assistant_chats (title, messages, created_ms, updated_ms) VALUES (?1, '[]', ?2, ?2)",
            params![title, now_ms],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    pub fn save_chat(&mut self, id: i64, messages: &str, now_ms: i64) -> Result<()> {
        let n = self.conn.execute(
            "UPDATE assistant_chats SET messages = ?2, updated_ms = ?3 WHERE id = ?1",
            params![id, messages, now_ms],
        )?;
        anyhow::ensure!(n == 1, "no chat {id}");
        Ok(())
    }

    /// (title, messages JSON, created_ms, updated_ms)
    pub fn get_chat(&self, id: i64) -> Result<Option<(String, String, i64, i64)>> {
        Ok(self
            .conn
            .query_row("SELECT title, messages, created_ms, updated_ms FROM assistant_chats WHERE id = ?1", [id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()?)
    }

    /// Newest first: (id, title, updated_ms).
    pub fn list_chats(&self, limit: usize) -> Result<Vec<(i64, String, i64)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id, title, updated_ms FROM assistant_chats ORDER BY updated_ms DESC, id DESC LIMIT ?1")?;
        let rows = stmt.query_map([limit.clamp(1, 500) as i64], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Writes a consistent single-file copy of the project (WAL included)
    /// to `path`, which must not exist yet.
    pub fn snapshot_to(&self, path: &Path) -> Result<()> {
        let p = path.to_str().context("snapshot path is not valid UTF-8")?;
        // VACUUM INTO accepts an empty file: make it owner-only first.
        create_private(path).with_context(|| format!("creating {}", path.display()))?;
        // `VACUUM INTO` only writes the new file, so it works on a read-only connection, but `query_only`
        // (set on pool readers) refuses it: lift it for the statement and restore what it was.
        let was: bool = self.conn.query_row("PRAGMA query_only", [], |r| r.get(0))?;
        if was {
            self.conn.pragma_update(None, "query_only", "OFF")?;
        }
        let done = self.conn.execute("VACUUM INTO ?1", [p]);
        if was {
            self.conn.pragma_update(None, "query_only", "ON")?;
        }
        done?;
        Ok(())
    }

    pub fn get_setting(&self, key: &str) -> Result<Option<String>> {
        Ok(self.conn.query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0)).optional()?)
    }

    pub fn set_setting(&mut self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Stores `value` under `key` unless the key already has one, and returns what is stored. One statement, so two
    /// processes that both find the key missing end up agreeing (used for the project id).
    pub fn init_setting(&mut self, key: &str, value: &str) -> Result<String> {
        self.conn.execute("INSERT OR IGNORE INTO settings (key, value) VALUES (?1, ?2)", params![key, value])?;
        Ok(self.conn.query_row("SELECT value FROM settings WHERE key = ?1", [key], |r| r.get(0))?)
    }

    pub fn upsert_identity(&mut self, row: &IdentityRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO identities (name, role, data, created_by, status, updated_ms, hosts)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(name) DO UPDATE SET role = excluded.role, data = excluded.data,
                 status = excluded.status, updated_ms = excluded.updated_ms, hosts = excluded.hosts",
            params![
                row.name,
                row.role,
                row.data,
                row.created_by,
                row.status,
                row.updated_ms,
                row.hosts.as_ref().map(|h| serde_json::to_string(h).unwrap_or_else(|_| "[]".into()))
            ],
        )?;
        Ok(())
    }

    /// Sets an identity's hosts only when none were ever recorded (NULL); true when this call did. Used once per
    /// identity saved before the column existed, so two processes that both backfill agree.
    pub fn fill_identity_hosts(&mut self, name: &str, hosts: &[String]) -> Result<bool> {
        let json = serde_json::to_string(hosts)?;
        Ok(self
            .conn
            .execute("UPDATE identities SET hosts = ?2 WHERE name = ?1 AND hosts IS NULL", params![name, json])?
            == 1)
    }

    /// Replaces an identity's hosts and nothing else; false when there is no such identity.
    pub fn set_identity_hosts(&mut self, name: &str, hosts: &[String]) -> Result<bool> {
        let json = serde_json::to_string(hosts)?;
        Ok(self.conn.execute("UPDATE identities SET hosts = ?2 WHERE name = ?1", params![name, json])? == 1)
    }

    fn identity_from_row(r: &rusqlite::Row<'_>) -> rusqlite::Result<IdentityRow> {
        let hosts: Option<String> = r.get(6)?;
        Ok(IdentityRow {
            name: r.get(0)?,
            role: r.get(1)?,
            data: r.get(2)?,
            created_by: r.get(3)?,
            status: r.get(4)?,
            updated_ms: r.get(5)?,
            // Unreadable text counts as no host: nothing is sent anywhere on a guess.
            hosts: hosts.map(|t| serde_json::from_str(&t).unwrap_or_default()),
        })
    }

    pub fn get_identity(&self, name: &str) -> Result<Option<IdentityRow>> {
        Ok(self
            .conn
            .query_row(
                "SELECT name, role, data, created_by, status, updated_ms, hosts FROM identities WHERE name = ?1",
                [name],
                Self::identity_from_row,
            )
            .optional()?)
    }

    pub fn list_identities(&self) -> Result<Vec<IdentityRow>> {
        let mut stmt = self
            .conn
            .prepare("SELECT name, role, data, created_by, status, updated_ms, hosts FROM identities ORDER BY name")?;
        let rows = stmt.query_map([], Self::identity_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn upsert_scan_task(&mut self, r: &ScanTaskRow) -> Result<()> {
        self.conn.execute(
            "INSERT INTO scan_tasks (id, actor, status, data, created_ms, updated_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(id) DO UPDATE SET status = excluded.status, data = excluded.data,
                 updated_ms = excluded.updated_ms",
            params![r.id, r.actor, r.status, r.data, r.created_ms, r.updated_ms],
        )?;
        Ok(())
    }

    /// The newest tasks first.
    pub fn list_scan_tasks(&self, limit: usize) -> Result<Vec<ScanTaskRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, actor, status, data, created_ms, updated_ms FROM scan_tasks
             ORDER BY created_ms DESC, rowid DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map([limit as i64], |r| {
            Ok(ScanTaskRow {
                id: r.get(0)?,
                actor: r.get(1)?,
                status: r.get(2)?,
                data: r.get(3)?,
                created_ms: r.get(4)?,
                updated_ms: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Saves a schedule; id 0 inserts a new one. Returns the id.
    pub fn save_schedule(&mut self, r: &ScheduleRow) -> Result<i64> {
        if r.id == 0 {
            self.conn.execute(
                "INSERT INTO scan_schedules (created_by, data, enabled, next_run_ms) VALUES (?1, ?2, ?3, ?4)",
                params![r.created_by, r.data, r.enabled, r.next_run_ms],
            )?;
            return Ok(self.conn.last_insert_rowid());
        }
        self.conn.execute(
            "UPDATE scan_schedules SET data = ?2, enabled = ?3, next_run_ms = ?4 WHERE id = ?1",
            params![r.id, r.data, r.enabled, r.next_run_ms],
        )?;
        Ok(r.id)
    }

    /// Changes the name a schedule is attributed to (`save_schedule` keeps the one it was inserted with).
    pub fn set_schedule_owner(&mut self, id: i64, created_by: &str) -> Result<()> {
        self.conn.execute("UPDATE scan_schedules SET created_by = ?2 WHERE id = ?1", params![id, created_by])?;
        Ok(())
    }

    /// Moves a due schedule's next run from `due` to `next`, only if no one
    /// else did first. Two processes on one project tick the same
    /// schedules; the one whose claim succeeds starts the run.
    pub fn claim_schedule(&mut self, id: i64, due: i64, next: i64) -> Result<bool> {
        Ok(self.conn.execute(
            "UPDATE scan_schedules SET next_run_ms = ?3 WHERE id = ?1 AND next_run_ms = ?2 AND enabled",
            params![id, due, next],
        )? == 1)
    }

    pub fn list_schedules(&self) -> Result<Vec<ScheduleRow>> {
        let mut stmt =
            self.conn.prepare("SELECT id, created_by, data, enabled, next_run_ms FROM scan_schedules ORDER BY id")?;
        let rows = stmt.query_map([], |r| {
            Ok(ScheduleRow {
                id: r.get(0)?,
                created_by: r.get(1)?,
                data: r.get(2)?,
                enabled: r.get(3)?,
                next_run_ms: r.get(4)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    pub fn delete_schedule(&mut self, id: i64) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM scan_schedules WHERE id = ?1", [id])? == 1)
    }

    pub fn delete_identity(&mut self, name: &str) -> Result<bool> {
        Ok(self.conn.execute("DELETE FROM identities WHERE name = ?1", [name])? == 1)
    }

    pub fn insert_authz(&mut self, r: &AuthzRow) -> Result<i64> {
        self.conn.execute(
            "INSERT INTO authz_results (exchange_id, method, url, identity, verdict, status, similarity, evidence_id,
                                        summary, checked_by, checked_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)",
            params![
                r.exchange_id,
                r.method,
                r.url,
                r.identity,
                r.verdict,
                r.status,
                r.similarity,
                r.evidence_id,
                r.summary,
                r.checked_by,
                r.checked_ms
            ],
        )?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Latest result per (exchange, identity), optionally for one exchange.
    pub fn authz_results(&self, exchange_id: Option<i64>) -> Result<Vec<AuthzRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, exchange_id, method, url, identity, verdict, status, similarity, evidence_id, summary,
                    checked_by, checked_ms
             FROM authz_results a
             WHERE (?1 IS NULL OR exchange_id = ?1)
               AND id = (SELECT max(id) FROM authz_results b
                         WHERE b.exchange_id = a.exchange_id AND b.identity = a.identity)
             ORDER BY exchange_id, identity",
        )?;
        let rows = stmt.query_map([exchange_id], |r| {
            Ok(AuthzRow {
                id: r.get(0)?,
                exchange_id: r.get(1)?,
                method: r.get(2)?,
                url: r.get(3)?,
                identity: r.get(4)?,
                verdict: r.get(5)?,
                status: r.get(6)?,
                similarity: r.get(7)?,
                evidence_id: r.get(8)?,
                summary: r.get(9)?,
                checked_by: r.get(10)?,
                checked_ms: r.get(11)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Ids of exchanges with a response recorded after `after`, oldest first.
    pub fn exchange_ids_after(&self, after: i64, limit: usize) -> Result<Vec<i64>> {
        let mut stmt = self
            .conn
            .prepare("SELECT id FROM exchanges WHERE id > ?1 AND resp_hash IS NOT NULL ORDER BY id LIMIT ?2")?;
        let rows = stmt.query_map([after, limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The highest exchange id (0 when there are none).
    pub fn max_exchange_id(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT COALESCE(MAX(id), 0) FROM exchanges", [], |r| r.get(0))?)
    }

    /// The most recent `limit` exchanges with their bytes, oldest first.
    pub fn recent_exchanges(&self, limit: usize) -> Result<Vec<Exchange>> {
        let ids: Vec<i64> = {
            let mut stmt = self.conn.prepare("SELECT id FROM exchanges ORDER BY id DESC LIMIT ?1")?;
            let rows = stmt.query_map([limit as i64], |r| r.get(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut out = Vec::with_capacity(ids.len());
        for id in ids.into_iter().rev() {
            if let Some(ex) = self.get_exchange(id)? {
                out.push(ex);
            }
        }
        Ok(out)
    }

    // ---- engagement tables (hypotheses, proofs, findings, OAST) ----------
    //
    // These are written through a small, explicit column list per table so
    // callers can't touch other tables or columns.

    fn table_columns(table: &str) -> Option<&'static [&'static str]> {
        Some(match table {
            "hypotheses" => &[
                "operation",
                "param",
                "vuln_class",
                "rationale",
                "status",
                "actor",
                "notes",
                "created_ms",
                "updated_ms",
            ],
            "proofs" => &[
                "oracle",
                "inputs",
                "proven",
                "confidence",
                "reasons",
                "details",
                "exchange_ids",
                "finding_id",
                "actor",
                "created_ms",
            ],
            "findings" => &[
                "title",
                "vuln_class",
                "severity",
                "status",
                "url",
                "description",
                "hypothesis_id",
                "proof_id",
                "evidence",
                "actor",
                "retest",
                "duplicates",
                "created_ms",
                "updated_ms",
                "explanation",
                "issue_links",
            ],
            "oast_interactions" => &["token", "protocol", "remote", "method", "path", "raw", "ts_ms"],
            "oast_payloads" => &["token", "note", "actor", "created_ms"],
            "ai_scans" => &[
                "target",
                "focus",
                "status",
                "phase",
                "chat_id",
                "model",
                "steps",
                "max_steps",
                "deadline_ms",
                "log",
                "report",
                "error",
                "actor",
                "created_ms",
                "updated_ms",
                "inbox",
                "tokens_in",
                "tokens_out",
                "cost_micros",
                "max_cost_micros",
            ],
            "attack_paths" => &["scan_id", "title", "impact", "severity", "steps", "actor", "created_ms"],
            "agent_memory" => &["host", "kind", "text", "actor", "created_ms"],
            "model_snapshots" => &["name", "created_ms", "actor", "data"],
            "oast_probes" => &[
                "token",
                "check_name",
                "vuln_class",
                "title",
                "severity",
                "url",
                "point",
                "payload",
                "exchange_id",
                "actor",
                "deadline_ms",
                "finding_id",
                "created_ms",
            ],
            "organizer" => &["exchange_id", "status", "note", "actor", "created_ms", "updated_ms"],
            _ => return None,
        })
    }

    fn to_sql(v: &serde_json::Value) -> rusqlite::types::Value {
        use rusqlite::types::Value as V;
        match v {
            serde_json::Value::Null => V::Null,
            serde_json::Value::Bool(b) => V::Integer(i64::from(*b)),
            serde_json::Value::Number(n) => match n.as_i64() {
                Some(i) => V::Integer(i),
                None => V::Real(n.as_f64().unwrap_or(0.0)),
            },
            serde_json::Value::String(s) => V::Text(s.clone()),
            other => V::Text(other.to_string()),
        }
    }

    /// Inserts a row; unknown columns are rejected. Returns the new id.
    pub fn insert_row(&mut self, table: &str, row: &Row) -> Result<i64> {
        let cols = Self::table_columns(table).ok_or_else(|| anyhow::anyhow!("unknown table {table}"))?;
        if let Some(bad) = row.keys().find(|k| !cols.contains(&k.as_str())) {
            anyhow::bail!("unknown column {bad} for {table}");
        }
        let names: Vec<&String> = row.keys().collect();
        let sql = format!(
            "INSERT INTO {table} ({}) VALUES ({})",
            names.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", "),
            (1..=names.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ")
        );
        let values: Vec<rusqlite::types::Value> = names.iter().map(|k| Self::to_sql(&row[*k])).collect();
        self.conn.execute(&sql, rusqlite::params_from_iter(values))?;
        Ok(self.conn.last_insert_rowid())
    }

    /// Updates columns of one row by id. Returns false if there is no such row.
    pub fn update_row(&mut self, table: &str, id: i64, changes: &Row) -> Result<bool> {
        let cols = Self::table_columns(table).ok_or_else(|| anyhow::anyhow!("unknown table {table}"))?;
        if let Some(bad) = changes.keys().find(|k| !cols.contains(&k.as_str())) {
            anyhow::bail!("unknown column {bad} for {table}");
        }
        if changes.is_empty() {
            return Ok(true);
        }
        let names: Vec<&String> = changes.keys().collect();
        let sets: Vec<String> = names.iter().enumerate().map(|(i, k)| format!("{k} = ?{}", i + 2)).collect();
        let sql = format!("UPDATE {table} SET {} WHERE id = ?1", sets.join(", "));
        let mut values: Vec<rusqlite::types::Value> = vec![rusqlite::types::Value::Integer(id)];
        values.extend(names.iter().map(|k| Self::to_sql(&changes[*k])));
        Ok(self.conn.execute(&sql, rusqlite::params_from_iter(values))? == 1)
    }

    /// Rows of a table, optionally where `column = value`, newest first.
    /// How many rows a table has (matching `filter`, if given).
    pub fn count_rows(&self, table: &str, filter: Option<(&str, &serde_json::Value)>) -> Result<u64> {
        let cols = Self::table_columns(table).ok_or_else(|| anyhow::anyhow!("unknown table {table}"))?;
        let n: i64 = match filter {
            Some((col, v)) => {
                if col != "id" && !cols.contains(&col) {
                    anyhow::bail!("unknown column {col} for {table}");
                }
                self.conn.query_row(
                    &format!("SELECT COUNT(*) FROM {table} WHERE {col} = ?1"),
                    [Self::to_sql(v)],
                    |r| r.get(0),
                )?
            }
            None => self.conn.query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |r| r.get(0))?,
        };
        Ok(n.max(0) as u64)
    }

    pub fn rows(&self, table: &str, filter: Option<(&str, &serde_json::Value)>, limit: usize) -> Result<Vec<Row>> {
        let cols = Self::table_columns(table).ok_or_else(|| anyhow::anyhow!("unknown table {table}"))?;
        let all = Self::select_columns(cols);
        let (where_sql, params): (String, Vec<rusqlite::types::Value>) = match filter {
            Some((col, v)) => {
                if col != "id" && !cols.contains(&col) {
                    anyhow::bail!("unknown column {col} for {table}");
                }
                (format!("WHERE {col} = ?1"), vec![Self::to_sql(v)])
            }
            None => (String::new(), vec![]),
        };
        let sql =
            format!("SELECT {} FROM {table} {where_sql} ORDER BY id DESC LIMIT {}", all.join(", "), limit.min(10_000));
        self.query_rows(&sql, params, &all)
    }

    /// `id` plus a table's columns, in the order `query_rows` reads them.
    fn select_columns(cols: &[&'static str]) -> Vec<&'static str> {
        let mut all: Vec<&str> = vec!["id"];
        all.extend_from_slice(cols);
        all
    }

    fn query_rows(&self, sql: &str, params: Vec<rusqlite::types::Value>, all: &[&str]) -> Result<Vec<Row>> {
        let mut stmt = self.conn.prepare_cached(sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(params), |r| {
            let mut m = Row::new();
            for (i, c) in all.iter().enumerate() {
                use rusqlite::types::ValueRef;
                let v = match r.get_ref(i)? {
                    ValueRef::Null => serde_json::Value::Null,
                    ValueRef::Integer(x) => serde_json::json!(x),
                    ValueRef::Real(x) => serde_json::json!(x),
                    ValueRef::Text(t) => serde_json::Value::String(String::from_utf8_lossy(t).into_owned()),
                    ValueRef::Blob(_) => serde_json::Value::Null,
                };
                m.insert((*c).to_string(), v);
            }
            Ok(m)
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Findings whose URL, cut at the first `?` or `#`, equals `url_key` (which must not contain either),
    /// newest first. Uses the `findings_url` index: the URL is either exactly `url_key` or `url_key` followed
    /// by `?` or `#` (the ranges below cover every string starting with `url_key?` / `url_key#`).
    pub fn findings_at_url(&self, url_key: &str) -> Result<Vec<Row>> {
        let all = Self::select_columns(Self::table_columns("findings").unwrap_or(&[]));
        let sql = format!(
            "SELECT {} FROM findings WHERE url = ?1 \
             OR (url >= ?1 || '?' AND url < ?1 || '@') \
             OR (url >= ?1 || '#' AND url < ?1 || '$') \
             ORDER BY id DESC",
            all.join(", ")
        );
        self.query_rows(&sql, vec![rusqlite::types::Value::Text(url_key.to_string())], &all)
    }

    /// Deletes one row of an engagement table. Returns false if there was none.
    pub fn delete_row(&mut self, table: &str, id: i64) -> Result<bool> {
        Self::table_columns(table).ok_or_else(|| anyhow::anyhow!("unknown table {table}"))?;
        Ok(self.conn.execute(&format!("DELETE FROM {table} WHERE id = ?1"), [id])? == 1)
    }

    pub fn row(&self, table: &str, id: i64) -> Result<Option<Row>> {
        Ok(self.rows(table, Some(("id", &serde_json::json!(id))), 1)?.into_iter().next())
    }

    pub fn count_exchanges(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT count(*) FROM exchanges", [], |r| r.get(0))?)
    }

    /// The newest exchange id (0 when there is none).
    pub fn last_exchange_id(&self) -> Result<i64> {
        Ok(self.conn.query_row("SELECT COALESCE(MAX(id), 0) FROM exchanges", [], |r| r.get(0))?)
    }

    /// How many approvals have this status (all of them when `None`).
    pub fn count_approvals(&self, status: Option<&str>) -> Result<u64> {
        let n: i64 = self.conn.query_row(
            "SELECT count(*) FROM approvals WHERE (?1 IS NULL OR status = ?1)",
            params![status],
            |r| r.get(0),
        )?;
        Ok(n.max(0) as u64)
    }

    /// The sequence number of the newest audit record (0 when the log is empty).
    /// Every text and blob value of every table, joined into one string (lossy for blobs). For tests that show a
    /// secret is nowhere in a project file (the project server's passwords, session ids and tokens must never be).
    pub fn all_text(&self) -> Result<String> {
        let tables: Vec<String> = {
            let mut stmt = self.conn.prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut out = String::new();
        for t in tables {
            let mut stmt = self.conn.prepare(&format!("SELECT * FROM \"{t}\""))?;
            let n = stmt.column_count();
            let mut rows = stmt.query([])?;
            while let Some(r) = rows.next()? {
                for i in 0..n {
                    match r.get::<_, rusqlite::types::Value>(i)? {
                        rusqlite::types::Value::Text(v) => out.push_str(&v),
                        rusqlite::types::Value::Blob(v) => out.push_str(&String::from_utf8_lossy(&v)),
                        rusqlite::types::Value::Integer(v) => out.push_str(&v.to_string()),
                        _ => {}
                    }
                    out.push('\n');
                }
            }
        }
        Ok(out)
    }

    /// Rows inserted, updated or deleted through this connection since it was opened (triggers included). A test
    /// compares it before and after a read to show the read wrote nothing.
    pub fn total_changes(&self) -> u64 {
        self.conn.total_changes()
    }

    pub fn last_audit_seq(&self) -> Result<u64> {
        let n: i64 = self.conn.query_row("SELECT COALESCE(MAX(seq), 0) FROM audit_log", [], |r| r.get(0))?;
        Ok(n.max(0) as u64)
    }
}

/// Shared access to one [`Store`] (ADR-0017). A file project reads on a pool of read-only connections (`read`) and
/// writes through one mutex-guarded read-write connection (`write`); an in-memory store uses that one connection
/// for both, because a private in-memory database cannot be reopened.
///
/// A connection is held for the duration of the closure only. Do not call `read` or `write` from inside another
/// closure: it is a design error (with the pool exhausted it deadlocks), and debug builds panic with a clear
/// message instead.
pub struct StoreHandle {
    inner: parking_lot::Mutex<Store>,
    readers: Option<Pool>,
    on_exchanges: std::sync::OnceLock<ExchangeObserver>,
    on_ws_messages: std::sync::OnceLock<WsObserver>,
    on_streams: std::sync::OnceLock<StreamObserver>,
}

/// Read-only connections for one project file, opened lazily up to a cap.
struct Pool {
    path: std::path::PathBuf,
    state: parking_lot::Mutex<PoolState>,
    free: parking_lot::Condvar,
    /// Set once a failure to open a reader has been reported.
    warned: std::sync::atomic::AtomicBool,
}

struct PoolState {
    idle: Vec<Store>,
    /// Connections open or being opened (idle + borrowed).
    open: usize,
    /// How many connections may be open; lowered to `open` when opening one fails.
    cap: usize,
    /// Set by [`StoreHandle::close`]: connections are closed as they come back and none is opened again.
    closed: bool,
}

/// A borrowed reader; goes back to the pool on drop, also when the closure panics.
struct PooledReader<'a> {
    pool: &'a Pool,
    store: Option<Store>,
}

impl std::ops::Deref for PooledReader<'_> {
    type Target = Store;
    fn deref(&self) -> &Store {
        self.store.as_ref().expect("reader present until drop")
    }
}

impl Drop for PooledReader<'_> {
    fn drop(&mut self) {
        if let Some(s) = self.store.take() {
            let mut st = self.pool.state.lock();
            if st.closed {
                // A closed pool keeps nothing: this connection is dropped (closed) here.
                st.open -= 1;
                drop(st);
                drop(s);
                self.pool.free.notify_all();
            } else {
                st.idle.push(s);
                drop(st);
                self.pool.free.notify_one();
            }
        }
    }
}

impl Pool {
    fn new(path: std::path::PathBuf) -> Self {
        let cap = std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, 4);
        Self {
            path,
            state: parking_lot::Mutex::new(PoolState { idle: Vec::new(), open: 0, cap, closed: false }),
            free: parking_lot::Condvar::new(),
            warned: std::sync::atomic::AtomicBool::new(false),
        }
    }

    /// Closes every idle reader now and each borrowed one as it comes back; later `acquire` calls return None, so
    /// reads go to the write connection.
    fn close(&self) {
        let idle = {
            let mut st = self.state.lock();
            st.closed = true;
            st.cap = 0;
            let idle = std::mem::take(&mut st.idle);
            st.open -= idle.len();
            idle
        };
        drop(idle);
        self.free.notify_all();
    }

    /// Borrows a reader, opening one if the pool is below its cap and waiting if all are busy. None when no reader
    /// can be opened at all (the caller then uses the write connection).
    fn acquire(&self) -> Option<PooledReader<'_>> {
        let mut st = self.state.lock();
        loop {
            if st.closed && st.open == 0 {
                return None;
            }
            if let Some(s) = st.idle.pop() {
                return Some(PooledReader { pool: self, store: Some(s) });
            }
            if st.open < st.cap {
                st.open += 1;
                drop(st);
                return match Store::open_read_only(&self.path) {
                    Ok(s) => Some(PooledReader { pool: self, store: Some(s) }),
                    Err(e) => {
                        if !self.warned.swap(true, std::sync::atomic::Ordering::Relaxed) {
                            eprintln!(
                                "pm-store: cannot open a read connection ({e:#}); reading on the write connection"
                            );
                        }
                        let mut st = self.state.lock();
                        st.open -= 1;
                        st.cap = st.open;
                        drop(st);
                        self.free.notify_all();
                        // If other readers exist, borrow one of them; otherwise the pool is unusable.
                        self.acquire()
                    }
                };
            }
            if st.open == 0 {
                return None;
            }
            self.free.wait(&mut st);
        }
    }
}

#[cfg(debug_assertions)]
thread_local! {
    static IN_STORE_CLOSURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Debug-only re-entrancy guard: set on entry, cleared on drop (also when the closure panics).
struct Reentrancy;

impl Reentrancy {
    #[cfg(debug_assertions)]
    fn enter() -> Self {
        IN_STORE_CLOSURE.with(|c| {
            assert!(
                !c.replace(true),
                "StoreHandle::read/write called from inside another read/write closure on the same thread \
                 (a design error: it can deadlock); finish the first call before starting the next"
            );
        });
        Reentrancy
    }

    #[cfg(not(debug_assertions))]
    fn enter() -> Self {
        Reentrancy
    }
}

#[cfg(debug_assertions)]
impl Drop for Reentrancy {
    fn drop(&mut self) {
        IN_STORE_CLOSURE.with(|c| c.set(false));
    }
}

impl StoreHandle {
    /// Wraps `store`. A file project gets a read pool (opened lazily); an in-memory one stays on one connection.
    pub fn new(store: Store) -> Self {
        let readers = store.path().map(|p| Pool::new(std::path::absolute(&p).unwrap_or(p)));
        Self {
            inner: parking_lot::Mutex::new(store),
            readers,
            on_exchanges: std::sync::OnceLock::new(),
            on_ws_messages: std::sync::OnceLock::new(),
            on_streams: std::sync::OnceLock::new(),
        }
    }

    /// Closes the read pool's connections (idle ones now, borrowed ones as they come back) and, on a file project,
    /// folds the WAL into the main file and truncates it (best effort: a reader elsewhere can make that step
    /// partial). The handle stays usable: reads then go to the write connection, which closes when the handle is
    /// dropped. Calling it again does nothing new.
    pub fn close(&self) {
        if let Some(pool) = &self.readers {
            pool.close();
            // Best effort: a failure leaves the WAL for SQLite to fold in when the last connection closes.
            let _ = self.write(|s| s.checkpoint_truncate());
        }
    }

    /// How many read connections are open (idle or borrowed); 0 for an in-memory store. For tests and diagnostics.
    pub fn open_readers(&self) -> usize {
        self.readers.as_ref().map_or(0, |p| p.state.lock().open)
    }

    /// Run `f` with shared access to the store. Use this for a call that only needs `&Store` methods. On a file
    /// project `f` runs on a read-only connection and sees the data committed when the call starts (each call is
    /// its own snapshot); it cannot write, and it does not see changes made while it runs.
    pub fn read<T>(&self, f: impl FnOnce(&Store) -> T) -> T {
        let _reentrancy = Reentrancy::enter();
        if let Some(reader) = self.readers.as_ref().and_then(Pool::acquire) {
            return f(&reader);
        }
        let guard = self.inner.lock();
        f(&guard)
    }

    /// Run `f` with exclusive access to the store. Use this for anything that needs a `&mut Store` method
    /// (inserts, updates, settings, audit appends) and for a read-then-write sequence that must be atomic.
    pub fn write<T>(&self, f: impl FnOnce(&mut Store) -> T) -> T {
        let _reentrancy = Reentrancy::enter();
        let mut guard = self.inner.lock();
        let out = f(&mut guard);
        if let Some(observer) = self.on_exchanges.get() {
            let batch = guard.committed.as_mut().map(std::mem::take).unwrap_or_default();
            if !batch.is_empty() {
                // Deliberately still under the write lock: observers then see batches in commit order, which is
                // what gives the event bus a `seq` that matches commit order (ADR-0018). The rows are committed
                // already, so a subscriber that reacts can read them. The observer must not block or call back
                // into this handle (the debug re-entrancy guard panics if it tries).
                observer(&batch);
            }
        }
        if let Some(observer) = self.on_ws_messages.get() {
            let mut ids = guard.committed_ws.as_mut().map(std::mem::take).unwrap_or_default();
            // One report per exchange per write, however many messages it got (a burst on one socket).
            let mut seen = std::collections::HashSet::new();
            ids.retain(|id| seen.insert(*id));
            let batch: Vec<CommittedWs> = ids.into_iter().filter_map(|id| guard.ws_target(id)).collect();
            if !batch.is_empty() {
                observer(&batch);
            }
        }
        if let Some(observer) = self.on_streams.get() {
            let mut seen = std::collections::HashSet::new();
            let batch: Vec<CommittedStream> = guard
                .committed_streams
                .as_mut()
                .map(std::mem::take)
                .unwrap_or_default()
                .into_iter()
                .filter(|c| seen.insert((c.id, c.what)))
                .collect();
            if !batch.is_empty() {
                observer(&batch);
            }
        }
        out
    }

    /// Installs the stream observer, once (a second call is ignored and returns false). After every `write` in which
    /// stream rows committed, `observer` gets what happened to each stream (started, chunks, ended), each once per
    /// `write`, after `COMMIT` and under the write lock (same rules as [`StoreHandle::set_on_exchanges`]).
    pub fn set_on_streams(&self, observer: StreamObserver) -> bool {
        self.inner.lock().committed_streams.get_or_insert_with(Vec::new);
        self.on_streams.set(observer).is_ok()
    }

    /// Installs the WebSocket observer, once (a second call is ignored and returns false). After every `write` in
    /// which `insert_ws_message` or `insert_batch` committed WebSocket messages, `observer` gets the exchanges they
    /// belong to, each once per `write`, after `COMMIT` and under the write lock (same rules as
    /// [`StoreHandle::set_on_exchanges`]). It covers the proxy recorder's `spawn_shared` and service inserts.
    pub fn set_on_ws_messages(&self, observer: WsObserver) -> bool {
        self.inner.lock().committed_ws.get_or_insert_with(Vec::new);
        self.on_ws_messages.set(observer).is_ok()
    }

    /// Installs the commit observer, once (a second call is ignored and returns false). After every `write` in
    /// which `insert_exchange`, `insert_exchanges` or `insert_batch` committed rows, `observer` gets those rows in
    /// commit order, one call per `write`, after `COMMIT`. Because it runs inside `write`, it covers every writer
    /// that shares this handle (service inserts and the proxy recorder's `spawn_shared`). A process with a
    /// standalone `Store` has no handle and nothing to observe. Rows from a failed insert are never reported
    /// (they were rolled back); rows committed earlier in a closure that later fails still are, since they stay.
    pub fn set_on_exchanges(&self, observer: ExchangeObserver) -> bool {
        // Enable collection first, so no row is missed once the observer is visible.
        self.inner.lock().committed.get_or_insert_with(Vec::new);
        self.on_exchanges.set(observer).is_ok()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_file_this_process_made_is_created_here() {
        let dir = std::env::temp_dir().join(format!("pm-store-created-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (made, copied) = (dir.join("made.pmproj"), dir.join("copied.pmproj"));
        let mut s = Store::open(&made).unwrap();
        s.set_setting("k", "v").unwrap();
        assert!(s.created_here());
        assert!(Store::open(&made).unwrap().created_here(), "reopening it in this process is still creating it");
        s.snapshot_to(&copied).unwrap();
        assert!(!Store::open(&copied).unwrap().created_here(), "a copy arrives from outside, whatever it contains");
        assert!(!Store::open_in_memory().unwrap().created_here());
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn noisy(n: u64) -> String {
        // Incompressible and distinct, so each value takes room of its own.
        let mut x = n.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
        (0..20_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                char::from(b'a' + ((x >> 24) % 26) as u8)
            })
            .collect()
    }

    #[test]
    fn a_storage_limit_stops_writes_but_not_reads_or_deletes() {
        let dir = std::env::temp_dir().join(format!("pm-store-quota-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = Store::open(&dir.join("q.pmproj")).unwrap();
        s.insert_exchange(&sample("/seed", b"x")).unwrap();
        for i in 0..3 {
            s.set_setting(&format!("big{i}"), &noisy(i)).unwrap();
        }
        let base = s.page_stats().unwrap().used_bytes();
        let limit = s.set_max_bytes(Some(base + 100_000)).unwrap().unwrap();
        assert!(limit >= base + 90_000 && limit <= base + 100_000, "{limit} vs {base}");
        let mut full = None;
        for i in 100..200 {
            if let Err(e) = s.set_setting(&format!("big{i}"), &noisy(i)) {
                full = Some(e);
                break;
            }
        }
        let e = full.expect("the limit stops a write");
        assert!(is_storage_full(&e), "{e:#}");
        assert!(s.page_stats().unwrap().used_bytes() <= limit);
        // Reads and deletes still work, and deleting makes room again.
        assert_eq!(s.count_exchanges().unwrap(), 1);
        assert!(s.get_setting("big0").unwrap().is_some());
        s.conn.execute("DELETE FROM settings WHERE key IN ('big0', 'big1', 'big2')", []).unwrap();
        s.set_setting("after-delete", &noisy(7)).unwrap();
        // Freezing keeps the size where it is; lifting the limit restores growth.
        s.freeze_growth().unwrap();
        let used = s.page_stats().unwrap().used_bytes();
        for i in 300..320 {
            let _ = s.set_setting(&format!("big{i}"), &noisy(i));
        }
        assert_eq!(s.page_stats().unwrap().used_bytes(), used, "frozen: no growth");
        assert_eq!(s.set_max_bytes(None).unwrap(), None);
        s.set_setting("free", &noisy(1000)).unwrap();
        assert!(s.page_stats().unwrap().used_bytes() > used);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_snapshot_of_an_open_project_is_consistent_private_and_never_overwrites() {
        let dir = std::env::temp_dir().join(format!("pm-store-snap-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("p.pmproj");
        let mut s = Store::open(&src).unwrap();
        s.insert_exchange(&sample("/a", b"x")).unwrap();
        let copy = dir.join("copy.pmproj");
        snapshot(&src, &copy).unwrap();
        assert!(snapshot(&src, &copy).is_err(), "an existing file is never overwritten");
        let c = Store::open_read_only(&copy).unwrap();
        assert_eq!(c.count_exchanges().unwrap(), 1);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&copy).unwrap().permissions().mode() & 0o077, 0);
        }
        assert!(!needs_migration(&copy).unwrap());
        assert!(!dir.join("copy.pmproj.partial").exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_setting_keeps_the_first_value() {
        let mut s = Store::open_in_memory().unwrap();
        assert_eq!(s.init_setting("id", "first").unwrap(), "first");
        assert_eq!(s.init_setting("id", "second").unwrap(), "first");
        assert_eq!(s.get_setting("id").unwrap().as_deref(), Some("first"));
    }

    #[cfg(unix)]
    #[test]
    fn new_projects_are_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("pm-store-mode-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.pmproj");
        let _ = std::fs::remove_file(&path);
        let mut s = Store::open(&path).unwrap();
        s.set_setting("x", "y").unwrap();
        for f in ["p.pmproj", "p.pmproj-wal"] {
            let mode = std::fs::metadata(dir.join(f)).unwrap().permissions().mode();
            assert_eq!(mode & 0o077, 0, "{f} is {mode:o}");
        }
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_commit_observer_sees_committed_rows_in_order_and_nothing_from_a_rollback() {
        use std::sync::{Arc, Mutex};
        let h = StoreHandle::new(Store::open_in_memory().unwrap());
        let seen: Arc<Mutex<Vec<Vec<_>>>> = Arc::default();
        let log = seen.clone();
        assert!(h.set_on_exchanges(Box::new(move |rows| {
            log.lock().unwrap().push(rows.iter().map(|r| (r.id, r.path.clone())).collect());
        })));
        assert!(!h.set_on_exchanges(Box::new(|_| {})), "installed once");
        let bad = NewWsMessage {
            exchange_id: 0,
            ts_ms: 1,
            from_client: true,
            opcode: 1,
            len: 0,
            payload: vec![],
            truncated: false,
            compressed: false,
        };
        assert!(h.write(|s| s.insert_batch(&[sample("/lost", b"x")], &[(WsTarget::InBatch(3), bad)])).is_err());
        h.write(|s| s.set_setting("k", "v")).unwrap();
        assert!(seen.lock().unwrap().is_empty(), "no rows committed, no call");
        let ids = h.write(|s| s.insert_exchanges(&[sample("/a", b"x"), sample("/b", b"x")])).unwrap();
        let one = h.write(|s| s.insert_exchange(&sample("/c", b"x"))).unwrap();
        assert_eq!(
            *seen.lock().unwrap(),
            [vec![(ids[0], "/a".to_string()), (ids[1], "/b".to_string())], vec![(one, "/c".to_string())]]
        );
        // Without an observer a store keeps nothing.
        let mut plain = Store::open_in_memory().unwrap();
        plain.insert_exchange(&sample("/p", b"x")).unwrap();
        assert!(plain.committed.is_none());
    }

    #[test]
    fn the_ws_observer_reports_each_exchange_once_per_write() {
        use std::sync::{Arc, Mutex};
        let h = StoreHandle::new(Store::open_in_memory().unwrap());
        let seen: Arc<Mutex<Vec<Vec<_>>>> = Arc::default();
        let log = seen.clone();
        assert!(h.set_on_ws_messages(Box::new(move |rows| {
            log.lock().unwrap().push(rows.iter().map(|r| (r.exchange_id, r.host.clone())).collect());
        })));
        assert!(!h.set_on_ws_messages(Box::new(|_| {})), "installed once");
        let m = || NewWsMessage { len: 1, payload: vec![1], ..ws_sample() };
        // A message that points past the batch rolls everything back: nothing is reported.
        assert!(h.write(|s| s.insert_batch(&[sample("/x", b"x")], &[(WsTarget::InBatch(4), m())])).is_err());
        assert!(seen.lock().unwrap().is_empty());
        // A burst on one socket (three messages) and one on another: two reports, in first-insert order.
        let ids = h.write(|s| s.insert_exchanges(&[sample("/a", b"x"), sample("/b", b"x")])).unwrap();
        assert!(seen.lock().unwrap().is_empty(), "plain exchanges are not WebSocket messages");
        let ws = [
            (WsTarget::Exchange(ids[1]), m()),
            (WsTarget::Exchange(ids[0]), m()),
            (WsTarget::Exchange(ids[1]), m()),
            (WsTarget::Exchange(ids[1]), m()),
        ];
        h.write(|s| s.insert_batch(&[], &ws)).unwrap();
        // A single message insert is its own write.
        h.write(|s| s.insert_ws_message(&NewWsMessage { exchange_id: ids[0], ..m() })).unwrap();
        let host = sample("/a", b"x").host;
        assert_eq!(*seen.lock().unwrap(), [vec![(ids[1], host.clone()), (ids[0], host.clone())], vec![(ids[0], host)]]);
    }

    #[test]
    fn client_addr_round_trips_filters_and_summarises() {
        let mut s = Store::open_in_memory().unwrap();
        let from = |path: &str, ts: i64, ip: Option<&str>| NewExchange {
            ts_ms: ts,
            client_addr: ip.map(str::to_string),
            ..sample(path, b"x")
        };
        let ids = s
            .insert_exchanges(&[
                from("/a", 10, Some("192.168.1.23")),
                from("/b", 20, Some("192.168.1.24")),
                from("/c", 30, Some("192.168.1.23")),
                from("/d", 40, None),
            ])
            .unwrap();
        let one = s.insert_exchange(&from("/e", 50, Some("fe80::1"))).unwrap();
        assert_eq!(s.get_exchange(ids[0]).unwrap().unwrap().summary.client_addr.as_deref(), Some("192.168.1.23"));
        assert_eq!(s.get_exchange(ids[3]).unwrap().unwrap().summary.client_addr, None);
        assert_eq!(s.get_exchange(one).unwrap().unwrap().summary.client_addr.as_deref(), Some("fe80::1"));
        let paths =
            |f: &HistoryFilter| -> Vec<String> { s.search_exchanges(f).unwrap().into_iter().map(|e| e.path).collect() };
        let by = |c: &str| HistoryFilter { client: Some(c.into()), ..Default::default() };
        assert_eq!(paths(&by("192.168.1.23")), ["/c", "/a"]);
        assert_eq!(paths(&by("192.168.1.2")), Vec::<String>::new(), "exact, not a prefix");
        let many = HistoryFilter {
            clients: Some(vec!["192.168.1.24".into(), "fe80::1".into()]),
            client: Some("ignored when `clients` is set".into()),
            ..Default::default()
        };
        assert_eq!(paths(&many), ["/e", "/b"]);
        let none = HistoryFilter { clients: Some(vec![]), ..Default::default() };
        assert!(paths(&none).is_empty());
        // Old rows (NULL) never show in the summary; the rest are counted, newest first.
        assert_eq!(
            s.client_summary().unwrap(),
            [
                ClientSeen { addr: "fe80::1".into(), exchanges: 1, last_seen_ms: 50 },
                ClientSeen { addr: "192.168.1.23".into(), exchanges: 2, last_seen_ms: 30 },
                ClientSeen { addr: "192.168.1.24".into(), exchanges: 1, last_seen_ms: 20 },
            ]
        );
        // The summary serialises the address only when there is one.
        let json = serde_json::to_value(s.get_exchange(ids[3]).unwrap().unwrap().summary).unwrap();
        assert!(json.get("client_addr").is_none());
        let json = serde_json::to_value(s.get_exchange(ids[0]).unwrap().unwrap().summary).unwrap();
        assert_eq!(json["client_addr"], "192.168.1.23");
    }

    /// A project made before `client_addr` existed opens, keeps its rows (with no client) and takes new ones.
    #[test]
    fn client_addr_migration_upgrades_an_existing_project() {
        let (dir, path) = temp_project("client-migration");
        let old_id = {
            let mut s = Store::open(&path).unwrap();
            s.insert_exchange(&sample("/old", b"old")).unwrap()
        };
        {
            // Put the file back as the previous release left it: no column, no index, one version lower.
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "ALTER TABLE approvals DROP COLUMN requested_user; ALTER TABLE approvals DROP COLUMN requested_token;
                 ALTER TABLE approvals DROP COLUMN requested_role;
                 DROP TABLE audit_checkpoints; ALTER TABLE audit_log DROP COLUMN version; ALTER TABLE audit_log DROP COLUMN principal_kind;
                 ALTER TABLE audit_log DROP COLUMN user_id; ALTER TABLE audit_log DROP COLUMN token_id;
                 ALTER TABLE audit_log DROP COLUMN project_id; ALTER TABLE audit_log DROP COLUMN session_id;
                 ALTER TABLE audit_log DROP COLUMN client_addr; ALTER TABLE audit_log DROP COLUMN mac;
                 ALTER TABLE exchanges DROP COLUMN req_orig_hash; ALTER TABLE exchanges DROP COLUMN resp_deliv_hash;
                 ALTER TABLE exchanges DROP COLUMN changes;
                 DROP INDEX exchanges_client; ALTER TABLE exchanges DROP COLUMN client_addr;
                 DROP TABLE stream_chunks; DROP TABLE streams; DROP TABLE workflow_runs;
                 ALTER TABLE findings DROP COLUMN issue_links; DROP TABLE integration_deliveries;
                 ALTER TABLE identities DROP COLUMN hosts;",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", (MIGRATIONS.len() - 12) as i64).unwrap();
            let has: i64 = conn
                .query_row("SELECT count(*) FROM pragma_table_info('exchanges') WHERE name = 'client_addr'", [], |r| {
                    r.get(0)
                })
                .unwrap();
            assert_eq!(has, 0);
        }
        let mut s = Store::open(&path).unwrap();
        let old = s.get_exchange(old_id).unwrap().unwrap();
        assert_eq!((old.summary.path.as_str(), old.summary.client_addr.clone()), ("/old", None));
        let new_id =
            s.insert_exchange(&NewExchange { client_addr: Some("10.0.0.7".into()), ..sample("/new", b"n") }).unwrap();
        assert_eq!(s.get_exchange(new_id).unwrap().unwrap().summary.client_addr.as_deref(), Some("10.0.0.7"));
        assert_eq!(s.client_summary().unwrap().len(), 1);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A project made before originals were kept opens, reads its rows with no originals and no changes, and stores
    /// originals and changes for new rows.
    #[test]
    fn originals_migration_upgrades_an_existing_project() {
        let (dir, path) = temp_project("originals-migration");
        let old_id = {
            let mut s = Store::open(&path).unwrap();
            s.insert_exchange(&sample("/old", b"old")).unwrap()
        };
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch(
                "ALTER TABLE approvals DROP COLUMN requested_user; ALTER TABLE approvals DROP COLUMN requested_token;
                 ALTER TABLE approvals DROP COLUMN requested_role;
                 DROP TABLE audit_checkpoints; ALTER TABLE audit_log DROP COLUMN version; ALTER TABLE audit_log DROP COLUMN principal_kind;
                 ALTER TABLE audit_log DROP COLUMN user_id; ALTER TABLE audit_log DROP COLUMN token_id;
                 ALTER TABLE audit_log DROP COLUMN project_id; ALTER TABLE audit_log DROP COLUMN session_id;
                 ALTER TABLE audit_log DROP COLUMN client_addr; ALTER TABLE audit_log DROP COLUMN mac;
                 ALTER TABLE exchanges DROP COLUMN req_orig_hash; ALTER TABLE exchanges DROP COLUMN resp_deliv_hash;
                 ALTER TABLE exchanges DROP COLUMN changes; DROP TABLE stream_chunks; DROP TABLE streams;
                 DROP TABLE workflow_runs; ALTER TABLE findings DROP COLUMN issue_links;
                 DROP TABLE integration_deliveries; ALTER TABLE identities DROP COLUMN hosts;",
            )
            .unwrap();
            conn.pragma_update(None, "user_version", (MIGRATIONS.len() - 11) as i64).unwrap();
        }
        let mut s = Store::open(&path).unwrap();
        let old = s.get_exchange(old_id).unwrap().unwrap();
        assert_eq!(old.summary.path, "/old");
        assert!(!old.summary.modified);
        assert!(old.request_original.is_none() && old.response_delivered.is_none() && old.changes.is_empty());
        let new_id = s.insert_exchange(&changed("/new")).unwrap();
        let new = s.get_exchange(new_id).unwrap().unwrap();
        assert!(new.summary.modified);
        assert_eq!(new.request_original.as_deref(), Some(&b"GET /new HTTP/1.1\r\n\r\n"[..]));
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An identity saved before it had hosts reads back with none recorded (`None`, not "every host"), keeps its
    /// credentials, and takes hosts once something sets them.
    #[test]
    fn identity_hosts_migration_upgrades_an_existing_project() {
        let (dir, path) = temp_project("identity-hosts");
        let row = |hosts| IdentityRow {
            name: "alice".into(),
            role: "user".into(),
            data: r#"{"name":"alice"}"#.into(),
            created_by: "human:x".into(),
            status: "unknown".into(),
            updated_ms: 1,
            hosts,
        };
        {
            let mut s = Store::open(&path).unwrap();
            s.upsert_identity(&row(Some(vec!["a.test".into()]))).unwrap();
            assert_eq!(s.get_identity("alice").unwrap().unwrap().hosts, Some(vec!["a.test".into()]));
        }
        {
            let conn = rusqlite::Connection::open(&path).unwrap();
            conn.execute_batch("ALTER TABLE identities DROP COLUMN hosts;").unwrap();
            conn.pragma_update(None, "user_version", (MIGRATIONS.len() - 5) as i64).unwrap();
        }
        let mut s = Store::open(&path).unwrap();
        let old = s.get_identity("alice").unwrap().unwrap();
        assert_eq!((old.data.as_str(), old.hosts.clone()), (r#"{"name":"alice"}"#, None));
        assert!(s.set_identity_hosts("alice", &["b.test".into(), "c.test".into()]).unwrap());
        assert!(!s.set_identity_hosts("nobody", &[]).unwrap());
        assert_eq!(s.list_identities().unwrap()[0].hosts, Some(vec!["b.test".into(), "c.test".into()]));
        // An upsert that does not know the hosts must not erase them silently: it writes what it is given.
        s.upsert_identity(&IdentityRow { status: "ok".into(), ..old }).unwrap();
        assert_eq!(s.get_identity("alice").unwrap().unwrap().hosts, None);
        drop(s);
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn changed(path: &str) -> NewExchange {
        NewExchange {
            request_original: Some(format!("GET {path} HTTP/1.1\r\n\r\n").into_bytes()),
            response_delivered: Some(b"HTTP/1.1 200 OK\r\n\r\npublic".to_vec()),
            changes: vec![
                Change { phase: "request".into(), by: "rule".into(), name: "add header".into(), note: None },
                Change {
                    phase: "response".into(),
                    by: "intercept".into(),
                    name: "intercept editor".into(),
                    note: Some("edited by hand".into()),
                },
            ],
            ..sample(path, b"HTTP/1.1 200 OK\r\n\r\nsecret")
        }
    }

    #[test]
    fn originals_and_changes_round_trip_through_single_and_batch_inserts() {
        let mut s = Store::open_in_memory().unwrap();
        let plain = s.insert_exchange(&sample("/plain", b"x")).unwrap();
        let ids = s.insert_exchanges(&[changed("/a"), sample("/b", b"y")]).unwrap();
        let one = s.insert_exchange(&changed("/c")).unwrap();
        for id in [ids[0], one] {
            let e = s.get_exchange(id).unwrap().unwrap();
            assert!(e.summary.modified);
            assert!(e.request_original.as_deref().unwrap().starts_with(b"GET /"));
            assert_eq!(e.response_delivered.as_deref(), Some(&b"HTTP/1.1 200 OK\r\n\r\npublic"[..]));
            assert!(e.response.as_deref().unwrap().ends_with(b"secret"), "response stays the server's bytes");
            assert_eq!(e.changes.len(), 2);
            assert_eq!(e.changes[1].by, "intercept");
            assert_eq!(e.changes[1].note.as_deref(), Some("edited by hand"));
        }
        for id in [plain, ids[1]] {
            let e = s.get_exchange(id).unwrap().unwrap();
            assert!(!e.summary.modified && e.request_original.is_none() && e.changes.is_empty());
        }
        // Rows list as modified, and the flag is left out of the JSON when false.
        let rows = s.search_exchanges(&HistoryFilter::default()).unwrap();
        assert_eq!(rows.iter().filter(|r| r.modified).count(), 2);
        let json = serde_json::to_value(rows.iter().find(|r| !r.modified).unwrap()).unwrap();
        assert!(json.get("modified").is_none());
        let json = serde_json::to_value(rows.iter().find(|r| r.modified).unwrap()).unwrap();
        assert_eq!(json["modified"], true);
    }

    #[test]
    fn a_due_schedule_is_claimed_once() {
        let mut s = Store::open_in_memory().unwrap();
        let row =
            ScheduleRow { id: 0, created_by: "human:t".into(), data: "{}".into(), enabled: true, next_run_ms: 100 };
        let id = s.save_schedule(&row).unwrap();
        assert!(s.claim_schedule(id, 100, 200).unwrap());
        assert!(!s.claim_schedule(id, 100, 200).unwrap(), "a second process sees it taken");
        s.save_schedule(&ScheduleRow { id, enabled: false, next_run_ms: 300, ..row }).unwrap();
        assert!(!s.claim_schedule(id, 300, 400).unwrap(), "disabled");
    }

    fn sample(path: &str, body: &[u8]) -> NewExchange {
        NewExchange {
            client_addr: None,
            ts_ms: 1,
            duration_ms: Some(5),
            source: "proxy".into(),
            actor_id: "human:local".into(),
            scheme: "https".into(),
            host: "example.com".into(),
            port: 443,
            method: "GET".into(),
            path: path.into(),
            status: Some(200),
            request: format!("GET {path} HTTP/1.1\r\nHost: example.com\r\n\r\n").into_bytes(),
            response: Some(body.to_vec()),
            error: None,
            identity: None,
            hypothesis_id: None,
            ..Default::default()
        }
    }

    fn upper(raw: &[u8]) -> Vec<u8> {
        raw.to_ascii_uppercase()
    }

    #[test]
    fn text_candidates_are_a_superset_of_matches() {
        let mut s = Store::open_in_memory().unwrap();
        s.set_text_extractor(|raw| raw.to_vec());
        let a = s.insert_exchange(&sample("/a", b"HTTP/1.1 200 OK\r\n\r\nuser996@shop.test")).unwrap();
        let b = s.insert_exchange(&sample("/b", b"HTTP/1.1 200 OK\r\n\r\nUSER996@SHOP.TEST")).unwrap();
        // Same trigrams, different order: a candidate, but not a match (verification removes it).
        let c = s.insert_exchange(&sample("/c", b"HTTP/1.1 200 OK\r\n\r\nuser996@shop and shop.test")).unwrap();
        let d = s.insert_exchange(&sample("/d", b"HTTP/1.1 200 OK\r\n\r\nnothing here")).unwrap();
        let got = s.text_candidates("user996@shop.test").unwrap().expect("index complete");
        assert_eq!(got, [c, b, a], "newest first, d excluded: {d}");
        assert_eq!(s.text_candidates("us").unwrap(), None, "two characters are too short");
        assert_eq!(s.text_candidates("héé").unwrap(), Some(vec![]), "no match, and no error on non-ASCII");
        assert_eq!(s.text_candidates("say \"hi\"").unwrap(), Some(vec![]), "quotes are escaped");
    }

    #[test]
    fn extractor_text_is_what_gets_indexed() {
        let mut s = Store::open_in_memory().unwrap();
        s.set_text_extractor(upper);
        let a = s.insert_exchange(&sample("/a", b"HTTP/1.1 200 OK\r\n\r\nsecretvalue")).unwrap();
        assert_eq!(s.text_candidates("SecretValue").unwrap(), Some(vec![a]), "folded case");
    }

    #[test]
    fn truncated_and_unextracted_rows_are_always_candidates() {
        let mut s = Store::open_in_memory().unwrap();
        s.set_text_extractor(|raw| raw.to_vec());
        let mut body = vec![b'x'; INDEX_TEXT_CAP + 1000];
        body.extend_from_slice(b"needle-past-the-cap");
        let huge = s.insert_exchange(&sample("/huge", &body)).unwrap();
        let small = s.insert_exchange(&sample("/small", b"HTTP/1.1 200 OK\r\n\r\nabc")).unwrap();
        let got = s.text_candidates("needle-past-the-cap").unwrap().unwrap();
        assert_eq!(got, [huge], "{small} is not a candidate");

        // A writer that never set an extractor can't be trusted to have indexed decoded text.
        let mut raw = Store::open_in_memory().unwrap();
        let id = raw.insert_exchange(&sample("/raw", b"HTTP/1.1 200 OK\r\n\r\nabc")).unwrap();
        assert_eq!(raw.text_candidates("zzzzzz").unwrap(), Some(vec![id]));
    }

    fn fts_has(s: &Store, id: i64) -> bool {
        s.conn.query_row("SELECT COUNT(*) FROM exchange_text WHERE rowid = ?1", [id], |r| r.get::<_, i64>(0)).unwrap()
            > 0
    }

    fn through(s: &Store) -> i64 {
        s.conn.query_row("SELECT indexed_through FROM text_index_state", [], |r| r.get(0)).unwrap()
    }

    #[test]
    fn deferred_index_rows_are_tail_candidates_until_caught_up() {
        let mut s = Store::open_in_memory().unwrap();
        s.set_text_extractor(|raw| raw.to_vec());
        s.set_index_inline(false);
        let a = s.insert_exchange(&sample("/a", b"HTTP/1.1 200 OK\r\n\r\ntailmarker")).unwrap();
        let b = s.insert_exchange(&sample("/b", b"HTTP/1.1 200 OK\r\n\r\nother")).unwrap();
        assert!(!fts_has(&s, a));
        assert_eq!(through(&s), 0);
        // Nothing is indexed, so the whole tail is a candidate.
        assert_eq!(s.text_candidates("tailmarker").unwrap(), Some(vec![b, a]));
        assert_eq!(s.text_index_catch_up(1).unwrap(), 1);
        assert_eq!(through(&s), a);
        assert_eq!(s.text_candidates("tailmarker").unwrap(), Some(vec![b, a]), "b is still tail");
        assert_eq!(s.text_index_catch_up(10).unwrap(), 1);
        assert_eq!(through(&s), b);
        assert!(fts_has(&s, a) && fts_has(&s, b));
        assert_eq!(s.text_candidates("tailmarker").unwrap(), Some(vec![a]), "found through the index now");
        // Running it again (as a second process would) changes nothing.
        assert_eq!(s.text_index_catch_up(10).unwrap(), 0);
        assert_eq!(through(&s), b);
        assert_eq!(s.text_candidates("tailmarker").unwrap(), Some(vec![a]));
    }

    #[test]
    fn a_long_tail_falls_back_to_a_full_scan() {
        let mut s = Store::open_in_memory().unwrap();
        s.set_text_extractor(|raw| raw.to_vec());
        s.set_index_inline(false);
        for i in 0..5 {
            s.insert_exchange(&sample(&format!("/{i}"), b"HTTP/1.1 200 OK\r\n\r\nabc")).unwrap();
        }
        assert_eq!(s.text_candidates_with("abcdef", 5).unwrap().map(|v| v.len()), Some(5));
        assert_eq!(s.text_candidates_with("abcdef", 4).unwrap(), None);
        assert_eq!(s.text_index_catch_up(3).unwrap(), 3);
        assert_eq!(s.text_candidates_with("abcdef", 4).unwrap().map(|v| v.len()), Some(2));
    }

    #[test]
    fn inline_indexing_keeps_the_boundary_without_skipping_unindexed_rows() {
        let mut s = Store::open_in_memory().unwrap();
        s.set_text_extractor(|raw| raw.to_vec());
        let a = s.insert_exchange(&sample("/a", b"HTTP/1.1 200 OK\r\n\r\nabc")).unwrap();
        assert_eq!(through(&s), a);
        // An unindexed row below a later inline insert (written by another connection) keeps the boundary back.
        s.set_index_inline(false);
        let b = s.insert_exchange(&sample("/b", b"HTTP/1.1 200 OK\r\n\r\nabc")).unwrap();
        s.set_index_inline(true);
        let c = s.insert_exchange(&sample("/c", b"HTTP/1.1 200 OK\r\n\r\nabc")).unwrap();
        assert_eq!(through(&s), a);
        assert_eq!(s.text_index_catch_up(10).unwrap(), 2);
        assert_eq!(through(&s), c);
        assert!(fts_has(&s, b));
    }

    #[test]
    fn backfill_indexes_old_rows() {
        let mut s = Store::open_in_memory().unwrap();
        s.set_text_extractor(|raw| raw.to_vec());
        let ids: Vec<i64> = (0..5)
            .map(|i| {
                s.insert_exchange(&sample(&format!("/{i}"), format!("HTTP/1.1 200 OK\r\n\r\nmarker{i}").as_bytes()))
                    .unwrap()
            })
            .collect();
        assert!(s.text_index_complete().unwrap());
        // Pretend these rows predate the index.
        s.conn.execute_batch("DELETE FROM exchange_text; UPDATE text_index_state SET indexed_from = 6").unwrap();
        assert!(!s.text_index_complete().unwrap());
        assert_eq!(s.text_candidates("marker3").unwrap(), None, "not usable until complete");
        assert!(!s.text_index_backfill(2).unwrap());
        assert_eq!(s.text_candidates("marker3").unwrap(), None);
        assert!(!s.text_index_backfill(2).unwrap());
        assert!(s.text_index_backfill(2).unwrap());
        assert!(s.text_index_complete().unwrap());
        assert_eq!(s.text_candidates("marker3").unwrap(), Some(vec![ids[3]]));
        assert!(s.text_index_backfill(2).unwrap(), "nothing left is still complete");
        // An exchange written after the index existed is indexed on insert.
        let late = s.insert_exchange(&sample("/late", b"HTTP/1.1 200 OK\r\n\r\nmarker3 again")).unwrap();
        assert_eq!(s.text_candidates("marker3").unwrap(), Some(vec![late, ids[3]]));
        // The ids filter narrows history.
        let f = HistoryFilter { ids: Some(vec![ids[1], ids[3]]), ..Default::default() };
        assert_eq!(s.search_exchanges(&f).unwrap().iter().map(|r| r.id).collect::<Vec<_>>(), [ids[3], ids[1]]);
    }

    #[test]
    fn insert_exchanges_stores_what_single_inserts_store() {
        // Binary bytes, a missing response, an error row and a duplicate body (shared blob) must all survive.
        let mut batch: Vec<NewExchange> = (0..40)
            .map(|i| {
                let mut e = sample(&format!("/b/{i}"), &[b'H', b'T', 0, 255, 13, 10, i as u8, 13, 10, 13, 10, 200]);
                e.request.extend_from_slice(&[0, 1, 2, 254, 255, i as u8]);
                e.hypothesis_id = (i % 3 == 0).then_some(7);
                e
            })
            .collect();
        batch[5].response = None;
        batch[5].status = None;
        batch[5].error = Some("connection refused".into());
        batch[6].response = batch[7].response.clone();

        let mut single = Store::open_in_memory().unwrap();
        let mut batched = Store::open_in_memory().unwrap();
        let want: Vec<i64> = batch.iter().map(|e| single.insert_exchange(e).unwrap()).collect();
        let got = batched.insert_exchanges(&batch).unwrap();
        assert_eq!(got, want, "same ids");
        assert!(got.windows(2).all(|w| w[0] < w[1]), "ascending, in input order");
        assert!(batched.insert_exchanges(&[]).unwrap().is_empty());
        for (id, ex) in got.iter().zip(&batch) {
            let a = single.get_exchange(*id).unwrap().unwrap();
            let b = batched.get_exchange(*id).unwrap().unwrap();
            assert_eq!(b.request, ex.request, "request bytes are exactly what was recorded");
            assert_eq!(b.response, ex.response, "response bytes are exactly what was recorded");
            assert_eq!((a.request, a.response), (b.request, b.response));
            let (a, b) = (a.summary, b.summary);
            assert_eq!(
                (a.ts_ms, a.status, a.req_len, a.resp_len, a.error, a.hypothesis_id, a.path),
                (b.ts_ms, b.status, b.req_len, b.resp_len, b.error, b.hypothesis_id, b.path)
            );
        }
        // The batch is one transaction: a failing member stores nothing.
        let before = batched.count_exchanges().unwrap();
        let bad = [sample("/ok", b"x"), sample("/bad", b"y")];
        let ws_past_end = [(WsTarget::InBatch(9), ws_sample())];
        assert!(batched.insert_batch(&bad, &ws_past_end).is_err());
        assert_eq!(batched.count_exchanges().unwrap(), before, "rolled back");
    }

    fn ws_sample() -> NewWsMessage {
        NewWsMessage {
            exchange_id: 0,
            ts_ms: 3,
            from_client: true,
            opcode: 1,
            len: 2,
            payload: b"hi".to_vec(),
            truncated: false,
            compressed: false,
        }
    }

    #[test]
    fn insert_batch_links_ws_messages_to_exchanges() {
        let mut s = Store::open_in_memory().unwrap();
        let first = s.insert_exchange(&sample("/ws0", b"x")).unwrap();
        let exs = [sample("/ws1", b"a"), sample("/ws2", b"b")];
        let msg = |tag: u8| NewWsMessage { payload: vec![tag], len: 1, ..ws_sample() };
        let ws = [
            (WsTarget::InBatch(1), msg(1)),
            (WsTarget::Exchange(first), msg(2)),
            (WsTarget::InBatch(0), msg(3)),
            (WsTarget::InBatch(1), msg(4)),
        ];
        let ids = s.insert_batch(&exs, &ws).unwrap();
        let payloads = |id: i64| -> Vec<u8> {
            s.ws_messages(id, None, 100).unwrap().iter().flat_map(|m| m.payload.clone()).collect()
        };
        assert_eq!(payloads(ids[1]), [1, 4], "in order, on the right exchange");
        assert_eq!(payloads(ids[0]), [3]);
        assert_eq!(payloads(first), [2]);
    }

    #[test]
    fn concurrent_writers_never_lose_exchanges() {
        // Two connections to one project, like the proxy's recorder and the
        // UI's service: every insert must land while the other one writes.
        let dir = std::env::temp_dir().join(format!("pm-store-two-writers-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.pmproj");
        let mut a = Store::open(&path).unwrap();
        let mut b = Store::open(&path).unwrap();
        let writer = std::thread::spawn(move || {
            for i in 0..300 {
                b.set_setting("busy", &i.to_string()).unwrap();
                b.insert_exchange(&sample(&format!("/b/{i}"), b"HTTP/1.1 200 OK\r\n\r\nb")).unwrap();
            }
        });
        for i in 0..300 {
            a.insert_exchange(&sample(&format!("/a/{i}"), format!("HTTP/1.1 200 OK\r\n\r\n{i}").as_bytes())).unwrap();
        }
        writer.join().unwrap();
        assert_eq!(a.count_exchanges().unwrap(), 600);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn annotations_and_history_filters() {
        let mut s = Store::open_in_memory().unwrap();
        let ok = b"HTTP/1.1 200 OK\r\n\r\n";
        let a = s.insert_exchange(&sample("/app.js?v=1", ok)).unwrap();
        let b = s.insert_exchange(&sample("/api/users", ok)).unwrap();
        let mut c = sample("/logo.PNG", ok);
        c.status = Some(404);
        let c = s.insert_exchange(&c).unwrap();
        let mut d = sample("/down", ok);
        d.status = None;
        s.insert_exchange(&d).unwrap();

        assert!(s.annotate(b, Some("red"), Some("  look here  ")).unwrap());
        assert!(s.annotate(b, Some("pink"), None).is_err());
        assert!(!s.annotate(9999, None, None).unwrap());
        let got = s.get_exchange(b).unwrap().unwrap();
        assert_eq!(
            (got.summary.highlight.as_deref(), got.summary.comment.as_deref()),
            (Some("red"), Some("look here"))
        );
        assert_eq!(got.request, sample("/api/users", ok).request, "raw bytes still load after the new columns");

        fn ids(s: &Store, f: HistoryFilter) -> Vec<i64> {
            s.search_exchanges(&f).unwrap().iter().map(|r| r.id).collect()
        }
        assert_eq!(ids(&s, HistoryFilter { annotated: Some(true), ..Default::default() }), [b]);
        assert_eq!(ids(&s, HistoryFilter { text: Some("LOOK".into()), ..Default::default() }), [b]);
        let hidden = ids(&s, HistoryFilter { hide_ext: Some("png, js,bad ext".into()), ..Default::default() });
        assert!(!hidden.contains(&a) && !hidden.contains(&c) && hidden.contains(&b), "{hidden:?}");
        assert_eq!(ids(&s, HistoryFilter { status_class: Some("4".into()), ..Default::default() }), [c]);
        assert_eq!(
            ids(&s, HistoryFilter { status_class: Some("0".into()), ..Default::default() }).len(),
            1,
            "no response"
        );
        assert!(s.annotate(b, None, None).unwrap());
        assert!(ids(&s, HistoryFilter { annotated: Some(true), ..Default::default() }).is_empty());
    }

    #[test]
    fn round_trips_raw_bytes_and_dedups_blobs() {
        let mut s = Store::open_in_memory().unwrap();
        let body = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
        let a = s.insert_exchange(&sample("/a", body)).unwrap();
        s.insert_exchange(&sample("/b", body)).unwrap();
        let ex = s.get_exchange(a).unwrap().unwrap();
        assert_eq!(ex.response.as_deref(), Some(&body[..]));
        assert_eq!(ex.summary.path, "/a");
        let blobs: i64 = s.conn.query_row("SELECT count(*) FROM blobs", [], |r| r.get(0)).unwrap();
        assert_eq!(blobs, 3, "two requests + one shared response");
        assert_eq!(s.list_exchanges(10, Some("example")).unwrap().len(), 2);
        assert_eq!(s.list_exchanges(10, Some("nope")).unwrap().len(), 0);
    }

    #[test]
    fn search_filters_combine() {
        let mut s = Store::open_in_memory().unwrap();
        s.insert_exchange(&sample("/api/Orders/1", b"x")).unwrap();
        let mut post = sample("/api/orders", b"y");
        post.method = "POST".into();
        post.status = Some(201);
        s.insert_exchange(&post).unwrap();
        let f = |f: HistoryFilter| s.search_exchanges(&f).unwrap().len();
        assert_eq!(f(HistoryFilter { path: Some("orders".into()), ..Default::default() }), 2);
        assert_eq!(f(HistoryFilter { method: Some("post".into()), ..Default::default() }), 1);
        assert_eq!(f(HistoryFilter { status: Some(200), host: Some("EXAMPLE".into()), ..Default::default() }), 1);
        assert_eq!(f(HistoryFilter { after_id: Some(1), ..Default::default() }), 1);
    }

    #[test]
    fn audit_log_is_append_only() {
        let mut s = Store::open_in_memory().unwrap();
        let rec = AuditRecord {
            seq: 1,
            ts_ms: 1,
            actor: "agent:a".into(),
            action: "replay_send".into(),
            detail: "{}".into(),
            decision: "allow".into(),
            prev_hash: vec![0; 32],
            hash: vec![1; 32],
            version: 2,
            principal_kind: Some("local".into()),
            user_id: Some("u_1".into()),
            token_id: None,
            project_id: Some("p".into()),
            session_id: None,
            client_addr: Some("127.0.0.1".into()),
            mac: Some(vec![9; 32]),
        };
        s.append_audit(&rec).unwrap();
        assert_eq!(s.last_audit().unwrap(), Some(rec.clone()));
        assert!(s.append_audit(&rec).is_err(), "duplicate seq");
        assert!(s.conn.execute("UPDATE audit_log SET decision = 'deny'", []).is_err());
        assert!(s.conn.execute("DELETE FROM audit_log", []).is_err());
        // Checkpoints are append-only too, and one per sequence number.
        s.append_audit_checkpoint(1, 5, "{}").unwrap();
        s.append_audit_checkpoint(1, 6, "{\"again\":1}").unwrap();
        assert_eq!(s.audit_checkpoints().unwrap(), vec![(1, 5, "{}".to_string())]);
        assert!(s.conn.execute("UPDATE audit_checkpoints SET body = ''", []).is_err());
        assert!(s.conn.execute("DELETE FROM audit_checkpoints", []).is_err());
    }

    #[test]
    fn store_handle_runs_closures_and_releases_the_lock() {
        let h = StoreHandle::new(Store::open_in_memory().unwrap());
        h.write(|s| s.set_setting("k", "v").unwrap());
        assert_eq!(h.read(|s| s.get_setting("k").unwrap()), Some("v".to_string()));
    }

    #[cfg(debug_assertions)]
    #[test]
    fn store_handle_reentry_panics_in_debug_and_recovers() {
        let h = StoreHandle::new(Store::open_in_memory().unwrap());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.read(|_| h.read(|_| ()))));
        assert!(r.is_err());
        // The guard was reset by unwinding, so the handle still works afterwards.
        assert_eq!(h.read(|s| s.get_setting("none").unwrap()), None);
    }

    /// A fresh project path for one test. Unique per call (not only per name and process): tests run in parallel,
    /// and two that shared a directory once deleted each other's database mid-test.
    fn temp_project(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("pm-store-tp-{name}-{}-{n}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("p.pmproj");
        let _ = std::fs::remove_file(&path);
        (dir, path)
    }

    #[test]
    fn a_read_sees_the_write_before_it() {
        let (dir, path) = temp_project("ryw");
        let h = StoreHandle::new(Store::open(&path).unwrap());
        assert!(h.readers.is_some(), "a file project reads on the pool");
        for i in 0..1000 {
            let v = i.to_string();
            h.write(|s| s.set_setting("k", &v).unwrap());
            assert_eq!(h.read(|s| s.get_setting("k").unwrap()).as_deref(), Some(v.as_str()), "iteration {i}");
        }
        drop(h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn in_memory_stores_have_no_pool() {
        let h = StoreHandle::new(Store::open_in_memory().unwrap());
        assert!(h.readers.is_none());
        h.write(|s| s.set_setting("a", "b").unwrap());
        assert_eq!(h.read(|s| s.get_setting("a").unwrap()).as_deref(), Some("b"));
    }

    #[test]
    fn a_long_read_does_not_hold_up_a_write_or_another_read() {
        use std::time::{Duration, Instant};
        let (dir, path) = temp_project("conc");
        let h = StoreHandle::new(Store::open(&path).unwrap());
        h.write(|s| s.set_setting("k", "v").unwrap());
        let started = std::sync::Barrier::new(2);
        std::thread::scope(|sc| {
            sc.spawn(|| {
                h.read(|_| {
                    started.wait();
                    std::thread::sleep(Duration::from_millis(500));
                })
            });
            started.wait();
            let t = Instant::now();
            h.write(|s| s.set_setting("k", "w").unwrap());
            let seen = h.read(|s| s.get_setting("k").unwrap());
            let took = t.elapsed();
            assert_eq!(seen.as_deref(), Some("w"));
            assert!(took < Duration::from_millis(200), "write + read took {took:?} behind a 500 ms read");
        });
        drop(h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn readers_are_read_only_and_a_panic_returns_the_connection() {
        let (dir, path) = temp_project("ro");
        let h = StoreHandle::new(Store::open(&path).unwrap());
        let err = h.read(|s| s.conn.execute("INSERT INTO settings (key, value) VALUES ('x', 'y')", []));
        assert!(err.is_err(), "a reader must not write");
        let cap = h.readers.as_ref().unwrap().state.lock().cap;
        for _ in 0..cap + 2 {
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| h.read(|_| panic!("boom"))));
            assert!(r.is_err());
        }
        assert_eq!(h.read(|s| s.get_setting("x").unwrap()), None, "pool still works after panics");
        drop(h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn open_read_only_rejects_a_locked_project() {
        let (dir, path) = temp_project("locked");
        std::fs::write(&path, b"PMLOCK1\0rest").unwrap();
        let e = Store::open_read_only(&path).err().expect("rejected").to_string();
        assert!(e.contains("locked project"), "{e}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn snapshots_run_on_a_reader() {
        let (dir, path) = temp_project("snap");
        let h = StoreHandle::new(Store::open(&path).unwrap());
        h.write(|s| s.set_setting("k", "v").unwrap());
        let snap = dir.join("copy.pmproj");
        h.read(|s| s.snapshot_to(&snap)).unwrap();
        assert_eq!(Store::open(&snap).unwrap().get_setting("k").unwrap().as_deref(), Some("v"));
        drop(h);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Golden wire test for the `/exchanges` query and the `history_search` tool input (ADR-0019).
    #[test]
    fn history_filter_wire_format() {
        let sample = HistoryFilter {
            host: Some("a.test".into()),
            path: Some("/api".into()),
            method: Some("POST".into()),
            status: Some(200),
            source: Some("replay".into()),
            actor: Some("agent:x".into()),
            hypothesis_id: Some(3),
            identity: Some("alice".into()),
            client: Some("192.168.1.23".into()),
            after_id: Some(10),
            before_id: Some(20),
            limit: Some(50),
            status_class: Some("2,3".into()),
            hide_ext: Some("png,css".into()),
            annotated: Some(true),
            in_scope: Some(false),
            text: Some("t".into()),
            q: Some("status:>=500".into()),
            // Never on the wire in either direction.
            ids: Some(vec![1, 2]),
            clients: Some(vec!["192.168.1.23".into()]),
        };
        assert_eq!(serde_json::to_string(&sample).unwrap(), EXPECTED_SAMPLE);
        assert_eq!(serde_json::to_string(&HistoryFilter::default()).unwrap(), EXPECTED_EMPTY);
        let parsed: HistoryFilter = serde_json::from_str(r#"{"host":"a","limit":5,"status":404}"#).unwrap();
        assert_eq!(serde_json::to_string(&parsed).unwrap(), EXPECTED_PARSED);
        // `ids` is `#[serde(skip)]`: a client cannot set it.
        let err = serde_json::from_str::<HistoryFilter>(r#"{"ids":[1]}"#).err().unwrap().to_string();
        assert!(err.contains("unknown field `ids`"), "{err}");
        assert!(serde_json::from_str::<HistoryFilter>(r#"{"clients":["x"]}"#).is_err());
        assert!(serde_json::from_str::<HistoryFilter>(r#"{"nope":1}"#).is_err());
        // ... and it stays out of the generated schema.
        let schema = serde_json::to_value(schemars::schema_for!(HistoryFilter)).unwrap();
        assert!(schema["properties"].get("ids").is_none());
        assert!(schema["properties"].get("clients").is_none());
        assert_eq!(schema["additionalProperties"], false);
    }

    const EXPECTED_SAMPLE: &str = r#"{"host":"a.test","path":"/api","method":"POST","status":200,"source":"replay","actor":"agent:x","hypothesis_id":3,"identity":"alice","client":"192.168.1.23","after_id":10,"before_id":20,"limit":50,"status_class":"2,3","hide_ext":"png,css","annotated":true,"in_scope":false,"text":"t","q":"status:>=500"}"#;
    const EXPECTED_EMPTY: &str = r#"{"host":null,"path":null,"method":null,"status":null,"source":null,"actor":null,"hypothesis_id":null,"identity":null,"client":null,"after_id":null,"before_id":null,"limit":null,"status_class":null,"hide_ext":null,"annotated":null,"in_scope":null,"text":null,"q":null}"#;
    const EXPECTED_PARSED: &str = r#"{"host":"a","path":null,"method":null,"status":404,"source":null,"actor":null,"hypothesis_id":null,"identity":null,"client":null,"after_id":null,"before_id":null,"limit":5,"status_class":null,"hide_ext":null,"annotated":null,"in_scope":null,"text":null,"q":null}"#;
}
