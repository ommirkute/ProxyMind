//! Import by rebuild (ADR-0023 step 6, threat model F-24).
//!
//! A project file from elsewhere is active content: corrupt pages, extra triggers and views, virtual tables, settings
//! that start listeners, a `project_id` that is another project's, blobs that decompress huge. So it is **never opened
//! as a live project**. [`rebuild_project`] reads it in quarantine and writes a **new** file, made by this build's own
//! migrations, from validated values:
//!
//! 1. **Header** (before SQLite sees the file): the magic, a page size that is a power of two, UTF-8 text, the page
//!    count in the header equal to the file's length in pages (a file that lies about its size is refused) and under
//!    the limit.
//! 2. **Quarantine open**: read-only and `immutable=1` (no locks, no journal, no WAL, nothing written beside it), with
//!    SQLite's defensive mode on, triggers, views and untrusted schemas off, and tight SQL limits. No extension can be
//!    loaded (the bundled build has none enabled).
//! 3. **Schema equality**, before a single table is read: the `user_version` must be one of this build's, and
//!    `sqlite_master` must equal what our migrations produce at that version (computed by migrating an empty database
//!    once). An extra table, trigger, view, index or virtual table, or a changed definition, rejects the file. A newer
//!    version rejects it; an older one is brought up by the copy (columns it lacks take this schema's defaults).
//! 4. **`PRAGMA quick_check`**, only now that the schema holds nothing active.
//! 5. **Rebuild**: a fresh file is created, and every table is copied row by row through a typed reader
//!    ([`Kind`]) that checks each column's storage class, length and, where it matters, content (JSON, a 32-byte
//!    hash, a short token). Anything unknown is dropped, never copied. Every table of the current schema is either in
//!    [`COPIED`] or in [`SKIPPED`] (a test fails when a migration adds a table that is in neither, or a column the
//!    copy does not know). Rows that are *live* when read (a schedule that would run, an approval that would let an
//!    action through, a scan that says it is running) come out inert. The recorded bytes are preserved: a blob is
//!    decompressed with a size bound, checked against its hash and length, and stored again (the bytes read back are
//!    the bytes that were recorded, ADR-0002).
//! 6. **Audit.** The source's chain is checked by the caller (`audit` callback; this crate does not know the record
//!    format) and kept whole in `imported_audit` as a read-only segment; the new file's own chain starts empty and the
//!    caller writes its first, keyed record.
//!
//! The new file has a fresh `project_id` (the original is only recorded), so nothing keyed by the original id (members,
//! trust, secrets) can be inherited.

use std::io::Read;
use std::path::Path;

use rusqlite::types::{Value, ValueRef};
use rusqlite::{Connection, OpenFlags, params_from_iter};

use crate::{AuditRecord, MIGRATIONS, Store};

const SHORT: usize = 256;
const MEDIUM: usize = 8 * 1024;
const TEXT: usize = 1024 * 1024;
const BIG: usize = 64 * 1024 * 1024;

/// What a rebuild may spend.
#[derive(Debug, Clone, Copy)]
pub struct RebuildLimits {
    /// The largest source file, in bytes.
    pub max_file_bytes: u64,
    /// The largest decompressed blob.
    pub max_blob_raw: u64,
    /// All decompressed blobs together (a decompression bomb's total).
    pub max_total_raw: u64,
    /// The size limit of the new file (the project's quota); `None`: unlimited.
    pub max_dest_bytes: Option<u64>,
    /// How long the whole rebuild may take. SQLite's own checks (`quick_check`) have no time bound, and a hostile file
    /// can be made to run them for a long time; a watchdog interrupts the quarantine connection when this is up.
    pub max_time: std::time::Duration,
}

impl Default for RebuildLimits {
    fn default() -> Self {
        Self {
            max_file_bytes: 2 << 30,
            max_blob_raw: 256 << 20,
            max_total_raw: 64 << 30,
            max_dest_bytes: None,
            max_time: std::time::Duration::from_secs(3600),
        }
    }
}

/// What the caller decides about one setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingVerdict {
    /// Copied as it is.
    Keep,
    /// Copied with another value; the note says why (shown to the person who imported).
    Inert(String, &'static str),
    /// Not copied; the reason is for the report.
    Drop(&'static str),
}

/// The source's audit data as read (validated column by column, not yet checked as a chain).
#[derive(Debug, Clone, Default)]
pub struct SourceAudit {
    /// The source's own chain, in order.
    pub records: Vec<AuditRecord>,
    /// Its stored checkpoints: `(seq, ts_ms, JSON)`.
    pub checkpoints: Vec<(i64, i64, String)>,
    /// The `project_id` setting of the source, when it is a plausible id.
    pub project_id: Option<String>,
    /// Segments the source itself carried from earlier imports, oldest first.
    pub carried: Vec<SourceSegment>,
}

/// An imported segment a source file carried.
#[derive(Debug, Clone)]
pub struct SourceSegment {
    pub segment: i64,
    pub original_project_id: Option<String>,
    pub imported_ms: i64,
    pub source_sha256: String,
    pub records: Vec<AuditRecord>,
    pub checkpoints: Vec<(i64, i64, String)>,
}

/// Checks the source's audit data (chain, checkpoints). `Err` rejects the file.
pub type AuditCheck<'a> = &'a dyn Fn(&SourceAudit) -> Result<(), String>;
/// Decides what becomes of a setting (key, value).
pub type SettingRule<'a> = &'a dyn Fn(&str, &str) -> SettingVerdict;

/// Everything a rebuild needs besides the two paths.
pub struct RebuildOptions<'a> {
    pub limits: RebuildLimits,
    /// The id of the new project (the original is recorded, never used).
    pub new_project_id: &'a str,
    /// Who imported it (an actor id such as `human:alice`): what `created_by` fields of rebuilt rows say.
    pub imported_by: &'a str,
    /// SHA-256 of the uploaded file (hex), recorded with the imported audit segment.
    pub source_sha256: &'a str,
    pub now_ms: i64,
    pub setting: SettingRule<'a>,
    pub audit: AuditCheck<'a>,
}

/// What a rebuild did.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct RebuildReport {
    /// The `project_id` setting of the source (recorded only).
    pub original_project_id: Option<String>,
    pub source_version: usize,
    /// Rows copied per table.
    pub rows: Vec<(String, u64)>,
    /// Settings that were not copied, with why: `key: reason`.
    pub dropped_settings: Vec<String>,
    /// Things copied inert: what, and what was done.
    pub inert: Vec<String>,
    /// Tables and rows left out on purpose.
    pub skipped: Vec<String>,
    /// Blobs left out because nothing referenced them.
    pub unreferenced_blobs: u64,
    pub exchanges: u64,
    /// Decompressed bytes of all stored blobs.
    pub raw_bytes: u64,
    /// The imported audit segment: records and hex head (empty when the source had none).
    pub audit_records: u64,
    pub audit_head: String,
    /// Segments the source carried and this file now carries.
    pub carried_segments: Vec<i64>,
    /// The number this import's own segment got (0: the source had no audit records).
    pub segment: i64,
    /// The size of the new file in bytes.
    pub bytes: u64,
}

/// Why an import did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImportError {
    /// The file is not an acceptable project file (the reason is safe to show).
    Rejected(String),
    /// Something on this machine failed (the file system, the new file).
    Failed(String),
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportError::Rejected(m) => write!(f, "the file was not accepted: {m}"),
            ImportError::Failed(m) => write!(f, "the import failed: {m}"),
        }
    }
}

impl std::error::Error for ImportError {}

fn rejected<T>(why: impl Into<String>) -> Result<T, ImportError> {
    Err(ImportError::Rejected(why.into()))
}

fn failed(e: impl std::fmt::Display) -> ImportError {
    ImportError::Failed(e.to_string())
}

// ---- the typed reader --------------------------------------------------------------------------------------------

/// What a column holds, as the reader checks it. `O` allows NULL.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// An integer (any value).
    Int,
    IntO,
    /// An integer primary key: at least 1.
    Id,
    /// 0 or 1.
    Flag,
    /// A real number (an integer is refused: the column is REAL).
    RealO,
    /// A short token: ASCII letters, digits and `_ . : - /`, at most the given bytes (may be empty).
    Tok(usize),
    TokO(usize),
    /// Text with no NUL, at most the given bytes.
    Text(usize),
    TextO(usize),
    /// Text that may hold NUL (raw captured text).
    Raw(usize),
    /// Text that is JSON, at most the given bytes.
    Json(usize),
    JsonO(usize),
    /// A 32-byte hash.
    Hash,
    HashO,
    /// A blob of at most the given bytes.
    Blob(usize),
}

impl Kind {
    fn nullable(self) -> bool {
        matches!(self, Kind::IntO | Kind::RealO | Kind::TokO(_) | Kind::TextO(_) | Kind::JsonO(_) | Kind::HashO)
    }

    /// Checks one value and returns it owned.
    pub fn check(self, v: ValueRef<'_>) -> Result<Value, String> {
        use ValueRef as V;
        let text = |b: &[u8], max: usize, nul: bool| -> Result<String, String> {
            if b.len() > max {
                return Err(format!("text of {} bytes is over the limit of {max}", b.len()));
            }
            let s = std::str::from_utf8(b).map_err(|_| "text that is not valid UTF-8".to_string())?;
            if !nul && s.contains('\0') {
                return Err("text with a NUL character".into());
            }
            Ok(s.to_string())
        };
        match (self, v) {
            (k, V::Null) if k.nullable() => Ok(Value::Null),
            (Kind::Int | Kind::IntO, V::Integer(i)) => Ok(Value::Integer(i)),
            (Kind::Id, V::Integer(i)) if i >= 1 => Ok(Value::Integer(i)),
            (Kind::Flag, V::Integer(i)) if i == 0 || i == 1 => Ok(Value::Integer(i)),
            (Kind::RealO, V::Real(r)) if r.is_finite() => Ok(Value::Real(r)),
            (Kind::Tok(max) | Kind::TokO(max), V::Text(b)) => {
                let s = text(b, max, false)?;
                if s.bytes().all(|c| c.is_ascii_alphanumeric() || b"_.:-/".contains(&c)) {
                    Ok(Value::Text(s))
                } else {
                    Err("a token with characters outside letters, digits and _ . : - /".into())
                }
            }
            (Kind::Text(max) | Kind::TextO(max), V::Text(b)) => Ok(Value::Text(text(b, max, false)?)),
            (Kind::Raw(max), V::Text(b)) => Ok(Value::Text(text(b, max, true)?)),
            (Kind::Json(max) | Kind::JsonO(max), V::Text(b)) => {
                let s = text(b, max, false)?;
                serde_json::from_str::<serde::de::IgnoredAny>(&s)
                    .map_err(|e| format!("JSON that does not parse: {e}"))?;
                Ok(Value::Text(s))
            }
            (Kind::Hash | Kind::HashO, V::Blob(b)) if b.len() == 32 => Ok(Value::Blob(b.to_vec())),
            (Kind::Blob(max), V::Blob(b)) if b.len() <= max => Ok(Value::Blob(b.to_vec())),
            (Kind::Blob(max), V::Blob(b)) => Err(format!("a blob of {} bytes is over the limit of {max}", b.len())),
            (k, other) => Err(format!("a {:?} where {k:?} is expected", other.data_type())),
        }
    }
}

use Kind::*;

type Cols = &'static [(&'static str, Kind)];

/// A table that is copied: its columns and how each is read. Tables are copied in this order.
pub struct Copied {
    pub table: &'static str,
    pub cols: Cols,
}

const EXCHANGES: Cols = &[
    ("id", Id),
    ("ts_ms", Int),
    ("duration_ms", IntO),
    ("source", Tok(SHORT)),
    ("actor_id", Text(SHORT)),
    ("scheme", Tok(SHORT)),
    ("host", Text(MEDIUM)),
    ("port", Int),
    ("method", Text(SHORT)),
    ("path", Text(TEXT)),
    ("status", IntO),
    ("req_hash", Hash),
    ("resp_hash", HashO),
    ("req_len", Int),
    ("resp_len", IntO),
    ("error", TextO(TEXT)),
    ("tags", Json(TEXT)),
    ("notes", TextO(TEXT)),
    ("identity", TextO(SHORT)),
    ("hypothesis_id", IntO),
    ("client_addr", TokO(SHORT)),
    ("req_orig_hash", HashO),
    ("resp_deliv_hash", HashO),
    ("changes", JsonO(TEXT)),
];

/// The copied tables, in copy order (`blobs`, `settings` and the audit tables are handled by their own code and are
/// listed in [`SPECIAL`]).
pub const COPIED: &[Copied] = &[
    Copied { table: "exchanges", cols: EXCHANGES },
    Copied {
        table: "approvals",
        cols: &[
            ("id", Tok(SHORT)),
            ("created_ms", Int),
            ("actor", Text(SHORT)),
            ("action", Text(SHORT)),
            ("tier", Tok(SHORT)),
            ("target", TextO(MEDIUM)),
            ("summary", Text(TEXT)),
            ("params", Json(TEXT)),
            ("params_hash", Text(SHORT)),
            ("status", Tok(SHORT)),
            ("decided_by", TextO(SHORT)),
            ("decided_ms", IntO),
            ("requested_user", TextO(SHORT)),
            ("requested_token", TextO(SHORT)),
            ("requested_role", TokO(SHORT)),
        ],
    },
    Copied {
        table: "identities",
        cols: &[
            ("name", Text(SHORT)),
            ("role", Text(SHORT)),
            ("data", Json(BIG)),
            ("created_by", Text(SHORT)),
            ("status", Tok(SHORT)),
            ("updated_ms", Int),
            ("hosts", JsonO(TEXT)),
        ],
    },
    Copied {
        table: "authz_results",
        cols: &[
            ("id", Id),
            ("exchange_id", Int),
            ("method", Text(SHORT)),
            ("url", Text(TEXT)),
            ("identity", Text(SHORT)),
            ("verdict", Tok(SHORT)),
            ("status", IntO),
            ("similarity", RealO),
            ("evidence_id", IntO),
            ("summary", Text(TEXT)),
            ("checked_by", Text(SHORT)),
            ("checked_ms", Int),
        ],
    },
    Copied {
        table: "hypotheses",
        cols: &[
            ("id", Id),
            ("operation", Text(MEDIUM)),
            ("param", Text(MEDIUM)),
            ("vuln_class", Text(SHORT)),
            ("rationale", Text(TEXT)),
            ("status", Tok(SHORT)),
            ("actor", Text(SHORT)),
            ("notes", Json(TEXT)),
            ("created_ms", Int),
            ("updated_ms", Int),
        ],
    },
    Copied {
        table: "proofs",
        cols: &[
            ("id", Id),
            ("oracle", Tok(SHORT)),
            ("inputs", Json(TEXT)),
            ("proven", Int),
            ("confidence", Tok(SHORT)),
            ("reasons", Text(TEXT)),
            ("details", Text(BIG)),
            ("exchange_ids", Json(TEXT)),
            ("finding_id", IntO),
            ("actor", Text(SHORT)),
            ("created_ms", Int),
        ],
    },
    Copied {
        table: "findings",
        cols: &[
            ("id", Id),
            ("title", Text(MEDIUM)),
            ("vuln_class", Text(SHORT)),
            ("severity", Tok(SHORT)),
            ("status", Tok(SHORT)),
            ("url", Text(TEXT)),
            ("description", Text(BIG)),
            ("hypothesis_id", IntO),
            ("proof_id", IntO),
            ("evidence", Json(BIG)),
            ("actor", Text(SHORT)),
            ("created_ms", Int),
            ("updated_ms", Int),
            ("retest", Text(BIG)),
            ("duplicates", Int),
            ("explanation", Text(BIG)),
            ("issue_links", Text(BIG)),
        ],
    },
    Copied {
        table: "oast_interactions",
        cols: &[
            ("id", Id),
            ("token", Tok(SHORT)),
            ("protocol", Tok(SHORT)),
            ("remote", Text(SHORT)),
            ("method", Text(SHORT)),
            ("path", Text(TEXT)),
            ("raw", Raw(BIG)),
            ("ts_ms", Int),
        ],
    },
    Copied {
        table: "ws_messages",
        cols: &[
            ("id", Id),
            ("exchange_id", Int),
            ("ts_ms", Int),
            ("from_client", Flag),
            ("opcode", Int),
            ("len", Int),
            ("payload", Blob(BIG)),
            ("truncated", Flag),
            ("compressed", Flag),
        ],
    },
    Copied {
        table: "assistant_chats",
        cols: &[("id", Id), ("title", Text(MEDIUM)), ("messages", Json(BIG)), ("created_ms", Int), ("updated_ms", Int)],
    },
    Copied {
        table: "scan_schedules",
        cols: &[("id", Id), ("created_by", Text(SHORT)), ("data", Json(BIG)), ("enabled", Flag), ("next_run_ms", Int)],
    },
    Copied {
        table: "organizer",
        cols: &[
            ("id", Id),
            ("exchange_id", Int),
            ("status", Tok(SHORT)),
            ("note", Text(TEXT)),
            ("actor", Text(SHORT)),
            ("created_ms", Int),
            ("updated_ms", Int),
        ],
    },
    // Comments (ADR-0025 step 1). Authors of a file are never trusted: `fix_row` clears the account and the mentions and
    // marks every name as imported; the revision chain is checked after the copy (`check_comment_chains`).
    Copied {
        table: "comments",
        cols: &[
            ("id", Id),
            ("target_kind", Tok(SHORT)),
            ("target_id", Int),
            ("issue_key", Tok(SHORT)),
            ("author_user", TokO(SHORT)),
            ("author_name", Text(SHORT)),
            ("author_kind", Tok(SHORT)),
            ("author_role", Tok(SHORT)),
            ("audience", Tok(SHORT)),
            ("body", Text(MEDIUM)),
            ("mentions", Json(MEDIUM)),
            ("revision", Int),
            ("created_ms", Int),
            ("edited_ms", IntO),
            ("deleted_ms", IntO),
            ("deleted_by", TextO(SHORT)),
        ],
    },
    Copied {
        table: "comment_revisions",
        cols: &[
            ("comment_id", Id),
            ("revision", Id),
            ("body", Text(MEDIUM)),
            ("audience", Tok(SHORT)),
            ("actor", Text(SHORT)),
            ("ts_ms", Int),
        ],
    },
    // Assignments (ADR-0025 step 2). The people of a file are never trusted: `fix_row` clears the assignee, keeps the old
    // handle as a label and resets the state, so nobody of the new server is "assigned" something they never saw.
    Copied {
        table: "assignments",
        cols: &[
            ("target_kind", Tok(SHORT)),
            ("target_id", Id),
            ("assignee_user", TokO(SHORT)),
            ("assignee_name", Text(SHORT)),
            ("state", Tok(SHORT)),
            ("assigned_by", Text(SHORT)),
            ("assigned_ms", Int),
            ("updated_ms", Int),
        ],
    },
    Copied {
        table: "ai_scans",
        cols: &[
            ("id", Id),
            ("target", Text(MEDIUM)),
            ("focus", Text(TEXT)),
            ("status", Tok(SHORT)),
            ("phase", Tok(SHORT)),
            ("chat_id", IntO),
            ("model", Text(SHORT)),
            ("steps", Int),
            ("max_steps", Int),
            ("deadline_ms", Int),
            ("log", Json(BIG)),
            ("report", Text(BIG)),
            ("error", Text(TEXT)),
            ("actor", Text(SHORT)),
            ("created_ms", Int),
            ("updated_ms", Int),
            ("inbox", Json(TEXT)),
            ("tokens_in", Int),
            ("tokens_out", Int),
            ("cost_micros", Int),
            ("max_cost_micros", Int),
        ],
    },
    Copied {
        table: "attack_paths",
        cols: &[
            ("id", Id),
            ("scan_id", IntO),
            ("title", Text(MEDIUM)),
            ("impact", Text(TEXT)),
            ("severity", Tok(SHORT)),
            ("steps", Json(BIG)),
            ("actor", Text(SHORT)),
            ("created_ms", Int),
        ],
    },
    Copied {
        table: "agent_memory",
        cols: &[
            ("id", Id),
            ("host", Text(MEDIUM)),
            ("kind", Tok(SHORT)),
            ("text", Text(TEXT)),
            ("actor", Text(SHORT)),
            ("created_ms", Int),
        ],
    },
    Copied {
        table: "model_snapshots",
        cols: &[("id", Id), ("name", Text(MEDIUM)), ("created_ms", Int), ("actor", Text(SHORT)), ("data", Json(BIG))],
    },
    Copied {
        table: "streams",
        cols: &[
            ("id", Id),
            ("start_ms", Int),
            ("end_ms", IntO),
            ("host", Text(MEDIUM)),
            ("port", Int),
            ("client_addr", TokO(SHORT)),
            ("tls", Flag),
            ("sni", TextO(MEDIUM)),
            ("alpn", TextO(SHORT)),
            ("source", Tok(SHORT)),
            ("actor_id", Text(SHORT)),
            ("bytes_to_server", Int),
            ("bytes_to_client", Int),
            ("chunk_count", Int),
            ("truncated", Flag),
            ("ended", TextO(SHORT)),
            ("error", TextO(TEXT)),
            ("replay_of", IntO),
        ],
    },
    Copied {
        table: "stream_chunks",
        cols: &[
            ("id", Id),
            ("stream_id", Int),
            ("ts_ms", Int),
            ("to_server", Flag),
            ("len", Int),
            ("stored_len", Int),
            ("data_hash", HashO),
        ],
    },
    Copied {
        table: "integration_deliveries",
        cols: &[
            ("id", Id),
            ("integration", Text(SHORT)),
            ("ts_ms", Int),
            ("kind", Tok(SHORT)),
            ("event", Tok(SHORT)),
            ("finding_id", IntO),
            ("status", Tok(SHORT)),
            ("http_status", IntO),
            ("attempts", Int),
            ("host", Text(MEDIUM)),
            ("detail", Text(MEDIUM)),
            ("actor", Text(SHORT)),
        ],
    },
];

/// Tables with their own copy code: `blobs` (decompressed, checked, stored again), `settings` (every row goes through
/// the caller's rule) and the audit tables (kept whole as a read-only segment).
pub const SPECIAL: &[&str] = &[
    "blobs",
    "settings",
    "audit_log",
    "audit_checkpoints",
    "imported_audit",
    "imported_audit_segments",
    "imported_audit_checkpoints",
];

/// Tables that are deliberately not copied, with why. A table of the schema that is in none of [`COPIED`],
/// [`SPECIAL`] and this list fails `every_table_is_covered`.
pub const SKIPPED: &[(&str, &str)] = &[
    ("scan_tasks", "live job state: a task that is running or paused would be resumed; the findings it made are kept"),
    (
        "workflow_runs",
        "live job state: a run waiting for approval would resume; the workflows themselves are kept, off",
    ),
    ("oast_payloads", "a payload token is a live credential for callbacks on this server; the interactions are kept"),
    ("oast_probes", "tokens of probes that wait for a callback; the interactions and findings are kept"),
    ("exchange_text", "the full-text index is derived data and is rebuilt by the indexer"),
    ("text_index_state", "state of the derived full-text index"),
    ("text_index_truncated", "state of the derived full-text index"),
    (
        "capture_origins",
        "per-uploader resume state of a capture upload: an import is a new project that nobody has uploaded to",
    ),
    ("capture_marks", "per-uploader high-water marks and counters of a capture upload: the same reason"),
    ("sqlite_sequence", "SQLite's own counters; rebuilt by the inserts"),
];

/// Shadow tables of the full-text index (they follow `exchange_text`).
fn is_index_shadow(name: &str) -> bool {
    matches!(
        name,
        "exchange_text_data"
            | "exchange_text_idx"
            | "exchange_text_content"
            | "exchange_text_docsize"
            | "exchange_text_config"
    )
}

// ---- quarantine --------------------------------------------------------------------------------------------------

/// One row of `sqlite_master`: type, name, table name, SQL.
pub type SchemaRow = (String, String, String, Option<String>);

fn schema_of(conn: &Connection) -> rusqlite::Result<Vec<SchemaRow>> {
    let mut stmt = conn.prepare("SELECT type, name, tbl_name, sql FROM sqlite_master ORDER BY type, name")?;
    let mut rows: Vec<SchemaRow> =
        stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))?.collect::<rusqlite::Result<_>>()?;
    // The text of the full-text index's own tables comes from SQLite's FTS5 module, whose wording may differ between
    // SQLite releases: they are compared by name only.
    for r in &mut rows {
        if is_index_shadow(&r.1) {
            r.3 = None;
        }
    }
    rows.sort();
    Ok(rows)
}

/// What `sqlite_master` holds at schema version `version`, from our own migrations.
pub fn expected_schema(version: usize) -> Result<Vec<SchemaRow>, String> {
    let conn = Connection::open_in_memory().map_err(|e| e.to_string())?;
    for sql in MIGRATIONS.iter().take(version) {
        conn.execute_batch(sql).map_err(|e| e.to_string())?;
    }
    schema_of(&conn).map_err(|e| e.to_string())
}

/// Checks the file's first page before SQLite opens it. Returns the page size.
fn check_header(path: &Path, limits: &RebuildLimits) -> Result<u64, ImportError> {
    let meta = std::fs::metadata(path).map_err(failed)?;
    if !meta.is_file() {
        return rejected("it is not a file");
    }
    let len = meta.len();
    if len > limits.max_file_bytes {
        return rejected(format!("the file is {len} bytes, more than the {} allowed", limits.max_file_bytes));
    }
    let mut head = [0u8; 100];
    let mut f = std::fs::File::open(path).map_err(failed)?;
    if f.read_exact(&mut head).is_err() {
        return rejected("it is too short to be a project file");
    }
    if &head[..16] != b"SQLite format 3\0" {
        return rejected(
            "it is not a project file (no SQLite header; a sealed file must be opened with its passphrase)",
        );
    }
    let raw_size = u16::from_be_bytes([head[16], head[17]]) as u64;
    let page_size = if raw_size == 1 { 65_536 } else { raw_size };
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return rejected("the page size in the header is not valid");
    }
    if head[18] > 2 || head[19] > 2 {
        return rejected("the header names a file format this build does not read");
    }
    if head[20] != 0 {
        return rejected("the header reserves space on every page (an extension's file)");
    }
    let enc = u32::from_be_bytes([head[56], head[57], head[58], head[59]]);
    if enc != 1 {
        return rejected("the text encoding is not UTF-8");
    }
    let pages = u32::from_be_bytes([head[28], head[29], head[30], head[31]]) as u64;
    if pages == 0 || len % page_size != 0 || pages != len / page_size {
        return rejected(format!(
            "the header says {pages} pages of {page_size} bytes but the file is {len} bytes (the page count is wrong)"
        ));
    }
    Ok(page_size)
}

fn uri_of(path: &Path) -> Result<String, ImportError> {
    let abs = std::fs::canonicalize(path).map_err(failed)?;
    let s = abs.to_str().ok_or_else(|| failed("the path is not valid text"))?;
    let mut out = String::from("file:");
    for b in s.bytes() {
        match b {
            b'/' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            b if b.is_ascii_alphanumeric() => out.push(b as char),
            b => out.push_str(&format!("%{b:02X}")),
        }
    }
    out.push_str("?immutable=1");
    Ok(out)
}

/// Opens the source as hostile: read-only, immutable, defensive, no triggers or views, tight limits.
fn open_quarantine(path: &Path) -> Result<Connection, ImportError> {
    use rusqlite::config::DbConfig;
    use rusqlite::limits::Limit;
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(uri_of(path)?, flags).map_err(|e| ImportError::Rejected(e.to_string()))?;
    let cfg = |c: DbConfig, on: bool| conn.set_db_config(c, on).map_err(failed);
    cfg(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)?;
    cfg(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)?;
    cfg(DbConfig::SQLITE_DBCONFIG_ENABLE_TRIGGER, false)?;
    cfg(DbConfig::SQLITE_DBCONFIG_ENABLE_VIEW, false)?;
    conn.pragma_update(None, "query_only", "ON").map_err(failed)?;
    conn.pragma_update(None, "trusted_schema", "OFF").map_err(failed)?;
    let lim = |l: Limit, v: i32| conn.set_limit(l, v).map(drop).map_err(failed);
    lim(Limit::SQLITE_LIMIT_LENGTH, 1_100_000_000)?;
    lim(Limit::SQLITE_LIMIT_SQL_LENGTH, 1_000_000)?;
    lim(Limit::SQLITE_LIMIT_COLUMN, 64)?;
    lim(Limit::SQLITE_LIMIT_EXPR_DEPTH, 50)?;
    lim(Limit::SQLITE_LIMIT_COMPOUND_SELECT, 10)?;
    lim(Limit::SQLITE_LIMIT_ATTACHED, 0)?;
    lim(Limit::SQLITE_LIMIT_VARIABLE_NUMBER, 100)?;
    lim(Limit::SQLITE_LIMIT_TRIGGER_DEPTH, 0)?;
    lim(Limit::SQLITE_LIMIT_FUNCTION_ARG, 16)?;
    Ok(conn)
}

fn sqlite_err(what: &str, e: rusqlite::Error) -> ImportError {
    ImportError::Rejected(format!("{what}: {e}"))
}

/// The columns of `table` in the source.
fn columns_of(conn: &Connection, table: &str) -> Result<Vec<String>, ImportError> {
    let mut stmt =
        conn.prepare(&format!("SELECT name FROM pragma_table_info('{table}')")).map_err(|e| sqlite_err(table, e))?;
    stmt.query_map([], |r| r.get::<_, String>(0))
        .map_err(|e| sqlite_err(table, e))?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| sqlite_err(table, e))
}

fn has_table(conn: &Connection, table: &str) -> bool {
    conn.query_row("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1", [table], |_| Ok(())).is_ok()
}

// ---- the rebuild -------------------------------------------------------------------------------------------------

struct Ctx<'a> {
    opts: &'a RebuildOptions<'a>,
    inert: Vec<String>,
}

fn idx(names: &[&str], n: &str) -> Option<usize> {
    names.iter().position(|x| *x == n)
}

fn set(names: &[&str], row: &mut [Value], n: &str, v: Value) {
    if let Some(i) = idx(names, n) {
        row[i] = v;
    }
}

/// Row-level rules: what a row says that would act, made inert; `Ok(false)` leaves the row out.
fn fix_row(table: &str, names: &[&str], row: &mut [Value], ctx: &mut Ctx<'_>) -> Result<bool, String> {
    let by = Value::Text(ctx.opts.imported_by.to_string());
    match table {
        "identities" => {
            set(names, row, "created_by", by);
            set(names, row, "status", Value::Text("unknown".into()));
        }
        "scan_schedules" => {
            set(names, row, "created_by", by);
            if idx(names, "enabled").is_some_and(|i| row[i] == Value::Integer(1)) {
                ctx.inert.push("a scan schedule that was on is off".into());
            }
            set(names, row, "enabled", Value::Integer(0));
            if let Some(i) = idx(names, "data")
                && let Value::Text(t) = &row[i]
                && let Ok(mut v) = serde_json::from_str::<serde_json::Value>(t)
                && let Some(o) = v.as_object_mut()
            {
                if o.contains_key("enabled") {
                    o.insert("enabled".into(), false.into());
                }
                if o.contains_key("created_by") {
                    o.insert("created_by".into(), ctx.opts.imported_by.into());
                }
                row[i] = Value::Text(v.to_string());
            }
        }
        "approvals" => {
            // An approval that is pending or granted would let an action through: only history is kept.
            let live = idx(names, "status")
                .is_some_and(|i| matches!(&row[i], Value::Text(s) if s == "pending" || s == "approved"));
            if live {
                set(names, row, "status", Value::Text("denied".into()));
                set(names, row, "decided_by", by);
                set(names, row, "decided_ms", Value::Integer(ctx.opts.now_ms));
                ctx.inert.push("approvals that were pending or granted are denied".into());
            }
            for n in ["requested_user", "requested_token", "requested_role"] {
                set(names, row, n, Value::Null);
            }
        }
        "ai_scans" => {
            let running = idx(names, "status")
                .is_some_and(|i| matches!(&row[i], Value::Text(s) if s == "running" || s == "stopping"));
            if running {
                set(names, row, "status", Value::Text("failed".into()));
                set(names, row, "error", Value::Text("the project was imported while this scan was running".into()));
                ctx.inert.push("AI scans that were running are marked failed".into());
            }
        }
        "comments" => {
            // Nobody of the new server is the author of what a file says: the account is gone, the name stays as a label
            // that says it was imported, and the people it mentioned are not notified of anything.
            set(names, row, "author_user", Value::Null);
            set(names, row, "mentions", Value::Text("[]".into()));
            for n in ["author_name", "deleted_by"] {
                if let Some(i) = idx(names, n)
                    && let Value::Text(t) = &row[i]
                {
                    row[i] = Value::Text(imported_label(t));
                }
            }
            let (kind, id) = (idx(names, "target_kind").map(|i| &row[i]), idx(names, "target_id").map(|i| &row[i]));
            if let (Some(Value::Text(k)), Some(Value::Integer(id))) = (kind, id)
                && k != "issue"
                && *id < 1
            {
                return Err(format!("comments: a comment on a {k} must name it by a positive id"));
            }
        }
        "assignments" => {
            // Nobody of this server holds what a file says someone held: the account goes, the state starts again, and
            // the old handle stays only as a label that says it was imported.
            set(names, row, "assignee_user", Value::Null);
            set(names, row, "state", Value::Text("open".into()));
            for n in ["assignee_name", "assigned_by"] {
                if let Some(i) = idx(names, n)
                    && let Value::Text(t) = &row[i]
                    && !t.is_empty()
                {
                    row[i] = Value::Text(imported_label(t));
                }
            }
            ctx.inert.push("assignments are copied unassigned and open".into());
        }
        "comment_revisions" => {
            if let Some(i) = idx(names, "actor")
                && let Value::Text(t) = &row[i]
            {
                row[i] = Value::Text(imported_label(t));
            }
        }
        _ => {}
    }
    Ok(true)
}

/// A name from a file, as a label that says where it came from (`alice (imported)`), at most 256 bytes.
fn imported_label(name: &str) -> String {
    const MARK: &str = " (imported)";
    if name.ends_with(MARK) {
        return name.to_string();
    }
    let mut keep = (SHORT - MARK.len()).min(name.len());
    while !name.is_char_boundary(keep) {
        keep -= 1;
    }
    format!("{}{MARK}", &name[..keep])
}

/// An assignment of a finding or Organizer item the file does not have names nothing: it is left out.
fn drop_orphan_assignments(dst: &Connection) -> Result<(), ImportError> {
    dst.execute(
        "DELETE FROM assignments WHERE
           (target_kind = 'finding' AND target_id NOT IN (SELECT id FROM findings))
           OR (target_kind = 'organizer' AND target_id NOT IN (SELECT id FROM organizer))",
        [],
    )
    .map_err(dest_error)?;
    Ok(())
}

/// The revisions of every comment run 1, 2, 3 without a gap and end at the comment's own revision number. A comment with
/// no revisions at all is fine: an export without secrets drops them.
fn check_comment_chains(dst: &Connection) -> Result<(), ImportError> {
    let mut stmt = dst
        .prepare(
            "SELECT r.comment_id, count(*), min(r.revision), max(r.revision), c.revision
             FROM comment_revisions r LEFT JOIN comments c ON c.id = r.comment_id GROUP BY r.comment_id",
        )
        .map_err(failed)?;
    let mut rows = stmt.query([]).map_err(failed)?;
    while let Some(r) = rows.next().map_err(failed)? {
        let (id, n, lo, hi): (i64, i64, i64, i64) = (
            r.get(0).map_err(failed)?,
            r.get(1).map_err(failed)?,
            r.get(2).map_err(failed)?,
            r.get(3).map_err(failed)?,
        );
        let head: Option<i64> = r.get(4).map_err(failed)?;
        let Some(head) = head else {
            return rejected(format!("comment_revisions: revisions of comment {id}, which the file does not have"));
        };
        if lo != 1 || hi != n {
            return rejected(format!("comment {id}: its revisions are not numbered 1 to {n} without a gap"));
        }
        if head != n {
            return rejected(format!("comment {id}: it says revision {head} but the file has {n} revisions of it"));
        }
    }
    Ok(())
}

fn copy_table(src: &Connection, dst: &Connection, spec: &Copied, ctx: &mut Ctx<'_>) -> Result<u64, ImportError> {
    if !has_table(src, spec.table) {
        return Ok(0);
    }
    let have = columns_of(src, spec.table)?;
    let cols: Vec<(&str, Kind)> = spec.cols.iter().copied().filter(|(n, _)| have.iter().any(|h| h == n)).collect();
    let names: Vec<&str> = cols.iter().map(|c| c.0).collect();
    let select = format!("SELECT {} FROM {}", names.join(", "), spec.table);
    let insert = format!(
        "INSERT INTO {} ({}) VALUES ({})",
        spec.table,
        names.join(", "),
        (1..=names.len()).map(|i| format!("?{i}")).collect::<Vec<_>>().join(", ")
    );
    let mut read = src.prepare(&select).map_err(|e| sqlite_err(spec.table, e))?;
    let mut write = dst.prepare(&insert).map_err(failed)?;
    let mut rows = read.query([]).map_err(|e| sqlite_err(spec.table, e))?;
    let mut n = 0u64;
    while let Some(r) = rows.next().map_err(|e| sqlite_err(spec.table, e))? {
        let mut row: Vec<Value> = Vec::with_capacity(cols.len());
        for (i, (name, kind)) in cols.iter().enumerate() {
            let v = r.get_ref(i).map_err(|e| sqlite_err(spec.table, e))?;
            row.push(
                kind.check(v).map_err(|why| {
                    ImportError::Rejected(format!("{} row {}: column {name}: {why}", spec.table, n + 1))
                })?,
            );
        }
        if !fix_row(spec.table, &names, &mut row, ctx).map_err(ImportError::Rejected)? {
            continue;
        }
        write.execute(params_from_iter(row.iter())).map_err(dest_error)?;
        n += 1;
    }
    Ok(n)
}

fn dest_error(e: rusqlite::Error) -> ImportError {
    if matches!(&e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DiskFull) {
        return ImportError::Rejected("the file holds more than the project's size limit allows".into());
    }
    if matches!(&e, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::ConstraintViolation) {
        return ImportError::Rejected(format!("a row breaks a constraint of the schema: {e}"));
    }
    failed(e)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// A plausible project id to record: letters, digits, `-`, `_`, at most 64 characters.
fn plausible_id(s: &str) -> Option<String> {
    (!s.is_empty() && s.len() <= 64 && s.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_'))
        .then(|| s.to_string())
}

/// The hashes the copied tables refer to.
fn referenced_hashes(src: &Connection) -> Result<std::collections::HashSet<[u8; 32]>, ImportError> {
    let mut set = std::collections::HashSet::new();
    let queries = [
        ("exchanges", "req_hash"),
        ("exchanges", "resp_hash"),
        ("exchanges", "req_orig_hash"),
        ("exchanges", "resp_deliv_hash"),
        ("stream_chunks", "data_hash"),
    ];
    for (table, col) in queries {
        if !has_table(src, table) || !columns_of(src, table)?.iter().any(|c| c == col) {
            continue;
        }
        let mut stmt = src
            .prepare(&format!("SELECT {col} FROM {table} WHERE {col} IS NOT NULL"))
            .map_err(|e| sqlite_err(table, e))?;
        let mut rows = stmt.query([]).map_err(|e| sqlite_err(table, e))?;
        while let Some(r) = rows.next().map_err(|e| sqlite_err(table, e))? {
            match r.get_ref(0).map_err(|e| sqlite_err(table, e))? {
                ValueRef::Blob(b) if b.len() == 32 => {
                    let mut h = [0u8; 32];
                    h.copy_from_slice(b);
                    set.insert(h);
                }
                _ => return rejected(format!("{table}.{col} holds something that is not a 32-byte hash")),
            }
        }
    }
    Ok(set)
}

/// Copies the blobs that something refers to: decompressed within the bounds, checked against hash and length, and
/// stored again. Returns (blobs copied, unreferenced blobs left out, decompressed bytes).
fn copy_blobs(src: &Connection, dst: &Connection, limits: &RebuildLimits) -> Result<(u64, u64, u64), ImportError> {
    let wanted = referenced_hashes(src)?;
    if !has_table(src, "blobs") {
        return if wanted.is_empty() { Ok((0, 0, 0)) } else { rejected("rows refer to blobs but the file has none") };
    }
    let mut read = src.prepare("SELECT hash, raw_len, zstd_data FROM blobs").map_err(|e| sqlite_err("blobs", e))?;
    let mut write = dst.prepare("INSERT INTO blobs (hash, raw_len, zstd_data) VALUES (?1, ?2, ?3)").map_err(failed)?;
    let mut rows = read.query([]).map_err(|e| sqlite_err("blobs", e))?;
    let (mut copied, mut left_out, mut total) = (0u64, 0u64, 0u64);
    let mut found = std::collections::HashSet::new();
    while let Some(r) = rows.next().map_err(|e| sqlite_err("blobs", e))? {
        let hash = match r.get_ref(0).map_err(|e| sqlite_err("blobs", e))? {
            ValueRef::Blob(b) if b.len() == 32 => {
                let mut h = [0u8; 32];
                h.copy_from_slice(b);
                h
            }
            _ => return rejected("a blob's key is not a 32-byte hash"),
        };
        if !wanted.contains(&hash) {
            left_out += 1;
            continue;
        }
        let raw_len = match r.get_ref(1).map_err(|e| sqlite_err("blobs", e))? {
            ValueRef::Integer(i) if i >= 0 => i as u64,
            _ => return rejected(format!("blob {}: the length is not a number", hex(&hash))),
        };
        if raw_len > limits.max_blob_raw {
            return rejected(format!(
                "blob {}: {raw_len} bytes decompressed is over the limit of {}",
                hex(&hash),
                limits.max_blob_raw
            ));
        }
        total = total.saturating_add(raw_len);
        if total > limits.max_total_raw {
            return rejected(format!("the blobs decompress to more than {} bytes in all", limits.max_total_raw));
        }
        let comp = match r.get_ref(2).map_err(|e| sqlite_err("blobs", e))? {
            ValueRef::Blob(b) => b,
            _ => return rejected(format!("blob {}: the data is not a blob", hex(&hash))),
        };
        // Bounded as it is read: never more than the declared length (plus one byte to see an overrun).
        let mut dec = zstd::stream::Decoder::new(comp)
            .map_err(|_| ImportError::Rejected(format!("blob {} is not zstd data", hex(&hash))))?;
        dec.window_log_max(27).map_err(failed)?;
        let mut raw = Vec::with_capacity(raw_len.min(1 << 20) as usize);
        (&mut dec)
            .take(raw_len + 1)
            .read_to_end(&mut raw)
            .map_err(|_| ImportError::Rejected(format!("blob {} does not decompress", hex(&hash))))?;
        if raw.len() as u64 != raw_len {
            return rejected(format!("blob {}: the data is not as long as its declared length", hex(&hash)));
        }
        if blake3::hash(&raw).as_bytes() != &hash {
            return rejected(format!("blob {}: the data does not match its hash", hex(&hash)));
        }
        let again = zstd::encode_all(raw.as_slice(), 3).map_err(failed)?;
        write.execute((hash.as_slice(), raw_len as i64, again)).map_err(dest_error)?;
        found.insert(hash);
        copied += 1;
    }
    if found.len() != wanted.len() {
        return rejected("rows refer to blobs the file does not contain");
    }
    Ok((copied, left_out, total))
}

fn audit_kinds() -> Cols {
    &[
        ("seq", Id),
        ("ts_ms", Int),
        ("actor", Text(SHORT)),
        ("action", Text(SHORT)),
        ("detail", Raw(4 * 1024 * 1024)),
        ("decision", Text(SHORT)),
        ("prev_hash", Hash),
        ("hash", Hash),
        ("version", Int),
        ("principal_kind", TokO(SHORT)),
        ("user_id", TextO(SHORT)),
        ("token_id", TextO(SHORT)),
        ("project_id", TextO(SHORT)),
        ("session_id", TextO(SHORT)),
        ("client_addr", TextO(SHORT)),
        ("mac", HashO),
    ]
}

/// Reads an audit table (`audit_log` or one segment of `imported_audit`) as validated records.
fn read_audit(src: &Connection, table: &str, segment: Option<i64>) -> Result<Vec<AuditRecord>, ImportError> {
    let have = columns_of(src, table)?;
    let cols: Vec<(&str, Kind)> = audit_kinds().iter().copied().filter(|(n, _)| have.iter().any(|h| h == n)).collect();
    let names: Vec<&str> = cols.iter().map(|c| c.0).collect();
    let filter = segment.map(|s| format!(" WHERE segment = {s}")).unwrap_or_default();
    let mut stmt = src
        .prepare(&format!("SELECT {} FROM {table}{filter} ORDER BY seq", names.join(", ")))
        .map_err(|e| sqlite_err(table, e))?;
    let mut rows = stmt.query([]).map_err(|e| sqlite_err(table, e))?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().map_err(|e| sqlite_err(table, e))? {
        let mut v: Vec<Value> = Vec::new();
        for (i, (name, kind)) in cols.iter().enumerate() {
            let x = r.get_ref(i).map_err(|e| sqlite_err(table, e))?;
            v.push(kind.check(x).map_err(|why| {
                ImportError::Rejected(format!("{table} record {}: column {name}: {why}", out.len() + 1))
            })?);
        }
        let get = |n: &str| idx(&names, n).map(|i| v[i].clone());
        let text = |n: &str| match get(n) {
            Some(Value::Text(s)) => Some(s),
            _ => None,
        };
        let int = |n: &str| match get(n) {
            Some(Value::Integer(i)) => i,
            _ => 0,
        };
        let blob = |n: &str| match get(n) {
            Some(Value::Blob(b)) => Some(b),
            _ => None,
        };
        let version = int("version");
        if !(1..=2).contains(&version) && have.iter().any(|h| h == "version") {
            return rejected(format!(
                "{table} record {}: an audit record version this build does not know",
                int("seq")
            ));
        }
        out.push(AuditRecord {
            seq: int("seq"),
            ts_ms: int("ts_ms"),
            actor: text("actor").unwrap_or_default(),
            action: text("action").unwrap_or_default(),
            detail: text("detail").unwrap_or_default(),
            decision: text("decision").unwrap_or_default(),
            prev_hash: blob("prev_hash").unwrap_or_default(),
            hash: blob("hash").unwrap_or_default(),
            version: if have.iter().any(|h| h == "version") { version as u8 } else { 1 },
            principal_kind: text("principal_kind"),
            user_id: text("user_id"),
            token_id: text("token_id"),
            project_id: text("project_id"),
            session_id: text("session_id"),
            client_addr: text("client_addr"),
            mac: blob("mac"),
        });
    }
    Ok(out)
}

fn read_checkpoints(
    src: &Connection,
    table: &str,
    segment: Option<i64>,
) -> Result<Vec<(i64, i64, String)>, ImportError> {
    if !has_table(src, table) {
        return Ok(Vec::new());
    }
    let filter = segment.map(|s| format!(" WHERE segment = {s}")).unwrap_or_default();
    let mut stmt = src
        .prepare(&format!("SELECT seq, ts_ms, body FROM {table}{filter} ORDER BY seq"))
        .map_err(|e| sqlite_err(table, e))?;
    let mut rows = stmt.query([]).map_err(|e| sqlite_err(table, e))?;
    let mut out = Vec::new();
    while let Some(r) = rows.next().map_err(|e| sqlite_err(table, e))? {
        let seq = Id.check(r.get_ref(0).map_err(|e| sqlite_err(table, e))?).map_err(ImportError::Rejected)?;
        let ts = Int.check(r.get_ref(1).map_err(|e| sqlite_err(table, e))?).map_err(ImportError::Rejected)?;
        let body = Json(TEXT).check(r.get_ref(2).map_err(|e| sqlite_err(table, e))?).map_err(ImportError::Rejected)?;
        if let (Value::Integer(a), Value::Integer(b), Value::Text(c)) = (seq, ts, body) {
            out.push((a, b, c));
        }
    }
    Ok(out)
}

fn read_source_audit(src: &Connection, project_id: Option<String>) -> Result<SourceAudit, ImportError> {
    let mut audit = SourceAudit { project_id, ..Default::default() };
    if has_table(src, "audit_log") {
        audit.records = read_audit(src, "audit_log", None)?;
    }
    audit.checkpoints = read_checkpoints(src, "audit_checkpoints", None)?;
    if has_table(src, "imported_audit_segments") {
        let mut stmt = src
            .prepare("SELECT segment, original_project_id, imported_ms, source_sha256 FROM imported_audit_segments ORDER BY segment")
            .map_err(|e| sqlite_err("imported_audit_segments", e))?;
        let metas: Vec<(Value, Value, Value, Value)> = stmt
            .query_map([], |r| {
                let t = "imported_audit_segments";
                let c = |i: usize, k: Kind| {
                    k.check(r.get_ref(i)?).map_err(|e| rusqlite::Error::InvalidParameterName(format!("{t}: {e}")))
                };
                Ok((c(0, Id)?, c(1, TokO(SHORT))?, c(2, Int)?, c(3, Tok(SHORT))?))
            })
            .map_err(|e| sqlite_err("imported_audit_segments", e))?
            .collect::<rusqlite::Result<_>>()
            .map_err(|e| ImportError::Rejected(e.to_string()))?;
        for (seg, orig, at, sha) in metas {
            let (Value::Integer(segment), Value::Integer(imported_ms), Value::Text(source_sha256)) = (seg, at, sha)
            else {
                continue;
            };
            let original_project_id = match orig {
                Value::Text(s) => Some(s),
                _ => None,
            };
            audit.carried.push(SourceSegment {
                segment,
                original_project_id,
                imported_ms,
                source_sha256,
                records: read_audit(src, "imported_audit", Some(segment))?,
                checkpoints: read_checkpoints(src, "imported_audit_checkpoints", Some(segment))?,
            });
        }
    }
    Ok(audit)
}

fn write_audit(
    dst: &Connection,
    segment: i64,
    records: &[AuditRecord],
    checkpoints: &[(i64, i64, String)],
) -> Result<(), ImportError> {
    let mut w = dst
        .prepare(
            "INSERT INTO imported_audit (segment, seq, ts_ms, actor, action, detail, decision, prev_hash, hash, version,
                principal_kind, user_id, token_id, project_id, session_id, client_addr, mac)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17)",
        )
        .map_err(failed)?;
    for r in records {
        w.execute(rusqlite::params![
            segment,
            r.seq,
            r.ts_ms,
            r.actor,
            r.action,
            r.detail,
            r.decision,
            r.prev_hash,
            r.hash,
            r.version,
            r.principal_kind,
            r.user_id,
            r.token_id,
            r.project_id,
            r.session_id,
            r.client_addr,
            r.mac
        ])
        .map_err(dest_error)?;
    }
    for (seq, ts, body) in checkpoints {
        dst.execute(
            "INSERT INTO imported_audit_checkpoints (segment, seq, ts_ms, body) VALUES (?1, ?2, ?3, ?4)",
            rusqlite::params![segment, seq, ts, body],
        )
        .map_err(dest_error)?;
    }
    Ok(())
}

/// Rebuilds the project file `src` as a new project file at `dest` (which must not exist). On any error `dest` is
/// removed. See the module documentation for what is checked, copied, dropped and made inert.
pub fn rebuild_project(src: &Path, dest: &Path, opts: &RebuildOptions<'_>) -> Result<RebuildReport, ImportError> {
    if dest.exists() {
        return Err(failed(format!("{} exists already", dest.display())));
    }
    let made = rebuild_inner(src, dest, opts);
    if made.is_err() {
        for p in [dest.to_path_buf(), dest.with_extension("pmproj-wal"), dest.with_extension("pmproj-shm")] {
            let _ = std::fs::remove_file(p);
        }
        for suffix in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", dest.display()));
        }
    }
    made
}

fn rebuild_inner(src: &Path, dest: &Path, opts: &RebuildOptions<'_>) -> Result<RebuildReport, ImportError> {
    let limits = opts.limits;
    check_header(src, &limits)?;
    let q = open_quarantine(src)?;
    let watchdog = Watchdog::start(&q, limits.max_time);
    let result = rebuild_rest(&q, dest, opts, limits);
    if result.is_err() && watchdog.fired() {
        return rejected(format!(
            "the import ran out of time ({} seconds): the file is too large or too slow to check",
            limits.max_time.as_secs().max(1)
        ));
    }
    result
}

/// Interrupts a connection once a time limit is up, and keeps interrupting it (a statement that starts after one
/// interrupt is not affected by it) until it is dropped.
struct Watchdog {
    state: std::sync::Arc<(std::sync::Mutex<bool>, std::sync::Condvar)>,
    fired: std::sync::Arc<std::sync::atomic::AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Watchdog {
    fn start(conn: &Connection, limit: std::time::Duration) -> Self {
        use std::sync::atomic::Ordering;
        let handle = conn.get_interrupt_handle();
        let state = std::sync::Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
        let fired = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (st, flag) = (state.clone(), fired.clone());
        let thread = std::thread::spawn(move || {
            let (lock, cv) = &*st;
            let start = std::time::Instant::now();
            let mut done = lock.lock().unwrap_or_else(|e| e.into_inner());
            while !*done {
                let left = limit.saturating_sub(start.elapsed());
                if left.is_zero() {
                    flag.store(true, Ordering::SeqCst);
                    handle.interrupt();
                    let (d, _) =
                        cv.wait_timeout(done, std::time::Duration::from_millis(5)).unwrap_or_else(|e| e.into_inner());
                    done = d;
                } else {
                    let (d, _) = cv.wait_timeout(done, left).unwrap_or_else(|e| e.into_inner());
                    done = d;
                }
            }
        });
        Self { state, fired, thread: Some(thread) }
    }

    fn fired(&self) -> bool {
        self.fired.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for Watchdog {
    fn drop(&mut self) {
        *self.state.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.state.1.notify_all();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn rebuild_rest(
    q: &Connection,
    dest: &Path,
    opts: &RebuildOptions<'_>,
    limits: RebuildLimits,
) -> Result<RebuildReport, ImportError> {
    // The schema, before anything is read.
    let version: i64 =
        q.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(|e| sqlite_err("user_version", e))?;
    let version = usize::try_from(version).unwrap_or(usize::MAX);
    if version == 0 {
        return rejected("the file has no schema version: it is not a project file");
    }
    if version > MIGRATIONS.len() {
        return rejected(format!(
            "the file was made by a newer release (schema {version}; this build knows {})",
            MIGRATIONS.len()
        ));
    }
    let found = schema_of(q).map_err(|e| sqlite_err("the schema cannot be read", e))?;
    let want = expected_schema(version).map_err(failed)?;
    if found != want {
        let extra: Vec<String> =
            found.iter().filter(|r| !want.contains(r)).map(|r| format!("{} {}", r.0, r.1)).collect();
        let missing: Vec<String> =
            want.iter().filter(|r| !found.contains(r)).map(|r| format!("{} {}", r.0, r.1)).collect();
        return rejected(format!(
            "the schema is not the one this release makes at version {version} (unexpected: [{}]; missing or changed: [{}])",
            extra.join(", "),
            missing.join(", ")
        ));
    }
    let verdict: String =
        q.pragma_query_value(None, "quick_check", |r| r.get(0)).map_err(|e| sqlite_err("integrity check", e))?;
    if verdict != "ok" {
        return rejected(format!("the file is damaged: {verdict}"));
    }

    // The new file, made by our own migrations.
    let mut store = Store::open(dest).map_err(failed)?;
    store.conn.pragma_update(None, "foreign_keys", "OFF").map_err(failed)?;
    if let Some(max) = limits.max_dest_bytes {
        store.set_max_bytes(Some(max)).map_err(failed)?;
    }
    let dst = &store.conn;
    let mut ctx = Ctx { opts, inert: Vec::new() };
    let mut report = RebuildReport { source_version: version, ..Default::default() };

    let original = if has_table(q, "settings") {
        q.query_row("SELECT value FROM settings WHERE key = 'project_id'", [], |r| {
            r.get_ref(0).map(|v| match v {
                ValueRef::Text(b) => std::str::from_utf8(b).ok().and_then(plausible_id),
                _ => None,
            })
        })
        .unwrap_or(None)
    } else {
        None
    };
    report.original_project_id = original.clone();

    // The audit data is read and checked first: a file whose own record of what happened does not hold is refused.
    let audit = read_source_audit(q, original.clone())?;
    (opts.audit)(&audit).map_err(ImportError::Rejected)?;

    dst.execute_batch("BEGIN IMMEDIATE").map_err(failed)?;
    let body = (|| -> Result<(), ImportError> {
        // Settings: every row goes through the caller's rule; only the keys it keeps get in.
        if has_table(q, "settings") {
            let mut stmt = q.prepare("SELECT key, value FROM settings").map_err(|e| sqlite_err("settings", e))?;
            let mut rows = stmt.query([]).map_err(|e| sqlite_err("settings", e))?;
            let mut kept = 0u64;
            while let Some(r) = rows.next().map_err(|e| sqlite_err("settings", e))? {
                let key = match Kind::Text(SHORT).check(r.get_ref(0).map_err(|e| sqlite_err("settings", e))?) {
                    Ok(Value::Text(k)) if !k.is_empty() => k,
                    _ => return rejected("settings: a key that is empty, too long or not text"),
                };
                let value = match Kind::Raw(BIG).check(r.get_ref(1).map_err(|e| sqlite_err("settings", e))?) {
                    Ok(Value::Text(v)) => v,
                    Ok(_) => String::new(),
                    Err(why) => return rejected(format!("settings: {key}: {why}")),
                };
                match (opts.setting)(&key, &value) {
                    SettingVerdict::Keep => {
                        dst.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)", (&key, &value))
                            .map_err(dest_error)?;
                        kept += 1;
                    }
                    SettingVerdict::Inert(new, note) => {
                        dst.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?1, ?2)", (&key, &new))
                            .map_err(dest_error)?;
                        report.inert.push(format!("setting {key}: {note}"));
                        kept += 1;
                    }
                    SettingVerdict::Drop(why) => report.dropped_settings.push(format!("{key}: {why}")),
                }
            }
            report.rows.push(("settings".into(), kept));
        }
        // The new project's own identity; the original is only recorded.
        dst.execute("INSERT OR REPLACE INTO settings (key, value) VALUES ('project_id', ?1)", [opts.new_project_id])
            .map_err(dest_error)?;
        dst.execute(
            "INSERT OR REPLACE INTO settings (key, value) VALUES ('imported_from', ?1)",
            [original.as_deref().unwrap_or("unknown")],
        )
        .map_err(dest_error)?;

        let (copied, left_out, raw) = copy_blobs(q, dst, &limits)?;
        report.rows.push(("blobs".into(), copied));
        report.unreferenced_blobs = left_out;
        report.raw_bytes = raw;
        for spec in COPIED {
            let n = copy_table(q, dst, spec, &mut ctx)?;
            if spec.table == "exchanges" {
                report.exchanges = n;
            }
            report.rows.push((spec.table.into(), n));
        }
        check_comment_chains(dst)?;
        drop_orphan_assignments(dst)?;

        // The audit segments: earlier ones the source carried keep their numbers; this one is the next.
        let mut next = 1;
        for seg in &audit.carried {
            dst.execute(
                "INSERT INTO imported_audit_segments (segment, original_project_id, imported_ms, source_sha256, records, head)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    seg.segment,
                    seg.original_project_id,
                    seg.imported_ms,
                    seg.source_sha256,
                    seg.records.len() as i64,
                    seg.records.last().map(|r| hex(&r.hash)).unwrap_or_default()
                ],
            )
            .map_err(dest_error)?;
            write_audit(dst, seg.segment, &seg.records, &seg.checkpoints)?;
            report.carried_segments.push(seg.segment);
            next = next.max(seg.segment + 1);
        }
        if let Some(last) = audit.records.last() {
            report.segment = next;
            report.audit_records = audit.records.len() as u64;
            report.audit_head = hex(&last.hash);
            dst.execute(
                "INSERT INTO imported_audit_segments (segment, original_project_id, imported_ms, source_sha256, records, head)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                rusqlite::params![
                    next,
                    original,
                    opts.now_ms,
                    opts.source_sha256,
                    audit.records.len() as i64,
                    report.audit_head
                ],
            )
            .map_err(dest_error)?;
            write_audit(dst, next, &audit.records, &audit.checkpoints)?;
        }
        Ok(())
    })();
    if let Err(e) = body {
        let _ = dst.execute_batch("ROLLBACK");
        return Err(e);
    }
    dst.execute_batch("COMMIT").map_err(dest_error)?;

    // Every reference must land on a row this file has.
    let violations: i64 =
        dst.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0)).map_err(failed)?;
    if violations > 0 {
        return rejected(format!("{violations} rows refer to rows the file does not have"));
    }
    store.conn.pragma_update(None, "foreign_keys", "ON").map_err(failed)?;
    report.skipped = SKIPPED.iter().map(|(t, why)| format!("{t}: {why}")).collect();
    report.inert.append(&mut ctx.inert);
    report.inert.sort();
    report.inert.dedup();
    store.checkpoint_truncate().map_err(failed)?;
    drop(store);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", dest.display()));
    }
    report.bytes = std::fs::metadata(dest).map(|m| m.len()).unwrap_or(0);
    Ok(report)
}

// ---- reading the imported segments of an open project ------------------------------------------------------------

/// One imported audit segment as stored.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredSegment {
    pub segment: i64,
    pub original_project_id: Option<String>,
    pub imported_ms: i64,
    pub source_sha256: String,
    pub records: i64,
    pub head: String,
}

impl Store {
    /// The imported audit segments of this project, oldest first.
    pub fn imported_segments(&self) -> anyhow::Result<Vec<StoredSegment>> {
        let mut stmt = self.conn.prepare(
            "SELECT segment, original_project_id, imported_ms, source_sha256, records, head
             FROM imported_audit_segments ORDER BY segment",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(StoredSegment {
                segment: r.get(0)?,
                original_project_id: r.get(1)?,
                imported_ms: r.get(2)?,
                source_sha256: r.get(3)?,
                records: r.get(4)?,
                head: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The records of one imported segment, in order.
    pub fn imported_audit_records(&self, segment: i64) -> anyhow::Result<Vec<AuditRecord>> {
        let mut stmt = self
            .conn
            .prepare(&format!("SELECT {} FROM imported_audit WHERE segment = ?1 ORDER BY seq", Self::AUDIT_COLUMNS))?;
        let rows = stmt.query_map([segment], Self::audit_from_row)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The signed checkpoints one imported segment carried: `(seq, ts_ms, JSON)`.
    pub fn imported_audit_checkpoints(&self, segment: i64) -> anyhow::Result<Vec<(i64, i64, String)>> {
        let mut stmt = self
            .conn
            .prepare("SELECT seq, ts_ms, body FROM imported_audit_checkpoints WHERE segment = ?1 ORDER BY seq")?;
        let rows = stmt.query_map([segment], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    /// Every table of the current schema is copied, handled specially or skipped on purpose, and every copied table's
    /// columns are exactly the schema's: a migration that adds a table or a column fails here until the import
    /// is taught about it (ADR-0023 section 8).
    #[test]
    fn every_table_is_covered() {
        let conn = Connection::open_in_memory().unwrap();
        for sql in MIGRATIONS {
            conn.execute_batch(sql).unwrap();
        }
        let mut stmt = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").unwrap();
        let tables: BTreeSet<String> = stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
        let known: BTreeSet<String> = COPIED
            .iter()
            .map(|c| c.table.to_string())
            .chain(SPECIAL.iter().map(|s| s.to_string()))
            .chain(SKIPPED.iter().map(|s| s.0.to_string()))
            .collect();
        let uncovered: Vec<&String> = tables.iter().filter(|t| !known.contains(*t) && !is_index_shadow(t)).collect();
        assert!(
            uncovered.is_empty(),
            "tables the project import does not know: {uncovered:?}. Add each to COPIED (with a typed column list), SPECIAL \
             or SKIPPED (with the reason) in crates/pm-store/src/import.rs"
        );
        let stale: Vec<&String> = known.iter().filter(|t| !tables.contains(*t)).collect();
        assert!(stale.is_empty(), "the import names tables the schema no longer has: {stale:?}");
        for c in COPIED {
            let have: BTreeSet<String> = columns_of(&conn, c.table).unwrap().into_iter().collect();
            let spec: BTreeSet<String> = c.cols.iter().map(|x| x.0.to_string()).collect();
            assert_eq!(have, spec, "the columns of {} changed: teach the import about them", c.table);
        }
        let have: BTreeSet<String> = columns_of(&conn, "audit_log").unwrap().into_iter().collect();
        let spec: BTreeSet<String> = audit_kinds().iter().map(|x| x.0.to_string()).collect();
        assert_eq!(have, spec, "the columns of audit_log changed: teach the import about them");
        let have: BTreeSet<String> = columns_of(&conn, "imported_audit").unwrap().into_iter().collect();
        let spec: BTreeSet<String> =
            audit_kinds().iter().map(|x| x.0.to_string()).chain(["segment".to_string()]).collect();
        assert_eq!(have, spec, "the columns of imported_audit changed");
    }

    #[test]
    fn the_typed_reader_checks_storage_class_length_and_content() {
        let t = |k: Kind, v: ValueRef<'_>| k.check(v).is_ok();
        assert!(t(Id, ValueRef::Integer(1)) && !t(Id, ValueRef::Integer(0)) && !t(Id, ValueRef::Text(b"1")));
        assert!(t(Flag, ValueRef::Integer(1)) && !t(Flag, ValueRef::Integer(2)));
        assert!(!t(Int, ValueRef::Null) && t(IntO, ValueRef::Null));
        assert!(!t(Text(4), ValueRef::Text(b"toolong")) && t(Text(8), ValueRef::Text(b"ok")));
        assert!(!t(Text(8), ValueRef::Text(b"a\0b")) && t(Raw(8), ValueRef::Text(b"a\0b")));
        assert!(!t(Text(8), ValueRef::Text(&[0xff, 0xfe])));
        assert!(t(Tok(8), ValueRef::Text(b"a_b-c.d")) && !t(Tok(8), ValueRef::Text(b"a b")));
        assert!(t(Json(64), ValueRef::Text(b"{\"a\":[1]}")) && !t(Json(64), ValueRef::Text(b"{nope")));
        let deep = "[".repeat(10_000);
        assert!(!t(Json(20_000), ValueRef::Text(deep.as_bytes())), "deep nesting is refused");
        assert!(t(Hash, ValueRef::Blob(&[0; 32])) && !t(Hash, ValueRef::Blob(&[0; 31])));
        assert!(!t(RealO, ValueRef::Integer(1)) && t(RealO, ValueRef::Real(0.5)));
    }
}
