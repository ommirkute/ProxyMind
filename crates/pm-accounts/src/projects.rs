//! The project catalogue and the trust records (ADR-0023 step 3, in `server.db`).
//!
//! This crate knows projects as rows: an id, a name, a state, where the file is and a few cached numbers. It never
//! opens a project file. `pm-api`'s project host opens files; the catalogue says which ones exist, who may use them
//! (memberships, filed under the same id) and which one the legacy `/api/v1/<route>` form means (`default_project`).
//!
//! * **Creating** is the server's administrator's act (`proxymind server project create` at the console, or an
//!   administrator's session): the project and its first owner's membership are written in one transaction, and the
//!   security log says who made what.
//! * **Registering** adds an existing file in place (`path_kind external`) under the id it already has, which is how a
//!   server that served one project with `--project FILE` becomes a server with a catalogue without losing its
//!   memberships or trust.
//! * **Trust** (F-2): `project_trust` replaces `<home>/project-trust.json` on a server. One row per project id.
//! * **Listing** for a person is a join over their memberships and never opens anything.

use rusqlite::{OptionalExtension, Row};

use crate::error::{AccountError, Result};
use crate::model::Role;
use crate::store::Accounts;
use crate::tokens::CONSOLE;
use crate::users::find_user;

/// Default per-project size limit (ADR-0023 question 9): 10 GiB.
pub const DEFAULT_MAX_BYTES: i64 = 10 * 1024 * 1024 * 1024;

const DEFAULT_PROJECT_KEY: &str = "default_project";
const LIMITS_KEY: &str = "project_limits";

/// Where a project's file is: made and kept by the server under its home, or a file somewhere else the server was
/// pointed at (`serve --project FILE`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathKind {
    Managed,
    External,
}

impl PathKind {
    pub fn as_str(self) -> &'static str {
        match self {
            PathKind::Managed => "managed",
            PathKind::External => "external",
        }
    }

    fn parse(s: &str) -> Self {
        if s == "external" { PathKind::External } else { PathKind::Managed }
    }
}

/// Which key a project's audit chain is keyed with (see the migration's comment).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuditKeyScheme {
    /// `derive_for(AuditChain, project_id)`.
    Project,
    /// `derive(AuditChain)`: a chain that was started before projects had keys of their own.
    Server,
}

impl AuditKeyScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            AuditKeyScheme::Project => "project",
            AuditKeyScheme::Server => "server",
        }
    }

    fn parse(s: &str) -> Self {
        if s == "server" { AuditKeyScheme::Server } else { AuditKeyScheme::Project }
    }
}

/// One row of the catalogue.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Project {
    pub id: String,
    pub name: String,
    /// `active`, `archived`, `sealed`, `suspended`, `deleting`, `deleted` or `importing`. Only `active` projects are
    /// opened by the host.
    pub state: String,
    pub created_by: String,
    pub created_at: i64,
    pub path_kind: PathKind,
    /// The file, for an external project (a managed one lives at `projects/<id>/project.pmproj` in the server home).
    pub path: Option<String>,
    pub max_bytes: i64,
    pub last_activity: Option<i64>,
    pub size_bytes: i64,
    pub exchange_count: i64,
    /// The project needs a live `Service` (an enabled schedule, trigger or integration): the host never idle-closes it
    /// and opens it at start.
    pub resident: bool,
    pub audit_key: AuditKeyScheme,
    /// When the state last changed (Unix seconds); for a project in the trash, when it went there.
    pub state_at: Option<i64>,
    /// The state a suspended or deleted project came from.
    pub prior_state: Option<String>,
    /// Where a deleted project's directory is (under the server's `trash/`).
    pub trash_dir: Option<String>,
    pub deleted_by: Option<String>,
    /// The deletion record is in the security log and the memberships, tokens, invites and trust are gone.
    pub delete_logged: bool,
    pub last_backup_at: Option<i64>,
    /// 0 under 90% of the size limit, 1 at or over 90%, 2 at the limit.
    pub quota_level: i64,
}

impl Project {
    pub fn is_active(&self) -> bool {
        self.state == "active"
    }
}

/// What the catalogue needs to add a project.
#[derive(Debug, Clone)]
pub struct NewProject<'a> {
    pub id: &'a str,
    pub name: &'a str,
    pub path_kind: PathKind,
    pub path: Option<&'a str>,
    /// The first owner (a user id); `None` for a project that has members already (a registered one).
    pub owner: Option<&'a str>,
    pub max_bytes: Option<i64>,
    pub audit_key: AuditKeyScheme,
}

/// A trust record (F-2): the digest of the settings a person vouched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustRow {
    pub digest: String,
    /// `human:<name>` of who vouched; scheduled work runs as this person.
    pub by: String,
    pub at_ms: i64,
    /// `created`, `confirmed` or `edited`.
    pub basis: String,
}

/// The limits of the project host (ADR-0023 section 1), saved in `server_settings` under `project_limits` as JSON.
/// Absent keys take the defaults.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostLimits {
    /// Open projects at once. Default 16.
    pub max_open_projects: usize,
    /// A project nothing needs closes after this many seconds. Default 900 (15 minutes).
    pub idle_close_secs: u64,
    /// Requests being served at once in one project. Default 64.
    pub max_inflight_requests: usize,
    /// Event streams open at once in one project. Default 16.
    pub max_event_streams: usize,
    /// Scan tasks running at once in one project. Default 4.
    pub max_running_scans: usize,
    /// Scan tasks running at once on the whole server. Default 8.
    pub max_running_scans_total: usize,
    /// Outbound connections open at once on the whole server, above the per-host rate limit. Default 256.
    pub max_outbound_connections: usize,
    /// Daily snapshots kept per project. Default 7.
    pub backup_keep: usize,
    /// A snapshot is taken when the last one is older than this many seconds and the project changed. Default one day.
    pub backup_interval_secs: u64,
    /// Days a deleted project stays in the trash (with its backups) before it is removed for good. Default 7.
    pub trash_days: u64,
    /// Recording and writes stop, in every project, while the server's disk has less free space than this. Default
    /// 5 GiB.
    pub free_disk_watermark: u64,
    /// The most projects the catalogue may hold (create refuses beyond it). Default 1000.
    pub max_projects: usize,
    /// The size limit a new project gets. Default 10 GiB.
    pub default_max_bytes: i64,
    /// The largest project file an import accepts (ADR-0023 section 8). Default 2 GiB.
    pub max_import_bytes: u64,
    /// The most bytes one capture upload request may carry, unless it holds a single record (ADR-0023 step 7). Default
    /// 32 MiB.
    pub max_capture_batch: u64,
    /// The most bytes one captured record (an exchange, a stream) may have: larger ones are refused whole. Default 64 MiB.
    pub max_capture_record: u64,
    /// Records one capture token may upload per minute. Default 60,000.
    pub capture_records_per_min: u64,
    /// Bytes one capture token may upload per minute. Default 1 GiB.
    pub capture_bytes_per_min: u64,
}

impl Default for HostLimits {
    fn default() -> Self {
        Self {
            max_open_projects: 16,
            idle_close_secs: 15 * 60,
            max_inflight_requests: 64,
            max_event_streams: 16,
            max_running_scans: 4,
            max_running_scans_total: 8,
            max_outbound_connections: 256,
            backup_keep: 7,
            backup_interval_secs: 24 * 3600,
            trash_days: 7,
            free_disk_watermark: 5 * 1024 * 1024 * 1024,
            max_projects: 1000,
            default_max_bytes: DEFAULT_MAX_BYTES,
            max_import_bytes: 2 * 1024 * 1024 * 1024,
            max_capture_batch: 32 * 1024 * 1024,
            max_capture_record: 64 * 1024 * 1024,
            capture_records_per_min: 60_000,
            capture_bytes_per_min: 1024 * 1024 * 1024,
        }
    }
}

const COLS: &str = "id, name, state, created_by, created_at, path_kind, path, max_bytes, last_activity, size_bytes, \
                    exchange_count, resident, audit_key, state_at, prior_state, trash_dir, deleted_by, delete_logged, \
                    last_backup_at, quota_level";

fn project_from_row(r: &Row<'_>) -> rusqlite::Result<Project> {
    Ok(Project {
        id: r.get(0)?,
        name: r.get(1)?,
        state: r.get(2)?,
        created_by: r.get(3)?,
        created_at: r.get(4)?,
        path_kind: PathKind::parse(&r.get::<_, String>(5)?),
        path: r.get(6)?,
        max_bytes: r.get(7)?,
        last_activity: r.get(8)?,
        size_bytes: r.get(9)?,
        exchange_count: r.get(10)?,
        resident: r.get::<_, i64>(11)? != 0,
        audit_key: AuditKeyScheme::parse(&r.get::<_, String>(12)?),
        state_at: r.get(13)?,
        prior_state: r.get(14)?,
        trash_dir: r.get(15)?,
        deleted_by: r.get(16)?,
        delete_logged: r.get::<_, i64>(17)? != 0,
        last_backup_at: r.get(18)?,
        quota_level: r.get(19)?,
    })
}

/// `^[0-9a-f]{24}$`.
pub fn valid_project_id(id: &str) -> bool {
    id.len() == 24 && id.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn clean_name(name: &str) -> Result<String> {
    let name: String = name.trim().chars().filter(|c| !c.is_control()).collect();
    if name.is_empty() {
        return Err(AccountError::InvalidArgument("a project needs a name"));
    }
    if name.chars().count() > 120 {
        return Err(AccountError::InvalidArgument("a project name is at most 120 characters"));
    }
    Ok(name)
}

impl Accounts {
    /// Whether `acting` may add projects: the console, or an active server administrator.
    fn require_project_admin(conn: &rusqlite::Connection, acting: &str) -> Result<()> {
        if acting == CONSOLE {
            return Ok(());
        }
        Self::require_admin(conn, acting).map(|_| ())
    }

    /// Adds a project to the catalogue and, with `owner`, makes that account its first owner, in one transaction.
    /// `acting` is the console or an active server administrator. The id must be new.
    pub fn create_project(&self, acting: &str, new: &NewProject<'_>) -> Result<Project> {
        if !valid_project_id(new.id) {
            return Err(AccountError::InvalidArgument("a project id is 24 lower-case hex digits"));
        }
        let name = clean_name(new.name)?;
        if new.path_kind == PathKind::External && new.path.is_none_or(str::is_empty) {
            return Err(AccountError::InvalidArgument("an external project needs a path"));
        }
        self.tx(|tx| {
            Self::require_project_admin(tx, acting)?;
            if let Some(owner) = new.owner {
                find_user(tx, owner)?.ok_or(AccountError::NoSuchUser)?;
            }
            let now = self.now();
            let inserted = tx.execute(
                "INSERT INTO projects (id, name, state, created_by, created_at, path_kind, path, max_bytes, audit_key) \
                 VALUES (?1, ?2, 'active', ?3, ?4, ?5, ?6, ?7, ?8)",
                rusqlite::params![
                    new.id,
                    name,
                    acting,
                    now,
                    new.path_kind.as_str(),
                    new.path,
                    new.max_bytes.unwrap_or(DEFAULT_MAX_BYTES),
                    new.audit_key.as_str()
                ],
            );
            match inserted {
                Ok(_) => {}
                Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => {
                    return Err(AccountError::InvalidArgument("a project with that id exists"));
                }
                Err(e) => return Err(e.into()),
            }
            if let Some(owner) = new.owner {
                tx.execute(
                    "INSERT INTO memberships (project_id, user_id, role, created_at, created_by) \
                     VALUES (?1, ?2, 'owner', ?3, ?4) \
                     ON CONFLICT(project_id, user_id) DO UPDATE SET role = 'owner'",
                    rusqlite::params![new.id, owner, now, acting],
                )?;
            }
            let by = if acting == CONSOLE { CONSOLE.to_string() } else { format!("user:{acting}") };
            // The first record of a new project's own chain (written when it first opens): who made it and its owner.
            if new.path_kind == PathKind::Managed
                && let Some(owner) = new.owner
            {
                let username = find_user(tx, owner)?.map(|u| u.username).unwrap_or_default();
                crate::lifecycle::push_note(
                    tx,
                    new.id,
                    &crate::lifecycle::ChainNote {
                        at: now,
                        action: "project_created".into(),
                        by: by.clone(),
                        detail: format!("first owner {username} (role owner)"),
                    },
                )?;
            }
            self.audit(
                tx,
                "project_created",
                new.owner,
                &by,
                None,
                &format!("{} {} {}", new.id, new.path_kind.as_str(), name),
            )?;
            Ok(())
        })?;
        self.get_project(new.id)?.ok_or_else(|| AccountError::Internal("the project row is missing".into()))
    }

    /// Puts an existing project file in the catalogue, in place, under the id it has. Does nothing (and returns the
    /// row) when that id is already there: a server that restarts with `--project FILE` registers it every time.
    pub fn register_project(&self, acting: &str, new: &NewProject<'_>) -> Result<Project> {
        if let Some(p) = self.get_project(new.id)? {
            return Ok(p);
        }
        match self.create_project(acting, new) {
            Ok(p) => Ok(p),
            // Lost a race with another process that registered it first.
            Err(AccountError::InvalidArgument(_)) => {
                self.get_project(new.id)?.ok_or_else(|| AccountError::Internal("the project row is missing".into()))
            }
            Err(e) => Err(e),
        }
    }

    pub fn get_project(&self, id: &str) -> Result<Option<Project>> {
        Ok(self
            .conn()
            .query_row(&format!("SELECT {COLS} FROM projects WHERE id = ?1"), [id], project_from_row)
            .optional()?)
    }

    /// Every project of the catalogue (a server administrator's or the console's view), oldest first.
    pub fn list_projects(&self) -> Result<Vec<Project>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!("SELECT {COLS} FROM projects ORDER BY created_at, id"))?;
        let rows = stmt.query_map([], project_from_row)?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The projects `user_id` is a member of, with the role: a join over `memberships`. A project that is in no
    /// state to be used (anything but `active`) is listed with its state, so a person sees why it does not open.
    pub fn projects_of_user(&self, user_id: &str) -> Result<Vec<(Project, Role)>> {
        let conn = self.conn();
        let mut stmt = conn.prepare(&format!(
            "SELECT {}, m.role FROM projects p JOIN memberships m ON m.project_id = p.id \
             WHERE m.user_id = ?1 ORDER BY p.created_at, p.id",
            COLS.split(", ").map(|c| format!("p.{c}")).collect::<Vec<_>>().join(", ")
        ))?;
        let rows = stmt.query_map([user_id], |r| {
            let role = r.as_ref().column_count() - 1;
            Ok((project_from_row(r)?, Role::parse(&r.get::<_, String>(role)?).unwrap_or(Role::Viewer)))
        })?;
        Ok(rows.collect::<std::result::Result<_, _>>()?)
    }

    /// The catalogue's cached view of a project, refreshed by the host when it opens or closes one.
    pub fn note_project_stats(
        &self,
        id: &str,
        last_activity: Option<i64>,
        size_bytes: i64,
        exchange_count: i64,
        resident: bool,
    ) -> Result<()> {
        self.conn().execute(
            "UPDATE projects SET last_activity = COALESCE(?2, last_activity), size_bytes = ?3, exchange_count = ?4, \
             resident = ?5 WHERE id = ?1",
            rusqlite::params![id, last_activity, size_bytes, exchange_count, i64::from(resident)],
        )?;
        Ok(())
    }

    /// Renames the catalogue's display name (the file is not touched).
    pub fn rename_project(&self, acting: &str, id: &str, name: &str) -> Result<()> {
        let name = clean_name(name)?;
        self.tx(|tx| {
            Self::require_project_admin(tx, acting)?;
            let n = tx.execute("UPDATE projects SET name = ?2 WHERE id = ?1", rusqlite::params![id, name])?;
            if n == 0 {
                return Err(AccountError::InvalidArgument("no such project"));
            }
            Ok(())
        })
    }

    /// The project the legacy `/api/v1/<route>` form means for a session, if one is set and still in the catalogue.
    pub fn default_project(&self) -> Result<Option<String>> {
        let id: Option<String> = self
            .conn()
            .query_row("SELECT value FROM server_settings WHERE key = ?1", [DEFAULT_PROJECT_KEY], |r| r.get(0))
            .optional()?;
        let Some(id) = id else { return Ok(None) };
        Ok(self.get_project(&id)?.is_some().then_some(id))
    }

    /// Sets the default project (the console or an administrator). It must be in the catalogue.
    pub fn set_default_project(&self, acting: &str, id: &str) -> Result<()> {
        self.tx(|tx| {
            Self::require_project_admin(tx, acting)?;
            let exists: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM projects WHERE id = ?1)", [id], |r| r.get(0))?;
            if !exists {
                return Err(AccountError::InvalidArgument("no such project"));
            }
            tx.execute(
                "INSERT INTO server_settings (key, value, updated_at, updated_by) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(key) DO UPDATE SET value = ?2, updated_at = ?3, updated_by = ?4",
                rusqlite::params![DEFAULT_PROJECT_KEY, id, self.now(), acting],
            )?;
            let by = if acting == CONSOLE { CONSOLE.to_string() } else { format!("user:{acting}") };
            self.audit(tx, "default_project_set", None, &by, None, id)
        })
    }

    /// Sets the default project when there is none (a server that serves its first project). Returns whether it did.
    pub fn set_default_project_if_unset(&self, acting: &str, id: &str) -> Result<bool> {
        if self.default_project()?.is_some() {
            return Ok(false);
        }
        self.set_default_project(acting, id)?;
        Ok(true)
    }

    // ---- trust (F-2) -----------------------------------------------------------------------------------------

    pub fn project_trust(&self, project_id: &str) -> Result<Option<TrustRow>> {
        Ok(self
            .conn()
            .query_row(
                "SELECT digest, by_user, at, basis FROM project_trust WHERE project_id = ?1",
                [project_id],
                |r| Ok(TrustRow { digest: r.get(0)?, by: r.get(1)?, at_ms: r.get(2)?, basis: r.get(3)? }),
            )
            .optional()?)
    }

    /// Records (or replaces) the trust record of a project. The caller (the service, after its own permission check)
    /// has decided that a person may vouch; this is storage.
    pub fn set_project_trust(&self, project_id: &str, row: &TrustRow) -> Result<()> {
        self.tx(|tx| {
            tx.execute(
                "INSERT INTO project_trust (project_id, digest, by_user, at, basis) VALUES (?1, ?2, ?3, ?4, ?5) \
                 ON CONFLICT(project_id) DO UPDATE SET digest = ?2, by_user = ?3, at = ?4, basis = ?5",
                rusqlite::params![project_id, row.digest, row.by, row.at_ms, row.basis],
            )?;
            Ok(())
        })
    }

    /// Forgets a project's trust record (deleting a project, step 4).
    pub fn clear_project_trust(&self, project_id: &str) -> Result<()> {
        self.conn().execute("DELETE FROM project_trust WHERE project_id = ?1", [project_id])?;
        Ok(())
    }

    // ---- limits ------------------------------------------------------------------------------------------------

    /// The host's limits: the defaults, with whatever the `project_limits` setting holds laid over them. A text that
    /// does not parse is an error (the server does not start with limits nobody can read).
    pub fn host_limits(&self) -> Result<HostLimits> {
        let text: Option<String> = self
            .conn()
            .query_row("SELECT value FROM server_settings WHERE key = ?1", [LIMITS_KEY], |r| r.get(0))
            .optional()?;
        let mut limits = HostLimits::default();
        let Some(text) = text else { return Ok(limits) };
        let v: serde_json::Value = serde_json::from_str(&text)
            .map_err(|_| AccountError::InvalidArgument("the saved project limits are not valid JSON"))?;
        let get = |k: &str| v.get(k).and_then(serde_json::Value::as_u64);
        if let Some(n) = get("max_open_projects") {
            limits.max_open_projects = usize::try_from(n).unwrap_or(usize::MAX).max(1);
        }
        if let Some(n) = get("idle_close_secs") {
            limits.idle_close_secs = n;
        }
        if let Some(n) = get("max_inflight_requests") {
            limits.max_inflight_requests = usize::try_from(n).unwrap_or(usize::MAX).max(1);
        }
        if let Some(n) = get("max_event_streams") {
            limits.max_event_streams = usize::try_from(n).unwrap_or(usize::MAX).max(1);
        }
        let count = |k: &str, floor: usize| get(k).map(|n| usize::try_from(n).unwrap_or(usize::MAX).max(floor));
        limits.max_running_scans = count("max_running_scans", 1).unwrap_or(limits.max_running_scans);
        limits.max_running_scans_total = count("max_running_scans_total", 1).unwrap_or(limits.max_running_scans_total);
        limits.max_outbound_connections =
            count("max_outbound_connections", 1).unwrap_or(limits.max_outbound_connections);
        limits.backup_keep = count("backup_keep", 1).unwrap_or(limits.backup_keep);
        limits.max_projects = count("max_projects", 1).unwrap_or(limits.max_projects);
        limits.backup_interval_secs = get("backup_interval_secs").map_or(limits.backup_interval_secs, |n| n.max(1));
        limits.trash_days = get("trash_days").unwrap_or(limits.trash_days);
        limits.free_disk_watermark = get("free_disk_watermark").unwrap_or(limits.free_disk_watermark);
        if let Some(n) = get("default_max_bytes").and_then(|n| i64::try_from(n).ok()).filter(|n| *n > 0) {
            limits.default_max_bytes = n;
        }
        limits.max_import_bytes = get("max_import_bytes").map_or(limits.max_import_bytes, |n| n.max(1));
        limits.max_capture_batch = get("max_capture_batch").map_or(limits.max_capture_batch, |n| n.max(1));
        limits.max_capture_record = get("max_capture_record").map_or(limits.max_capture_record, |n| n.max(1));
        limits.capture_records_per_min =
            get("capture_records_per_min").map_or(limits.capture_records_per_min, |n| n.max(1));
        limits.capture_bytes_per_min = get("capture_bytes_per_min").map_or(limits.capture_bytes_per_min, |n| n.max(1));
        Ok(limits)
    }

    /// Saves the host's limits (the console or an administrator).
    pub fn set_host_limits(&self, acting: &str, limits: &HostLimits) -> Result<()> {
        let json = serde_json::json!({
            "max_open_projects": limits.max_open_projects,
            "idle_close_secs": limits.idle_close_secs,
            "max_inflight_requests": limits.max_inflight_requests,
            "max_event_streams": limits.max_event_streams,
            "max_running_scans": limits.max_running_scans,
            "max_running_scans_total": limits.max_running_scans_total,
            "max_outbound_connections": limits.max_outbound_connections,
            "backup_keep": limits.backup_keep,
            "backup_interval_secs": limits.backup_interval_secs,
            "trash_days": limits.trash_days,
            "free_disk_watermark": limits.free_disk_watermark,
            "max_projects": limits.max_projects,
            "default_max_bytes": limits.default_max_bytes,
            "max_import_bytes": limits.max_import_bytes,
            "max_capture_batch": limits.max_capture_batch,
            "max_capture_record": limits.max_capture_record,
            "capture_records_per_min": limits.capture_records_per_min,
            "capture_bytes_per_min": limits.capture_bytes_per_min,
        })
        .to_string();
        self.tx(|tx| {
            Self::require_project_admin(tx, acting)?;
            tx.execute(
                "INSERT INTO server_settings (key, value, updated_at, updated_by) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(key) DO UPDATE SET value = ?2, updated_at = ?3, updated_by = ?4",
                rusqlite::params![LIMITS_KEY, json, self.now(), acting],
            )?;
            let by = if acting == CONSOLE { CONSOLE.to_string() } else { format!("user:{acting}") };
            self.audit(tx, "project_limits_changed", None, &by, None, &json)
        })
    }
}
