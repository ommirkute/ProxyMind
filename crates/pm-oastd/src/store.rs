//! `oast.db`: projects, tokens and interactions (ADR-0024 sections 2 and 4).
//!
//! One file in the state directory, with a key file (`server.key`) beside it; both 0600 in a 0700 directory. The
//! migrations are append-only: never edit one that has been released, add the next. Three kinds of caller:
//!
//! * the **console** (`proxymind oast-host project ...`, `token ...`, `status`) opens a [`Store`] on the host and
//!   calls the administration methods; every change bumps `generation`, which a running server polls, so a
//!   suspended project stops storing and a revoked token stops working within a second;
//! * the **API** reads through one [`Store`] behind a lock (`authenticate`, `list`, `latest_seq`); every query names
//!   the project, taken from the token;
//! * the **writer** (one thread in [`crate::server`]) is the only one that calls `store_interaction`, `ack`,
//!   `purge`, `touch_token` and `save_counters`.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use pm_oast::ids::{IdKey, KeyRing};
use ring::digest;
use ring::hmac;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{Connection, OptionalExtension, TransactionBehavior, params};

use crate::config::Enrollment;
use crate::limits::Limits;
use crate::{hex_decode, hex_encode};

/// Append-only. `PRAGMA user_version` is the number applied.
const MIGRATIONS: &[&str] = &[r#"
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
INSERT INTO meta (key, value) VALUES ('next_kid', '1'), ('next_epoch', '1'), ('generation', '0');
CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT NOT NULL) WITHOUT ROWID;
CREATE TABLE projects (
    kid INTEGER PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    epoch INTEGER NOT NULL,
    suspended INTEGER NOT NULL DEFAULT 0,
    created_ms INTEGER NOT NULL,
    next_seq INTEGER NOT NULL DEFAULT 1,
    live INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    project INTEGER NOT NULL REFERENCES projects (kid) ON DELETE CASCADE,
    hash BLOB NOT NULL UNIQUE,
    label TEXT NOT NULL,
    created_ms INTEGER NOT NULL,
    expires_ms INTEGER NOT NULL,
    last_used_ms INTEGER,
    revoked_ms INTEGER
);
CREATE INDEX tokens_project ON tokens (project);
CREATE TABLE interactions (
    project INTEGER NOT NULL REFERENCES projects (kid) ON DELETE CASCADE,
    seq INTEGER NOT NULL,
    id TEXT NOT NULL,
    protocol TEXT NOT NULL,
    remote TEXT NOT NULL,
    first_ms INTEGER NOT NULL,
    last_ms INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    name TEXT NOT NULL,
    detail TEXT NOT NULL,
    fold BLOB NOT NULL,
    raw BLOB NOT NULL,
    acked_ms INTEGER,
    PRIMARY KEY (project, seq)
) WITHOUT ROWID;
CREATE INDEX interactions_id ON interactions (project, id);
CREATE INDEX interactions_age ON interactions (first_ms);
CREATE TABLE counters (
    scope TEXT NOT NULL,
    name TEXT NOT NULL,
    value INTEGER NOT NULL,
    PRIMARY KEY (scope, name)
) WITHOUT ROWID;
"#];

pub const DEFAULT_TOKEN_DAYS: u32 = 90;
pub const MAX_TOKEN_DAYS: u32 = 365;
const DAY_MS: i64 = 86_400_000;
/// The prefix of an API token: the same family as ADR-0022's `pm3_` tokens, so secret scanners find a leak.
pub const TOKEN_PREFIX: &str = "pm3_oast_";

/// A project as the server knows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectInfo {
    pub kid: u16,
    pub name: String,
    pub epoch: u32,
    pub suspended: bool,
}

/// What a verifier needs: the keys by `kid` and each project's state.
#[derive(Debug, Clone, Default)]
pub struct Registry {
    pub keys: KeyRing,
    pub projects: HashMap<u16, ProjectInfo>,
}

/// A token that authenticated: which token, and which project it belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Auth {
    pub token_id: i64,
    pub project: ProjectInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TokenRow {
    pub id: i64,
    pub label: String,
    pub created_ms: i64,
    pub expires_ms: i64,
    pub last_used_ms: Option<i64>,
    pub revoked_ms: Option<i64>,
}

/// A token just made. `secret` is shown once and stored nowhere.
#[derive(Debug, Clone)]
pub struct NewToken {
    pub id: i64,
    pub secret: String,
    pub expires_ms: i64,
    pub project: ProjectInfo,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InteractionRow {
    pub seq: i64,
    pub id: String,
    pub protocol: String,
    pub remote: String,
    pub first_ms: i64,
    pub last_ms: i64,
    pub count: i64,
    pub name: String,
    pub detail: String,
    pub raw: Vec<u8>,
    pub acked: bool,
}

/// One callback on its way to the writer: already verified (the MAC) and attributed (`kid`).
#[derive(Debug, Clone)]
pub struct Stored {
    pub kid: u16,
    pub id: String,
    pub protocol: &'static str,
    pub remote: SocketAddr,
    pub name: String,
    pub detail: String,
    pub raw: Vec<u8>,
    pub when_ms: i64,
}

/// Why a callback was not stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// The project was removed since the key ring was read.
    Gone,
    Suspended,
    StorageFull,
    IdCap,
    ProjectCap,
    IdsPerDay,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    Stored {
        seq: i64,
    },
    /// An identical repeat from the same source: counted on the first one.
    Folded,
    Refused(Refusal),
}

#[derive(Debug, Clone)]
pub struct ProjectRow {
    pub project: ProjectInfo,
    pub created_ms: i64,
    pub live: i64,
    pub unacked: i64,
    pub tokens_active: i64,
    pub dropped: u64,
}

#[derive(Debug, Clone)]
pub struct Status {
    pub db_bytes: u64,
    pub projects: Vec<ProjectRow>,
    /// The last snapshot of the running server's counters, and when it was saved.
    pub counters: Vec<(String, u64)>,
    pub counters_ms: Option<i64>,
}

pub struct Store {
    conn: Connection,
    dir: PathBuf,
    server_key: Vec<u8>,
}

impl std::fmt::Debug for Store {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Store").field("dir", &self.dir).finish_non_exhaustive()
    }
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && std::hint::black_box(a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y))) == 0
}

fn valid_project_name(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

#[cfg(unix)]
fn restrict(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode));
}

#[cfg(not(unix))]
fn restrict(_path: &Path, _mode: u32) {}

fn random_bytes<const N: usize>() -> Result<[u8; N]> {
    let mut b = [0u8; N];
    SystemRandom::new().fill(&mut b).map_err(|_| anyhow!("no system randomness"))?;
    Ok(b)
}

fn load_or_create_key(path: &Path) -> Result<Vec<u8>> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let key = hex_decode(text.trim()).filter(|k| k.len() == 32);
            key.ok_or_else(|| anyhow!("{} is not a server key (expected 64 hex characters)", path.display()))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let key = random_bytes::<32>()?;
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            use std::io::Write;
            let mut f = opts.open(path).with_context(|| format!("creating {}", path.display()))?;
            writeln!(f, "{}", hex_encode(&key))?;
            Ok(key.to_vec())
        }
        Err(e) => Err(e).with_context(|| format!("reading {}", path.display())),
    }
}

impl Store {
    /// Opens (and creates, and migrates) the state in `dir`.
    pub fn open(dir: &Path) -> Result<Store> {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        restrict(dir, 0o700);
        let server_key = load_or_create_key(&dir.join("server.key"))?;
        let path = dir.join("oast.db");
        let conn = Connection::open(&path).with_context(|| format!("opening {}", path.display()))?;
        restrict(&path, 0o600);
        conn.busy_timeout(Duration::from_secs(5))?;
        conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get::<_, String>(0))?;
        conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;")?;
        let mut s = Store { conn, dir: dir.to_path_buf(), server_key };
        s.migrate()?;
        Ok(s)
    }

    fn migrate(&mut self) -> Result<()> {
        let have = self.conn.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
        ensure!(
            have <= MIGRATIONS.len(),
            "oast.db is from a newer version of ProxyMind (schema {have}, this build knows {})",
            MIGRATIONS.len()
        );
        for (i, sql) in MIGRATIONS.iter().enumerate().skip(have) {
            let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
            // Another process may have applied it while this one waited for the lock.
            let now = tx.query_row("PRAGMA user_version", [], |r| r.get::<_, i64>(0))? as usize;
            if now > i {
                continue;
            }
            tx.execute_batch(sql)?;
            tx.execute_batch(&format!("PRAGMA user_version = {}", i + 1))?;
            tx.commit()?;
        }
        Ok(())
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    // ---- administration (the console) ------------------------------------------------------------------------

    fn meta_get(conn: &Connection, key: &str) -> Result<i64> {
        let v: String = conn.query_row("SELECT value FROM meta WHERE key = ?1", [key], |r| r.get(0))?;
        v.parse().map_err(|_| anyhow!("bad meta value for {key}"))
    }

    fn meta_set(conn: &Connection, key: &str, value: i64) -> Result<()> {
        conn.execute("UPDATE meta SET value = ?2 WHERE key = ?1", params![key, value.to_string()])?;
        Ok(())
    }

    fn bump(conn: &Connection) -> Result<()> {
        let g = Self::meta_get(conn, "generation")?;
        Self::meta_set(conn, "generation", g + 1)
    }

    /// The counter a running server polls to notice console changes.
    pub fn generation(&self) -> Result<i64> {
        Self::meta_get(&self.conn, "generation")
    }

    /// Adds a project. Its `kid` and epoch are never used again, so a removed project's id key cannot mint ids for a
    /// later project of the same name.
    pub fn project_add(&mut self, name: &str, now_ms: i64) -> Result<ProjectInfo> {
        ensure!(valid_project_name(name), "a project name is 1 to 64 letters, digits, '.', '_' or '-'");
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool =
            tx.query_row("SELECT EXISTS(SELECT 1 FROM projects WHERE name = ?1)", [name], |r| r.get(0))?;
        ensure!(!exists, "project {name:?} exists");
        let kid = Self::meta_get(&tx, "next_kid")?;
        ensure!(kid <= i64::from(u16::MAX), "no project ids left (65,535 projects were made on this server)");
        let epoch = Self::meta_get(&tx, "next_epoch")?;
        tx.execute(
            "INSERT INTO projects (kid, name, epoch, created_ms) VALUES (?1, ?2, ?3, ?4)",
            params![kid, name, epoch, now_ms],
        )?;
        Self::meta_set(&tx, "next_kid", kid + 1)?;
        Self::meta_set(&tx, "next_epoch", epoch + 1)?;
        Self::bump(&tx)?;
        tx.commit()?;
        Ok(ProjectInfo { kid: kid as u16, name: name.to_string(), epoch: epoch as u32, suspended: false })
    }

    fn project_row(conn: &Connection, name: &str) -> Result<ProjectInfo> {
        conn.query_row("SELECT kid, name, epoch, suspended FROM projects WHERE name = ?1", [name], |r| {
            Ok(ProjectInfo { kid: r.get(0)?, name: r.get(1)?, epoch: r.get(2)?, suspended: r.get::<_, i64>(3)? != 0 })
        })
        .optional()?
        .ok_or_else(|| anyhow!("no project named {name:?}"))
    }

    pub fn project(&self, name: &str) -> Result<ProjectInfo> {
        Self::project_row(&self.conn, name)
    }

    pub fn project_set_suspended(&mut self, name: &str, suspended: bool) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let p = Self::project_row(&tx, name)?;
        tx.execute("UPDATE projects SET suspended = ?2 WHERE kid = ?1", params![p.kid, i64::from(suspended)])?;
        Self::bump(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Removes a project with its tokens and interactions.
    pub fn project_remove(&mut self, name: &str) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let p = Self::project_row(&tx, name)?;
        tx.execute("DELETE FROM projects WHERE kid = ?1", [p.kid])?;
        tx.execute("DELETE FROM counters WHERE scope = ?1", [format!("project:{}", p.kid)])?;
        Self::bump(&tx)?;
        tx.commit()?;
        Ok(())
    }

    /// Moves the project to a new epoch: every id made under the old one stops verifying, and the project has to
    /// be enrolled again (a new token is not needed, the id key changes).
    pub fn project_rotate(&mut self, name: &str) -> Result<ProjectInfo> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let mut p = Self::project_row(&tx, name)?;
        let epoch = Self::meta_get(&tx, "next_epoch")?;
        tx.execute("UPDATE projects SET epoch = ?2 WHERE kid = ?1", params![p.kid, epoch])?;
        Self::meta_set(&tx, "next_epoch", epoch + 1)?;
        Self::bump(&tx)?;
        tx.commit()?;
        p.epoch = epoch as u32;
        Ok(p)
    }

    /// The project's id key (derived, never stored).
    pub fn id_key_bytes(&self, p: &ProjectInfo) -> [u8; 32] {
        IdKey::derive_bytes(&self.server_key, &p.name, p.epoch)
    }

    pub fn registry(&self) -> Result<Registry> {
        let mut reg = Registry::default();
        let mut st = self.conn.prepare("SELECT kid, name, epoch, suspended FROM projects")?;
        let rows = st.query_map([], |r| {
            Ok(ProjectInfo { kid: r.get(0)?, name: r.get(1)?, epoch: r.get(2)?, suspended: r.get::<_, i64>(3)? != 0 })
        })?;
        for p in rows {
            let p = p?;
            reg.keys.insert(p.kid, IdKey::derive(&self.server_key, &p.name, p.epoch));
            reg.projects.insert(p.kid, p);
        }
        Ok(reg)
    }

    fn token_hash(&self, token: &str) -> [u8; 32] {
        let key = hmac::Key::new(hmac::HMAC_SHA256, &self.server_key);
        let mut ctx = hmac::Context::with_key(&key);
        ctx.update(b"oast-token\0");
        ctx.update(token.as_bytes());
        let mut out = [0u8; 32];
        out.copy_from_slice(ctx.sign().as_ref());
        out
    }

    /// Makes a token for the project: `pm3_oast_` and 64 hex characters, stored as an HMAC under the server's key.
    pub fn token_create(&mut self, project: &str, label: &str, days: Option<u32>, now_ms: i64) -> Result<NewToken> {
        let days = days.unwrap_or(DEFAULT_TOKEN_DAYS);
        ensure!((1..=MAX_TOKEN_DAYS).contains(&days), "a token lasts 1 to {MAX_TOKEN_DAYS} days");
        ensure!(label.len() <= 100 && !label.chars().any(char::is_control), "bad token label");
        let secret = format!("{TOKEN_PREFIX}{}", hex_encode(&random_bytes::<32>()?));
        let hash = self.token_hash(&secret);
        let expires_ms = now_ms + i64::from(days) * DAY_MS;
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let p = Self::project_row(&tx, project)?;
        tx.execute(
            "INSERT INTO tokens (project, hash, label, created_ms, expires_ms) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![p.kid, hash.as_slice(), label, now_ms, expires_ms],
        )?;
        let id = tx.last_insert_rowid();
        Self::bump(&tx)?;
        tx.commit()?;
        Ok(NewToken { id, secret, expires_ms, project: p })
    }

    pub fn token_revoke(&mut self, id: i64, now_ms: i64) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n =
            tx.execute("UPDATE tokens SET revoked_ms = ?2 WHERE id = ?1 AND revoked_ms IS NULL", params![id, now_ms])?;
        ensure!(n == 1, "no live token {id}");
        Self::bump(&tx)?;
        tx.commit()?;
        Ok(())
    }

    pub fn token_list(&self, project: &str) -> Result<Vec<TokenRow>> {
        let p = self.project(project)?;
        let mut st = self.conn.prepare(
            "SELECT id, label, created_ms, expires_ms, last_used_ms, revoked_ms FROM tokens WHERE project = ?1 ORDER BY id",
        )?;
        let rows = st.query_map([p.kid], |r| {
            Ok(TokenRow {
                id: r.get(0)?,
                label: r.get(1)?,
                created_ms: r.get(2)?,
                expires_ms: r.get(3)?,
                last_used_ms: r.get(4)?,
                revoked_ms: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// The enrollment string's content for a token just made.
    pub fn enrollment(&self, t: &NewToken, api_url: &str, pin: Option<&str>) -> Enrollment {
        Enrollment {
            v: 1,
            api_url: api_url.to_string(),
            pin: pin.map(str::to_string),
            project: t.project.name.clone(),
            token: t.secret.clone(),
            kid: t.project.kid,
            id_key: hex_encode(&self.id_key_bytes(&t.project)),
        }
    }

    pub fn load_limits(&self) -> Result<Limits> {
        let mut l = Limits::default();
        let mut st = self.conn.prepare("SELECT key, value FROM settings")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (k, v) = row?;
            // A stored value that no longer parses is ignored (the default stays), never fatal at start.
            if let Ok(n) = v.parse::<u64>() {
                let _ = l.set(&k, n);
            }
        }
        Ok(l)
    }

    pub fn set_limit(&mut self, name: &str, value: u64) -> Result<()> {
        Limits::default().set(name, value).map_err(|e| anyhow!(e))?;
        self.conn.execute(
            "INSERT INTO settings (key, value) VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = ?2",
            params![name, value.to_string()],
        )?;
        Ok(())
    }

    pub fn db_bytes(&self) -> Result<u64> {
        Self::used_bytes(&self.conn)
    }

    /// Pages in use (the free list is not counted: a purge frees space for new rows, whatever the file's size).
    fn used_bytes(conn: &Connection) -> Result<u64> {
        let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        let size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        Ok((pages - free).max(0) as u64 * size as u64)
    }

    pub fn status(&self) -> Result<Status> {
        let dropped = self.load_dropped()?;
        let mut st = self.conn.prepare(
            "SELECT p.kid, p.name, p.epoch, p.suspended, p.created_ms, p.live,
                    (SELECT COUNT(*) FROM interactions i WHERE i.project = p.kid AND i.acked_ms IS NULL),
                    (SELECT COUNT(*) FROM tokens t WHERE t.project = p.kid AND t.revoked_ms IS NULL)
             FROM projects p ORDER BY p.kid",
        )?;
        let rows = st.query_map([], |r| {
            let kid: u16 = r.get(0)?;
            Ok(ProjectRow {
                project: ProjectInfo { kid, name: r.get(1)?, epoch: r.get(2)?, suspended: r.get::<_, i64>(3)? != 0 },
                created_ms: r.get(4)?,
                live: r.get(5)?,
                unacked: r.get(6)?,
                tokens_active: r.get(7)?,
                dropped: dropped.get(&kid).copied().unwrap_or(0),
            })
        })?;
        let projects = rows.collect::<rusqlite::Result<Vec<_>>>()?;
        let mut st = self.conn.prepare("SELECT name, value FROM counters WHERE scope = 'global' ORDER BY name")?;
        let counters = st
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?.max(0) as u64)))?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        let counters_ms =
            self.conn.query_row("SELECT value FROM counters WHERE scope = 'meta' AND name = 'saved_ms'", [], |r| {
                r.get::<_, i64>(0)
            });
        Ok(Status { db_bytes: self.db_bytes()?, projects, counters, counters_ms: counters_ms.ok() })
    }

    /// Per-project dropped counts saved by the server (cumulative across restarts).
    pub fn load_dropped(&self) -> Result<HashMap<u16, u64>> {
        let mut st =
            self.conn.prepare("SELECT scope, value FROM counters WHERE scope LIKE 'project:%' AND name = 'dropped'")?;
        let rows = st.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?;
        let mut out = HashMap::new();
        for row in rows {
            let (scope, v) = row?;
            if let Some(kid) = scope.strip_prefix("project:").and_then(|k| k.parse::<u16>().ok()) {
                out.insert(kid, v.max(0) as u64);
            }
        }
        Ok(out)
    }

    // ---- reads for the API (the project always comes from the token) -----------------------------------------

    /// Checks a token. `None` for no token, an unknown one, an expired one and a revoked one alike (the API must not
    /// tell which). The lookup runs whatever was presented, so the work is the same.
    pub fn authenticate(&self, token: Option<&str>, now_ms: i64) -> Option<Auth> {
        let hash = self.token_hash(token.unwrap_or(""));
        let row = self
            .conn
            .query_row(
                "SELECT t.id, t.hash, t.expires_ms, t.revoked_ms, p.kid, p.name, p.epoch, p.suspended
                 FROM tokens t JOIN projects p ON p.kid = t.project WHERE t.hash = ?1",
                [hash.as_slice()],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get::<_, Vec<u8>>(1)?,
                        r.get::<_, i64>(2)?,
                        r.get::<_, Option<i64>>(3)?,
                        ProjectInfo {
                            kid: r.get(4)?,
                            name: r.get(5)?,
                            epoch: r.get(6)?,
                            suspended: r.get::<_, i64>(7)? != 0,
                        },
                    ))
                },
            )
            .optional()
            .ok()??;
        let (token_id, stored, expires, revoked, project) = row;
        (token.is_some() && ct_eq(&hash, &stored) && revoked.is_none() && expires > now_ms)
            .then_some(Auth { token_id, project })
    }

    /// The newest `seq` of the project (0 when nothing was ever stored); `None` when the project is gone.
    pub fn latest_seq(&self, project: u16) -> Result<Option<i64>> {
        let next: Option<i64> =
            self.conn.query_row("SELECT next_seq FROM projects WHERE kid = ?1", [project], |r| r.get(0)).optional()?;
        Ok(next.map(|n| n - 1))
    }

    pub fn list(&self, project: u16, since: i64, limit: usize) -> Result<Vec<InteractionRow>> {
        let mut st = self.conn.prepare_cached(
            "SELECT seq, id, protocol, remote, first_ms, last_ms, count, name, detail, raw, acked_ms
             FROM interactions WHERE project = ?1 AND seq > ?2 ORDER BY seq LIMIT ?3",
        )?;
        let rows = st.query_map(params![project, since, limit as i64], |r| {
            Ok(InteractionRow {
                seq: r.get(0)?,
                id: r.get(1)?,
                protocol: r.get(2)?,
                remote: r.get(3)?,
                first_ms: r.get(4)?,
                last_ms: r.get(5)?,
                count: r.get(6)?,
                name: r.get(7)?,
                detail: r.get(8)?,
                raw: r.get(9)?,
                acked: r.get::<_, Option<i64>>(10)?.is_some(),
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    // ---- writes (the writer thread only) ---------------------------------------------------------------------

    pub fn store_interaction(&mut self, s: &Stored, limits: &Limits) -> Result<Stage> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let p: Option<(i64, i64, i64)> = tx
            .query_row("SELECT next_seq, live, suspended FROM projects WHERE kid = ?1", [s.kid], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?))
            })
            .optional()?;
        let Some((next_seq, live, suspended)) = p else { return Ok(Stage::Refused(Refusal::Gone)) };
        if suspended != 0 {
            return Ok(Stage::Refused(Refusal::Suspended));
        }
        if Self::used_bytes(&tx)? >= limits.max_db_bytes {
            return Ok(Stage::Refused(Refusal::StorageFull));
        }
        let raw = &s.raw[..s.raw.len().min(limits.max_interaction_bytes)];
        let mut ctx = digest::Context::new(&digest::SHA256);
        ctx.update(s.protocol.as_bytes());
        ctx.update(&[0]);
        ctx.update(s.remote.ip().to_string().as_bytes());
        ctx.update(&[0]);
        ctx.update(raw);
        let fold = ctx.finish();
        let seen: Option<i64> = tx
            .query_row(
                "SELECT seq FROM interactions WHERE project = ?1 AND id = ?2 AND fold = ?3",
                params![s.kid, s.id, fold.as_ref()],
                |r| r.get(0),
            )
            .optional()?;
        if let Some(seq) = seen {
            tx.execute(
                "UPDATE interactions SET count = count + 1, last_ms = ?3 WHERE project = ?1 AND seq = ?2",
                params![s.kid, seq, s.when_ms],
            )?;
            tx.commit()?;
            return Ok(Stage::Folded);
        }
        let of_id: i64 = tx.query_row(
            "SELECT COUNT(*) FROM interactions WHERE project = ?1 AND id = ?2",
            params![s.kid, s.id],
            |r| r.get(0),
        )?;
        if of_id >= i64::from(limits.max_per_id) {
            return Ok(Stage::Refused(Refusal::IdCap));
        }
        if live >= i64::from(limits.max_interactions) {
            return Ok(Stage::Refused(Refusal::ProjectCap));
        }
        if of_id == 0 {
            let ids: i64 = tx.query_row(
                "SELECT COUNT(DISTINCT id) FROM interactions WHERE project = ?1 AND first_ms > ?2",
                params![s.kid, s.when_ms - DAY_MS],
                |r| r.get(0),
            )?;
            if ids >= i64::from(limits.max_ids_per_day) {
                return Ok(Stage::Refused(Refusal::IdsPerDay));
            }
        }
        tx.execute(
            "INSERT INTO interactions (project, seq, id, protocol, remote, first_ms, last_ms, name, detail, fold, raw)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?7, ?8, ?9, ?10)",
            params![
                s.kid,
                next_seq,
                s.id,
                s.protocol,
                s.remote.to_string(),
                s.when_ms,
                s.name,
                s.detail,
                fold.as_ref(),
                raw
            ],
        )?;
        tx.execute("UPDATE projects SET next_seq = next_seq + 1, live = live + 1 WHERE kid = ?1", [s.kid])?;
        tx.commit()?;
        Ok(Stage::Stored { seq: next_seq })
    }

    /// Marks the project's interactions up to `through` as acknowledged. `None` when `through` is beyond anything
    /// this project has (a cursor that is not its own) or the project is gone.
    pub fn ack(&mut self, project: u16, through: i64, now_ms: i64) -> Result<Option<usize>> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let next: Option<i64> =
            tx.query_row("SELECT next_seq FROM projects WHERE kid = ?1", [project], |r| r.get(0)).optional()?;
        match next {
            Some(n) if through >= 0 && through < n => {}
            _ => return Ok(None),
        }
        let n = tx.execute(
            "UPDATE interactions SET acked_ms = ?3 WHERE project = ?1 AND seq <= ?2 AND acked_ms IS NULL",
            params![project, through, now_ms],
        )?;
        tx.commit()?;
        Ok(Some(n))
    }

    /// Removes what the retention rules say: first seen more than the retention ago, or acknowledged more than the
    /// ack window ago.
    pub fn purge(&mut self, now_ms: i64, limits: &Limits) -> Result<usize> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let n = tx.execute(
            "DELETE FROM interactions WHERE first_ms < ?1 OR (acked_ms IS NOT NULL AND acked_ms < ?2)",
            params![now_ms - limits.retention_ms, now_ms - limits.ack_keep_ms],
        )?;
        if n > 0 {
            tx.execute(
                "UPDATE projects SET live = (SELECT COUNT(*) FROM interactions i WHERE i.project = projects.kid)",
                [],
            )?;
        }
        tx.commit()?;
        Ok(n)
    }

    pub fn touch_token(&mut self, id: i64, now_ms: i64) -> Result<()> {
        self.conn.execute("UPDATE tokens SET last_used_ms = ?2 WHERE id = ?1", params![id, now_ms])?;
        Ok(())
    }

    /// Saves the counters of the running server (for `status`) and the per-project dropped totals.
    pub fn save_counters(
        &mut self,
        global: &[(&'static str, u64)],
        dropped: &HashMap<u16, u64>,
        now_ms: i64,
    ) -> Result<()> {
        let tx = self.conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let put = |scope: &str, name: &str, v: i64| -> rusqlite::Result<usize> {
            tx.execute(
                "INSERT INTO counters (scope, name, value) VALUES (?1, ?2, ?3)
                 ON CONFLICT (scope, name) DO UPDATE SET value = ?3",
                params![scope, name, v],
            )
        };
        for (name, v) in global {
            put("global", name, *v as i64)?;
        }
        put("meta", "saved_ms", now_ms)?;
        for (kid, v) in dropped {
            // Only a project that still exists (a removed project's counters are gone with it).
            let alive: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM projects WHERE kid = ?1)", [kid], |r| r.get(0))?;
            if alive {
                put(&format!("project:{kid}"), "dropped", *v as i64)?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}

/// Parses a token's presented text: `Bearer <token>`. Anything else is no token.
pub fn bearer(header_value: &str) -> Option<&str> {
    let (scheme, rest) = header_value.trim().split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(rest.trim()).filter(|t| !t.is_empty())
}

pub(crate) fn bail_unless_loopback(addr: SocketAddr) -> Result<()> {
    if !addr.ip().is_loopback() {
        bail!(
            "the API listens on loopback only in this version ({addr} is not): put a TLS front in front of it, or wait \
             for the pinned certificate (ADR-0024 step 3)"
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: i64 = 1_800_000_000_000;

    fn open() -> (tempdir::Dir, Store) {
        let d = tempdir::Dir::new();
        let s = Store::open(d.path()).unwrap();
        (d, s)
    }

    /// A throwaway directory (no extra dependency).
    mod tempdir {
        pub struct Dir(std::path::PathBuf);
        impl Dir {
            pub fn new() -> Dir {
                static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
                let p = std::env::temp_dir().join(format!(
                    "pm-oastd-unit-{}-{}",
                    std::process::id(),
                    N.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                ));
                let _ = std::fs::remove_dir_all(&p);
                Dir(p)
            }
            pub fn path(&self) -> &std::path::Path {
                &self.0
            }
        }
        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn projects_have_unique_kids_and_epochs_that_are_never_reused() {
        let (_d, mut s) = open();
        let a = s.project_add("acme", NOW).unwrap();
        let b = s.project_add("beta", NOW).unwrap();
        assert_ne!(a.kid, b.kid);
        assert_ne!(a.epoch, b.epoch);
        assert!(s.project_add("acme", NOW).is_err());
        assert!(s.project_add("bad name", NOW).is_err());
        s.project_remove("acme").unwrap();
        let a2 = s.project_add("acme", NOW).unwrap();
        assert_ne!(a2.kid, a.kid);
        assert_ne!(a2.epoch, a.epoch);
        assert_ne!(s.id_key_bytes(&a), s.id_key_bytes(&a2), "an old enrollment cannot mint ids for the new project");
    }

    #[test]
    fn a_token_is_stored_hashed_and_expires_and_revokes() {
        let (_d, mut s) = open();
        s.project_add("acme", NOW).unwrap();
        let t = s.token_create("acme", "ci", None, NOW).unwrap();
        assert!(t.secret.starts_with(TOKEN_PREFIX) && t.secret.len() == TOKEN_PREFIX.len() + 64);
        assert_eq!(t.expires_ms, NOW + 90 * DAY_MS);
        let a = s.authenticate(Some(&t.secret), NOW + 1).unwrap();
        assert_eq!(a.project.name, "acme");
        let dump: Vec<u8> = std::fs::read(s.dir().join("oast.db")).unwrap();
        let wal = std::fs::read(s.dir().join("oast.db-wal")).unwrap_or_default();
        let needle = t.secret.as_bytes();
        assert!(!dump.windows(needle.len()).any(|w| w == needle) && !wal.windows(needle.len()).any(|w| w == needle));
        assert!(s.authenticate(Some(&t.secret), t.expires_ms).is_none(), "expired");
        assert!(s.authenticate(Some("pm3_oast_nope"), NOW).is_none());
        assert!(s.authenticate(None, NOW).is_none());
        s.token_revoke(t.id, NOW).unwrap();
        assert!(s.authenticate(Some(&t.secret), NOW).is_none(), "revoked");
        assert!(s.token_create("acme", "x", Some(366), NOW).is_err(), "a year at most");
        assert!(s.token_create("acme", "x", Some(0), NOW).is_err());
        assert!(s.token_create("nobody", "x", None, NOW).is_err());
    }

    fn cb(kid: u16, id: &str, raw: &[u8], port: u16) -> Stored {
        Stored {
            kid,
            id: id.into(),
            protocol: "http",
            remote: SocketAddr::from(([127, 0, 0, 1], port)),
            name: "/x".into(),
            detail: "GET".into(),
            raw: raw.to_vec(),
            when_ms: NOW,
        }
    }

    #[test]
    fn interactions_get_monotonic_seqs_fold_repeats_and_respect_caps() {
        let (_d, mut s) = open();
        let a = s.project_add("acme", NOW).unwrap();
        let mut lim = Limits { max_per_id: 3, max_interactions: 4, ..Limits::default() };
        assert_eq!(s.store_interaction(&cb(a.kid, "id1", b"one", 1), &lim).unwrap(), Stage::Stored { seq: 1 });
        assert_eq!(
            s.store_interaction(&cb(a.kid, "id1", b"one", 2), &lim).unwrap(),
            Stage::Folded,
            "same source and bytes"
        );
        assert_eq!(s.store_interaction(&cb(a.kid, "id1", b"two", 1), &lim).unwrap(), Stage::Stored { seq: 2 });
        assert_eq!(s.store_interaction(&cb(a.kid, "id1", b"three", 1), &lim).unwrap(), Stage::Stored { seq: 3 });
        assert_eq!(s.store_interaction(&cb(a.kid, "id1", b"four", 1), &lim).unwrap(), Stage::Refused(Refusal::IdCap));
        assert_eq!(s.store_interaction(&cb(a.kid, "id2", b"x", 1), &lim).unwrap(), Stage::Stored { seq: 4 });
        assert_eq!(s.store_interaction(&cb(a.kid, "id3", b"x", 1), &lim).unwrap(), Stage::Refused(Refusal::ProjectCap));
        let rows = s.list(a.kid, 0, 100).unwrap();
        assert_eq!(rows.iter().map(|r| r.seq).collect::<Vec<_>>(), [1, 2, 3, 4]);
        assert_eq!(rows[0].count, 2);
        lim.max_ids_per_day = 1;
        lim.max_interactions = 100;
        assert_eq!(s.store_interaction(&cb(a.kid, "id9", b"x", 1), &lim).unwrap(), Stage::Refused(Refusal::IdsPerDay));
    }

    #[test]
    fn suspended_gone_and_full_store_nothing() {
        let (_d, mut s) = open();
        let a = s.project_add("acme", NOW).unwrap();
        let lim = Limits::default();
        s.project_set_suspended("acme", true).unwrap();
        assert_eq!(s.store_interaction(&cb(a.kid, "i", b"x", 1), &lim).unwrap(), Stage::Refused(Refusal::Suspended));
        s.project_set_suspended("acme", false).unwrap();
        let tiny = Limits { max_db_bytes: 1, ..Limits::default() };
        assert_eq!(s.store_interaction(&cb(a.kid, "i", b"x", 1), &tiny).unwrap(), Stage::Refused(Refusal::StorageFull));
        s.project_remove("acme").unwrap();
        assert_eq!(s.store_interaction(&cb(a.kid, "i", b"x", 1), &lim).unwrap(), Stage::Refused(Refusal::Gone));
    }

    #[test]
    fn ack_and_purge_follow_the_retention_rules() {
        let (_d, mut s) = open();
        let a = s.project_add("acme", NOW).unwrap();
        let lim = Limits::default();
        for (i, raw) in [b"a", b"b", b"c"].iter().enumerate() {
            s.store_interaction(&cb(a.kid, "i", *raw, i as u16 + 1), &lim).unwrap();
        }
        assert_eq!(s.ack(a.kid, 2, NOW).unwrap(), Some(2));
        assert_eq!(s.ack(a.kid, 99, NOW).unwrap(), None, "not this project's cursor");
        assert_eq!(s.purge(NOW + 23 * 3_600_000, &lim).unwrap(), 0);
        assert_eq!(s.purge(NOW + 25 * 3_600_000, &lim).unwrap(), 2, "acked ones go after 24 hours");
        assert_eq!(s.list(a.kid, 0, 10).unwrap().len(), 1);
        assert_eq!(s.purge(NOW + 15 * DAY_MS, &lim).unwrap(), 1, "the rest after 14 days");
        let next = s.store_interaction(&cb(a.kid, "i", b"d", 1), &lim).unwrap();
        assert_eq!(next, Stage::Stored { seq: 4 }, "seq never goes back");
    }

    #[test]
    fn limits_persist_and_load() {
        let (_d, mut s) = open();
        s.set_limit("max_per_id", 7).unwrap();
        assert!(s.set_limit("max_per_id", 0).is_err());
        assert_eq!(s.load_limits().unwrap().max_per_id, 7);
    }

    #[test]
    fn bearer_parsing() {
        assert_eq!(bearer("Bearer abc"), Some("abc"));
        assert_eq!(bearer("bearer  abc "), Some("abc"));
        assert_eq!(bearer("Basic abc"), None);
        assert_eq!(bearer("Bearer"), None);
        assert_eq!(bearer(""), None);
    }
}
