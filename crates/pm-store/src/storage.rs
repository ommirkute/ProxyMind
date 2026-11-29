//! Storage limits and snapshots of a project file (ADR-0023 step 4: quotas and backups).
//!
//! * **A quota is a page limit.** `PRAGMA max_page_count` makes SQLite refuse any statement that would grow the
//!   database past it with "database or disk is full" (`SQLITE_FULL`), whichever code path wrote: the recorder, a
//!   replay, a finding, the full-text indexer. Reads and deletes keep working (a delete only frees pages, and freed
//!   pages are reused before the file grows), which is the behaviour the ADR asks for at 100% of the quota. The limit
//!   belongs to a connection, so [`Store::set_max_bytes`] is called on the write connection of an open project.
//!   Setting it to the current size freezes growth (what the free-disk watermark does).
//! * **A snapshot** is `VACUUM INTO` on its own read-only connection, so it sees one consistent state, never blocks
//!   the project's writer, and works for an open and a closed project alike ([`snapshot`]).

use std::path::Path;

use anyhow::{Context, Result};
use rusqlite::{Connection, OpenFlags};

use crate::Store;

/// What SQLite uses for no limit (`PRAGMA max_page_count` default, 2^32 - 2 pages).
const UNLIMITED_PAGES: u64 = 4_294_967_294;

/// Size of the database file in pages (not counting the write-ahead log).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PageStats {
    pub page_size: u64,
    pub page_count: u64,
    pub freelist_count: u64,
}

impl PageStats {
    /// Bytes the database file holds, freed pages included (they are reused before the file grows).
    pub fn used_bytes(&self) -> u64 {
        self.page_size.saturating_mul(self.page_count)
    }
}

impl Store {
    pub fn page_stats(&self) -> Result<PageStats> {
        let get = |name: &str| -> Result<u64> {
            let v: i64 = self.conn.pragma_query_value(None, name, |r| r.get(0))?;
            Ok(u64::try_from(v).unwrap_or(0))
        };
        Ok(PageStats {
            page_size: get("page_size")?,
            page_count: get("page_count")?,
            freelist_count: get("freelist_count")?,
        })
    }

    /// Limits how large the database file may grow on this connection: `Some(bytes)` (rounded down to whole pages;
    /// never below the current size, which SQLite enforces), or `None` for no limit. Returns the limit now in force,
    /// in bytes (`None`: unlimited).
    pub fn set_max_bytes(&mut self, max: Option<u64>) -> Result<Option<u64>> {
        let stats = self.page_stats()?;
        let pages = match max {
            Some(bytes) => (bytes / stats.page_size.max(1)).clamp(1, UNLIMITED_PAGES),
            None => UNLIMITED_PAGES,
        };
        let now: i64 = self.conn.query_row(&format!("PRAGMA max_page_count = {pages}"), [], |r| r.get(0))?;
        let now = u64::try_from(now).unwrap_or(0);
        Ok((now < UNLIMITED_PAGES).then(|| now.saturating_mul(stats.page_size)))
    }

    /// Stops the database file from growing at all on this connection (it keeps its current size as the limit).
    pub fn freeze_growth(&mut self) -> Result<()> {
        let used = self.page_stats()?.used_bytes();
        self.set_max_bytes(Some(used)).map(drop)
    }
}

/// Whether `e` (or a cause in its chain) is SQLite saying the database or disk is full: a project at its storage
/// quota, or a disk that has no room.
pub fn is_storage_full(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<rusqlite::Error>().is_some_and(
            |r| matches!(r, rusqlite::Error::SqliteFailure(f, _) if f.code == rusqlite::ErrorCode::DiskFull),
        )
    })
}

/// A consistent copy of the project file `src` at `dest` (`VACUUM INTO`: compacted, no WAL, mode 0600 on Unix).
/// `dest` must not exist. Works on an open project: the snapshot is read on its own read-only connection.
pub fn snapshot(src: &Path, dest: &Path) -> Result<()> {
    anyhow::ensure!(!dest.exists(), "{} exists already", dest.display());
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(src, flags).with_context(|| format!("opening {}", src.display()))?;
    conn.busy_timeout(std::time::Duration::from_secs(30))?;
    let target = dest.to_str().context("the snapshot path is not valid text")?;
    // Written under a temporary name and renamed, so a crash never leaves a half-written file under a real name.
    let tmp = format!("{target}.partial");
    let _ = std::fs::remove_file(&tmp);
    let made = conn.execute("VACUUM INTO ?1", [&tmp]);
    if let Err(e) = made {
        let _ = std::fs::remove_file(&tmp);
        return Err(e).with_context(|| format!("snapshot of {}", src.display()));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600))?;
    }
    std::fs::rename(&tmp, dest)?;
    Ok(())
}

/// Whether opening the project file at `path` would migrate its schema (it was made by an older release).
pub fn needs_migration(path: &Path) -> Result<bool> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags)?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0))?;
    Ok(usize::try_from(version).unwrap_or(0) < crate::MIGRATIONS.len())
}

/// Checks a project file that came out of a sealed file (or any copy) before a project is allowed to open it
/// (ADR-0023 step 5, "checks the integrity of the result"): it opens read-only, is not newer than this build's
/// schema, passes SQLite's `quick_check`, and says it is project `expected_id`. Returns the first problem as text.
pub fn verify_project_file(path: &Path, expected_id: &str) -> std::result::Result<(), String> {
    let flags = OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = Connection::open_with_flags(path, flags).map_err(|e| format!("the file does not open: {e}"))?;
    let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).map_err(|e| e.to_string())?;
    if usize::try_from(version).unwrap_or(usize::MAX) > crate::MIGRATIONS.len() {
        return Err("the file was made by a newer release".into());
    }
    let verdict: String = conn.pragma_query_value(None, "quick_check", |r| r.get(0)).map_err(|e| e.to_string())?;
    if verdict != "ok" {
        return Err(format!("the file is damaged: {verdict}"));
    }
    let id: Option<String> =
        match conn.query_row("SELECT value FROM settings WHERE key = 'project_id'", [], |r| r.get(0)) {
            Ok(v) => Some(v),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e.to_string()),
        };
    if id.as_deref() != Some(expected_id) {
        return Err("the file is another project's".into());
    }
    Ok(())
}
