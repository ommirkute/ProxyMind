//! The files of a project's lifecycle (ADR-0023 step 4): backups, the trash, restore, purge.
//!
//! [`Lifecycle`] works on the server home and the catalogue only: it never opens a project as a live `Service`, so the
//! console (`proxymind server project ...`) and the running host share it. The host (`host.rs`) closes a project
//! before calling the steps that move its files.
//!
//! ```text
//! <server home>/projects/<id>/project.pmproj, home/      a managed project (an external one's file is elsewhere)
//!               backups/<id>/<UTC timestamp>.pmproj      snapshots (`VACUUM INTO`), newest `backup_keep` kept
//!               trash/<id>-<unix seconds>/               a deleted project: project.pmproj (+ wal, shm) and home/
//! ```
//!
//! Every directory is mode 0700 and every file 0600 on Unix. Backups are as sensitive as the projects: the API never
//! serves them and they are restored only at the console. Deleting is not a secure wipe (ADR-0013).
//!
//! **Order and idempotence.** The steps of a delete (`finish_delete`) and of a restore can each be run again after a
//! crash: a move that finds its source gone and its destination there is done, and the catalogue records progress
//! (`deleting`, `delete_logged`, `deleted`), so the next start finishes what was begun.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use pm_accounts::{Accounts, HostLimits, PathKind, Project};
use pm_service::pm_store::{self, Store};

/// The server's files and catalogue, for the steps of the lifecycle that do not need an open project.
#[derive(Clone)]
pub struct Lifecycle {
    pub accounts: Arc<Accounts>,
    pub server_home: PathBuf,
    pub limits: HostLimits,
}

/// What `finish_delete` found and wrote, for the log and the tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Deleted {
    pub id: String,
    pub trash_dir: PathBuf,
    /// The project's last chain record (sequence number, hash in hex), when the file could be read.
    pub head: Option<(i64, String)>,
    pub bytes: u64,
}

/// `YYYYMMDDTHHMMSSmmmZ` (UTC) for a Unix time in milliseconds: sortable, and unique enough to name a snapshot.
pub fn stamp(ms: i64) -> String {
    let secs = ms.div_euclid(1000);
    let (days, rem) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    // Civil date from days since 1970-01-01 (Howard Hinnant's algorithm).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}{m:02}{d:02}T{:02}{:02}{:02}{:03}Z", rem / 3600, (rem % 3600) / 60, rem % 60, ms.rem_euclid(1000))
}

/// A private (0700) directory, with its parents up to `stop` made private as they are created.
fn private_dirs(dir: &Path) -> std::io::Result<()> {
    if dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        private_dirs(parent)?;
    }
    std::fs::create_dir(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Moves a file or directory, across file systems too (copy, then remove). The destination must not exist.
fn move_path(src: &Path, dest: &Path) -> std::io::Result<()> {
    if let Some(parent) = dest.parent() {
        private_dirs(parent)?;
    }
    match std::fs::rename(src, dest) {
        Ok(()) => Ok(()),
        Err(_) if src.is_dir() => {
            copy_dir(src, dest)?;
            std::fs::remove_dir_all(src)
        }
        Err(_) => {
            std::fs::copy(src, dest)?;
            std::fs::remove_file(src)
        }
    }
}

fn copy_dir(src: &Path, dest: &Path) -> std::io::Result<()> {
    private_dirs(dest)?;
    for entry in std::fs::read_dir(src)? {
        let entry = entry?;
        let to = dest.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir(&entry.path(), &to)?;
        } else {
            std::fs::copy(entry.path(), &to)?;
        }
    }
    Ok(())
}

/// A file with its `-wal` and `-shm` companions.
fn with_companions(file: &Path) -> Vec<PathBuf> {
    ["", "-wal", "-shm"].iter().map(|s| PathBuf::from(format!("{}{s}", file.display()))).collect()
}

/// The bytes a project's file and write-ahead log take.
pub fn file_bytes(file: &Path) -> u64 {
    with_companions(file).iter().filter_map(|p| std::fs::metadata(p).ok()).map(|m| m.len()).sum()
}

impl Lifecycle {
    pub fn new(accounts: Arc<Accounts>, server_home: PathBuf, limits: HostLimits) -> Self {
        Self { accounts, server_home, limits }
    }

    /// Where a project's file and its `home/` are: a managed project under `projects/<id>/`, an external one at its
    /// registered path (its `home/` is still under the server home).
    pub fn project_paths(server_home: &Path, row: &Project) -> (PathBuf, PathBuf) {
        let dir = server_home.join("projects").join(&row.id);
        let file = match (&row.path_kind, &row.path) {
            (PathKind::External, Some(p)) => PathBuf::from(p),
            _ => dir.join("project.pmproj"),
        };
        (file, dir.join("home"))
    }

    fn paths(&self, row: &Project) -> (PathBuf, PathBuf) {
        Self::project_paths(&self.server_home, row)
    }

    pub fn backups_dir(&self, id: &str) -> PathBuf {
        self.server_home.join("backups").join(id)
    }

    fn trash_root(&self) -> PathBuf {
        self.server_home.join("trash")
    }

    // ---- backups ------------------------------------------------------------------------------------------------

    /// The project's snapshots, oldest first.
    pub fn list_backups(&self, id: &str) -> Vec<PathBuf> {
        let Ok(rd) = std::fs::read_dir(self.backups_dir(id)) else { return Vec::new() };
        let mut v: Vec<PathBuf> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().is_some_and(|e| e == "pmproj"))
            .collect();
        v.sort();
        v
    }

    /// Takes a snapshot of the project's file now (`VACUUM INTO`: consistent, compact, no write-ahead log; works on a
    /// project that is open and one that is closed), records it in the catalogue, and keeps the newest `backup_keep`.
    pub fn backup(&self, row: &Project, now_ms: i64) -> Result<PathBuf, String> {
        let (file, _) = self.paths(row);
        if !file.exists() {
            return Err(format!("the project file {} is missing", file.display()));
        }
        let dir = self.backups_dir(&row.id);
        private_dirs(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        let dest = dir.join(format!("{}.pmproj", stamp(now_ms)));
        pm_store::snapshot(&file, &dest).map_err(|e| format!("{e:#}"))?;
        self.accounts.note_backup(&row.id, now_ms.div_euclid(1000)).map_err(|e| e.to_string())?;
        self.prune_backups(&row.id);
        Ok(dest)
    }

    /// A snapshot when the project changed since the last one and the last one is older than `backup_interval`
    /// (ADR-0023: daily snapshots of every project that changed). `None`: nothing to do.
    pub fn backup_if_due(&self, row: &Project, now_ms: i64) -> Result<Option<PathBuf>, String> {
        let now = now_ms.div_euclid(1000);
        let interval = i64::try_from(self.limits.backup_interval_secs).unwrap_or(i64::MAX);
        if row.last_backup_at.is_some_and(|t| now.saturating_sub(t) < interval) {
            return Ok(None);
        }
        let (file, _) = self.paths(row);
        // The database and a log that holds something: a snapshot's own read connection touches the `-shm` file and
        // can leave an empty log, and neither is a change.
        let changed = with_companions(&file)
            .iter()
            .take(2)
            .filter_map(|p| std::fs::metadata(p).ok().filter(|m| m.len() > 0))
            .filter_map(|m| m.modified().ok())
            .filter_map(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| i64::try_from(d.as_secs()).unwrap_or(i64::MAX))
            .max();
        // Never backed up, or touched since (in the same second counts as touched: an extra copy is cheaper than a
        // missed one): a file nobody wrote to since its last snapshot is not copied again.
        if let (Some(last), Some(mtime)) = (row.last_backup_at, changed)
            && mtime < last
        {
            return Ok(None);
        }
        self.backup(row, now_ms).map(Some)
    }

    /// Removes the oldest snapshots beyond `backup_keep`.
    pub fn prune_backups(&self, id: &str) {
        let all = self.list_backups(id);
        let excess = all.len().saturating_sub(self.limits.backup_keep.max(1));
        for old in all.into_iter().take(excess) {
            let _ = std::fs::remove_file(old);
        }
    }

    // ---- delete -------------------------------------------------------------------------------------------------

    /// The steps of a deletion after the project was closed and its row says `deleting`: a last snapshot, the
    /// deletion record (with the chain's last head) and the removal of memberships, tokens, invites and trust, the
    /// move of the directory into `trash/`, and the `deleted` state. Safe to run again after a crash at any point.
    pub fn finish_delete(&self, id: &str, now_ms: i64) -> Result<Option<Deleted>, String> {
        let Some(row) = self.accounts.get_project(id).map_err(|e| e.to_string())? else { return Ok(None) };
        if row.state != "deleting" {
            return Ok(None);
        }
        let (file, home) = self.paths(&row);
        let mut head = None;
        let mut bytes = file_bytes(&file);
        if !row.delete_logged {
            // The records step has not happened: this is the first run. A last snapshot first, then the head.
            if file.exists() {
                if let Err(e) = self.backup(&row, now_ms) {
                    tracing::warn!("project {id}: no backup before the delete: {e}");
                }
                head = Self::read_head(&file);
                bytes = file_bytes(&file);
            }
            self.accounts
                .finish_delete_records(id, head.as_ref().map(|(s, h)| (*s, h.as_str())), bytes)
                .map_err(|e| e.to_string())?;
        }
        let stamp = row.state_at.unwrap_or_else(|| now_ms.div_euclid(1000));
        let dest = self.trash_root().join(format!("{id}-{stamp}"));
        self.move_into_trash(&row, &file, &home, &dest).map_err(|e| format!("moving {id} to the trash: {e}"))?;
        self.accounts.mark_project_trashed(id, &dest.to_string_lossy()).map_err(|e| e.to_string())?;
        Ok(Some(Deleted { id: id.to_string(), trash_dir: dest, head, bytes }))
    }

    /// The last chain record of a closed project file: its sequence number and hash in hex.
    fn read_head(file: &Path) -> Option<(i64, String)> {
        let store = Store::open_read_only(file).ok()?;
        let last = store.last_audit().ok()??;
        Some((last.seq, last.hash.iter().map(|b| format!("{b:02x}")).collect()))
    }

    fn move_into_trash(&self, row: &Project, file: &Path, home: &Path, dest: &Path) -> std::io::Result<()> {
        private_dirs(dest)?;
        let managed_dir = self.server_home.join("projects").join(&row.id);
        // The project's own files: the managed directory moves whole; an external file moves in beside its home.
        for src in with_companions(file) {
            if src.exists() {
                let name = format!(
                    "project.pmproj{}",
                    src.to_string_lossy().strip_prefix(&*file.to_string_lossy()).unwrap_or("")
                );
                move_path(&src, &dest.join(name))?;
            }
        }
        if home.exists() {
            move_path(home, &dest.join("home"))?;
        }
        // Whatever else the managed directory held goes too; then the empty directory itself.
        if managed_dir.is_dir() {
            for e in std::fs::read_dir(&managed_dir)? {
                let e = e?;
                move_path(&e.path(), &dest.join(e.file_name()))?;
            }
            std::fs::remove_dir(&managed_dir)?;
        }
        Ok(())
    }

    /// Takes a deleted project out of the trash at the console: the directory goes back and the project is `active`
    /// again with `owner` (a user id) as its only owner. It opens in safe mode until an owner confirms its settings.
    pub fn restore_from_trash(&self, id: &str, owner: &str) -> Result<Project, String> {
        let row = self
            .accounts
            .get_project(id)
            .map_err(|e| e.to_string())?
            .filter(|p| p.state == "deleted")
            .ok_or("no such project in the trash")?;
        let (file, home) = self.paths(&row);
        let managed_dir = self.server_home.join("projects").join(id);
        if let Some(trash) = row.trash_dir.as_deref().map(PathBuf::from).filter(|t| t.is_dir()) {
            if file.exists() {
                return Err(format!("{} exists already; nothing was restored", file.display()));
            }
            private_dirs(&managed_dir).map_err(|e| e.to_string())?;
            for suffix in ["", "-wal", "-shm"] {
                let from = trash.join(format!("project.pmproj{suffix}"));
                if from.exists() {
                    move_path(&from, &PathBuf::from(format!("{}{suffix}", file.display())))
                        .map_err(|e| e.to_string())?;
                }
            }
            if trash.join("home").exists() {
                move_path(&trash.join("home"), &home).map_err(|e| e.to_string())?;
            }
            // Anything else in the trash directory (nothing, normally) comes back under the project's directory.
            for e in std::fs::read_dir(&trash).map_err(|e| e.to_string())?.filter_map(Result::ok) {
                move_path(&e.path(), &managed_dir.join(e.file_name())).map_err(|e| e.to_string())?;
            }
            let _ = std::fs::remove_dir(&trash);
        } else if !file.exists() {
            return Err("the trash directory is gone: only a backup could bring the project back".into());
        }
        self.accounts.restore_project_from_trash(id, owner).map_err(|e| e.to_string())
    }

    /// Removes the trash and every backup of each deleted project whose trash has expired, then its catalogue row
    /// (ADR-0023: delete removes backups when the trash expires, not at once). Returns the ids purged.
    pub fn purge_expired(&self, now_secs: i64) -> Vec<String> {
        let expired = match self.accounts.expired_trash(self.limits.trash_days, now_secs) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!("trash not checked: {e}");
                return Vec::new();
            }
        };
        let mut done = Vec::new();
        for p in expired {
            if let Err(e) = self.purge(&p) {
                tracing::warn!("project {}: not purged: {e}", p.id);
            } else {
                done.push(p.id);
            }
        }
        done
    }

    /// Purges one deleted project now: its trash directory, its backups and its row.
    pub fn purge(&self, row: &Project) -> Result<(), String> {
        if row.state != "deleted" {
            return Err("only a deleted project can be purged".into());
        }
        let remove = |p: &Path| match std::fs::remove_dir_all(p) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(format!("removing {}: {e}", p.display())),
        };
        if let Some(t) = row.trash_dir.as_deref() {
            remove(Path::new(t))?;
        }
        remove(&self.backups_dir(&row.id))?;
        self.accounts.forget_project(&row.id).map_err(|e| e.to_string())
    }

    // ---- restore from a backup ----------------------------------------------------------------------------------

    /// Replaces a project's file with one of its backups (the newest, or `which`: a file name in its backup
    /// directory), at the console. The project must not be in use: `suspended` or `archived`, and the server given a
    /// moment to close it. The file that is replaced is kept next to the backups as `replaced-<timestamp>.pmproj`
    /// (counted with them, so only `backup_keep` of the newest survive: restore, then look). The next time the
    /// project opens, its chain says it was restored.
    pub fn restore_backup(&self, id: &str, which: Option<&str>, now_ms: i64) -> Result<PathBuf, String> {
        let row = self.accounts.get_project(id).map_err(|e| e.to_string())?.ok_or("no such project")?;
        if row.state != "suspended" && row.state != "archived" {
            return Err(format!(
                "the project is {}: suspend it first (`proxymind server project suspend {id}`), so that nothing has \
                 it open while its file is replaced",
                row.state
            ));
        }
        let backups = self.list_backups(id);
        let chosen = match which {
            Some(name) => {
                // A name in the project's backup directory, never a path.
                if name.contains(['/', '\\']) || name.contains("..") {
                    return Err("name a file in the project's backup directory, not a path".into());
                }
                backups
                    .iter()
                    .find(|p| p.file_name().is_some_and(|f| f.to_string_lossy() == name))
                    .cloned()
                    .ok_or_else(|| format!("no backup {name} (try `proxymind server project backups {id}`)"))?
            }
            None => backups.last().cloned().ok_or("the project has no backups")?,
        };
        // A backup that does not open is no backup.
        {
            let s = Store::open_read_only(&chosen).map_err(|e| format!("the backup does not open: {e:#}"))?;
            // An older schema is fine: it is migrated when the project opens, with a snapshot taken first.
            s.count_exchanges().map_err(|e| format!("the backup is damaged: {e:#}"))?;
        }
        let (file, home) = self.paths(&row);
        private_dirs(&home).map_err(|e| e.to_string())?;
        if file.exists() {
            let aside = self.backups_dir(id).join(format!("{}-replaced.pmproj", stamp(now_ms)));
            // Keep what is being replaced as a snapshot (a file that will not snapshot is moved aside whole).
            if pm_store::snapshot(&file, &aside).is_err() {
                move_path(&file, &aside).map_err(|e| e.to_string())?;
            }
        }
        let tmp = PathBuf::from(format!("{}.restoring", file.display()));
        std::fs::copy(&chosen, &tmp).map_err(|e| format!("copying the backup: {e}"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).map_err(|e| e.to_string())?;
        }
        for extra in ["-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{extra}", file.display()));
        }
        std::fs::rename(&tmp, &file).map_err(|e| e.to_string())?;
        let name = chosen.file_name().map(|f| f.to_string_lossy().into_owned()).unwrap_or_default();
        self.accounts.note_project_restored(id, &name).map_err(|e| e.to_string())?;
        Ok(chosen)
    }
}

/// Why sealing or unsealing a file failed. The messages never carry the passphrase (nothing here ever holds it in a
/// string that is formatted).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealFailure {
    /// Fewer than 12 characters.
    Weak,
    /// Wrong passphrase, or the sealed file was changed or cut short (they look the same, on purpose).
    Wrong,
    Other(String),
}

impl From<pm_vault::VaultError> for SealFailure {
    fn from(e: pm_vault::VaultError) -> Self {
        match e {
            pm_vault::VaultError::WeakPassphrase => SealFailure::Weak,
            pm_vault::VaultError::Decrypt => SealFailure::Wrong,
            other => SealFailure::Other(other.to_string()),
        }
    }
}

/// Where a project's sealed file is: its file with the extension `pmlock` (beside it, so a managed project's is
/// `projects/<id>/project.pmlock`).
pub fn sealed_path(file: &Path) -> PathBuf {
    file.with_extension("pmlock")
}

/// A private temporary file name beside `file` (`<file>.<tag>`): same directory, so a rename never crosses file systems.
fn beside(file: &Path, tag: &str) -> PathBuf {
    PathBuf::from(format!("{}.{tag}", file.display()))
}

impl Lifecycle {
    /// Replaces a closed project's file with a sealed one (ADR-0023 step 5; `pm-vault`: Argon2id and
    /// ChaCha20-Poly1305). A consistent snapshot is sealed to `<sealed>.partial`, the result is **opened again with the
    /// passphrase** to prove it decrypts, and only then renamed into place. The plaintext file is not touched here:
    /// the caller marks the project `sealed` and then calls [`Lifecycle::finish_seal`], so a stop at any point leaves
    /// either the plaintext alone or both files with the sealed one complete (`settle_sealed` finishes it).
    pub fn seal_file(&self, row: &Project, passphrase: &str, cost: pm_vault::Cost) -> Result<PathBuf, SealFailure> {
        if passphrase.chars().count() < 12 {
            return Err(SealFailure::Weak);
        }
        let (file, _) = self.paths(row);
        if !file.exists() {
            return Err(SealFailure::Other(format!("the project file {} is missing", file.display())));
        }
        let sealed = sealed_path(&file);
        if sealed.exists() {
            return Err(SealFailure::Other(format!("{} exists already", sealed.display())));
        }
        let (snap, partial) = (beside(&file, "sealing-snapshot"), beside(&sealed, "partial"));
        let _ = std::fs::remove_file(&snap);
        let _ = std::fs::remove_file(&partial);
        let made = (|| -> Result<(), SealFailure> {
            pm_store::snapshot(&file, &snap).map_err(|e| SealFailure::Other(format!("{e:#}")))?;
            let io = |e: std::io::Error| SealFailure::Other(e.to_string());
            {
                let mut input = std::io::BufReader::new(std::fs::File::open(&snap).map_err(io)?);
                let mut output = std::io::BufWriter::new(pm_store::create_private(&partial).map_err(io)?);
                pm_vault::seal(&mut input, &mut output, passphrase, cost)?;
                let file = output.into_inner().map_err(|e| SealFailure::Other(e.to_string()))?;
                file.sync_all().map_err(io)?;
            }
            // Open it again: a sealed file that does not open is worse than none.
            let mut check = std::io::BufReader::new(std::fs::File::open(&partial).map_err(io)?);
            pm_vault::open(&mut check, &mut std::io::sink(), passphrase)?;
            Ok(())
        })();
        let _ = std::fs::remove_file(&snap);
        if let Err(e) = made {
            let _ = std::fs::remove_file(&partial);
            return Err(e);
        }
        std::fs::rename(&partial, &sealed).map_err(|e| SealFailure::Other(e.to_string()))?;
        Ok(sealed)
    }

    /// After the project is marked `sealed`: the plaintext file (and its log) and every backup of the project go.
    /// Backups are plaintext copies; keeping them would defeat the seal. Not a secure wipe (ADR-0013).
    pub fn finish_seal(&self, row: &Project) {
        let (file, _) = self.paths(row);
        for p in with_companions(&file) {
            let _ = std::fs::remove_file(p);
        }
        let _ = std::fs::remove_dir_all(self.backups_dir(&row.id));
    }

    /// Opens a sealed project's `.pmlock` into its plaintext file: decrypted to `<file>.unsealing`, checked
    /// (`pm_store::verify_project_file`: opens, schema not newer, `quick_check`, the file's project id is this
    /// project's) and only then renamed into place. The sealed file stays until the caller has marked the project
    /// unsealed and calls [`Lifecycle::finish_unseal`].
    pub fn unseal_file(&self, row: &Project, passphrase: &str) -> Result<(), SealFailure> {
        let (file, _) = self.paths(row);
        let sealed = sealed_path(&file);
        if !sealed.exists() {
            return Err(SealFailure::Other(format!("the sealed file {} is missing", sealed.display())));
        }
        // A plaintext file beside a sealed project is what a stop left behind (or something else's): the sealed file
        // is the project, so the plaintext does not stand in the way.
        for p in with_companions(&file) {
            let _ = std::fs::remove_file(p);
        }
        let tmp = beside(&file, "unsealing");
        let _ = std::fs::remove_file(&tmp);
        let opened = (|| -> Result<(), SealFailure> {
            let io = |e: std::io::Error| SealFailure::Other(e.to_string());
            let mut input = std::io::BufReader::new(std::fs::File::open(&sealed).map_err(io)?);
            let mut output = std::io::BufWriter::new(pm_store::create_private(&tmp).map_err(io)?);
            pm_vault::open(&mut input, &mut output, passphrase)?;
            let f = output.into_inner().map_err(|e| SealFailure::Other(e.to_string()))?;
            f.sync_all().map_err(io)?;
            pm_store::verify_project_file(&tmp, &row.id)
                .map_err(|e| SealFailure::Other(format!("the unsealed file failed its check: {e}")))
        })();
        if let Err(e) = opened {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        std::fs::rename(&tmp, &file).map_err(|e| SealFailure::Other(e.to_string()))
    }

    /// After the project is marked unsealed (`archived`): the sealed file goes.
    pub fn finish_unseal(&self, row: &Project) {
        let (file, _) = self.paths(row);
        let _ = std::fs::remove_file(sealed_path(&file));
    }

    /// Makes the files match the catalogue after a stop in the middle of a seal or an unseal (nothing can be in
    /// progress at start): a sealed project has no plaintext beside its sealed file, and a project that is not sealed
    /// has no sealed file beside its plaintext. Leftover temporary files go. Returns what it did, for the log.
    pub fn settle_sealed(&self) -> Vec<String> {
        let mut done = Vec::new();
        let rows = self.accounts.list_projects().unwrap_or_default();
        for row in rows.iter().filter(|p| !matches!(p.state.as_str(), "deleting" | "deleted" | "importing")) {
            let (file, _) = self.paths(row);
            let sealed = sealed_path(&file);
            for tmp in [beside(&sealed, "partial"), beside(&file, "unsealing"), beside(&file, "sealing-snapshot")] {
                if std::fs::remove_file(&tmp).is_ok() {
                    done.push(format!("{}: removed {}", row.id, tmp.display()));
                }
            }
            if row.state == "sealed" {
                // Backups are plaintext copies: a sealed project has none (one made as the seal finished goes too).
                if self.backups_dir(&row.id).exists() && std::fs::remove_dir_all(self.backups_dir(&row.id)).is_ok() {
                    done.push(format!("{}: removed backups of a sealed project", row.id));
                }
                if sealed.exists() && file.exists() {
                    for p in with_companions(&file) {
                        let _ = std::fs::remove_file(p);
                    }
                    done.push(format!("{}: removed the plaintext file beside the sealed one", row.id));
                } else if !sealed.exists() {
                    tracing::warn!("project {}: it is sealed but {} is missing", row.id, sealed.display());
                }
            } else if sealed.exists() && file.exists() {
                let _ = std::fs::remove_file(&sealed);
                done.push(format!("{}: removed a sealed file the project no longer is", row.id));
            }
        }
        done
    }

    /// The directory exports are made in: `exports/` under the server home (0700). A library host with no server
    /// home uses a private directory under the system's temporary folder.
    pub fn exports_dir(&self) -> PathBuf {
        if self.server_home.as_os_str().is_empty() {
            std::env::temp_dir().join(format!("proxymind-exports-{}", std::process::id()))
        } else {
            self.server_home.join("exports")
        }
    }

    /// Cleans up after a stop in the middle of an import (nothing is in progress at start): every catalogue row still
    /// `importing` is removed with its directory (an import has no members, tokens or trust yet), and `incoming/` is
    /// emptied. Returns what it did, for the log.
    pub fn settle_imports(&self) -> Vec<String> {
        let mut done = Vec::new();
        for row in self.accounts.importing_projects().unwrap_or_default() {
            let dir = self.server_home.join("projects").join(&row.id);
            if dir.exists() && std::fs::remove_dir_all(&dir).is_ok() {
                done.push(format!("{}: removed the directory of an unfinished import", row.id));
            }
            match self.accounts.abort_import_project(&row.id, "the server stopped during the import") {
                Ok(()) => done.push(format!("{}: an unfinished import was abandoned", row.id)),
                Err(e) => tracing::warn!("project {}: the unfinished import could not be removed: {e}", row.id),
            }
        }
        if let Ok(rd) = std::fs::read_dir(crate::import_api::incoming_dir(&self.server_home)) {
            for e in rd.filter_map(Result::ok) {
                let _ = std::fs::remove_file(e.path());
            }
        }
        done
    }

    /// Removes what is left in `exports/` (a stop in the middle of a download): nothing is in progress at start.
    pub fn sweep_exports(&self) {
        let dir = self.exports_dir();
        if let Ok(rd) = std::fs::read_dir(&dir) {
            for e in rd.filter_map(Result::ok) {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stamps_are_utc_and_sort_in_time_order() {
        assert_eq!(stamp(0), "19700101T000000000Z");
        assert_eq!(stamp(1_700_000_000_123), "20231114T221320123Z");
        assert_eq!(stamp(951_782_400_000), "20000229T000000000Z", "a leap day");
        assert!(stamp(1_700_000_000_123) < stamp(1_700_000_000_124));
        assert!(stamp(1_999_999_999_999) < stamp(2_000_000_000_000));
    }
}
