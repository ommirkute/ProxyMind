//! The project lifecycle in the catalogue (ADR-0023 step 4): rename, archive, unarchive, suspend, delete with a trash,
//! backups' bookkeeping, quota levels and the notes a closed project's own audit chain is owed.
//!
//! * **A resumable state machine.** Every transition is one transaction on the `projects` row (plus its security-log
//!   record); the file work follows and is idempotent, so a crash between the two is finished at the next start:
//!
//!   ```text
//!   active <-> archived                 (owner: one row update; the host closes the project, nothing opens it)
//!   archived <-> sealed                 (owner: the file is replaced by a `.pmlock`, ADR-0023 step 5; one row update
//!                                        made after the sealed file is complete and checked, then the plaintext goes)
//!   active|archived <-> suspended       (server administrator: for incidents; `prior_state` says where it returns)
//!   active|archived|suspended -> deleting -> deleted -> (row removed)
//!        ^ owner, or the console           ^ the files are in trash/      ^ the trash expired: the row, the trash
//!                                                                           and every backup go together
//!   ```
//!
//!   `deleting` is the one multi-step transition. [`Accounts::begin_delete_project`] records the intent; the steps the
//!   caller then runs (close the project, read its last chain head, [`Accounts::finish_delete_records`], move the
//!   directory, [`Accounts::mark_project_trashed`]) are each safe to run again, and `deleting` rows are found at
//!   start ([`Accounts::deleting_projects`]) and finished.
//! * **Who.** The owner of a project archives, unarchives and deletes it (the API has checked the fresh sign-in; this
//!   crate checks the membership again). A server administrator who is not a member can suspend and unsuspend and
//!   nothing else through the API; the console (`CONSOLE`) can do everything, as the person with the machine can.
//! * **The security log** gets a record for each transition. A deletion's record carries the project's last chain head
//!   and record count, because the project's own chain dies with its file.
//! * **Chain notes.** The project's own audit chain cannot be written while the project is closed, so a transition
//!   leaves a note in the row that the host writes into the chain when the project next opens (or closes).

use rusqlite::{OptionalExtension, Transaction};
use serde::{Deserialize, Serialize};

use crate::error::{AccountError, Result};
use crate::model::Role;
use crate::projects::{Project, valid_project_id};
use crate::store::Accounts;
use crate::tokens::CONSOLE;
use crate::users::find_user;

/// What a project's own chain is told when the project next opens (see the module doc).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainNote {
    /// Unix seconds.
    pub at: i64,
    /// `project_renamed`, `project_archived`, `project_unarchived`, `project_suspended`, `project_unsuspended`,
    /// `project_restored`, `project_quota`...
    pub action: String,
    /// Who: `user:<id>` or `console`.
    pub by: String,
    pub detail: String,
}

/// A project as a server administrator sees it (`/admin/projects`): metadata only, never content or counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminProject {
    pub project: Project,
    /// The usernames of the active owners.
    pub owners: Vec<String>,
}

fn by_label(acting: &str) -> String {
    if acting == CONSOLE { CONSOLE.to_string() } else { format!("user:{acting}") }
}

fn state_of(tx: &Transaction<'_>, id: &str) -> Result<Option<(String, String)>> {
    Ok(tx
        .query_row("SELECT state, name FROM projects WHERE id = ?1", [id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?)
}

pub(crate) fn push_note(tx: &Transaction<'_>, id: &str, note: &ChainNote) -> Result<()> {
    let have: Option<String> =
        tx.query_row("SELECT chain_notes FROM projects WHERE id = ?1", [id], |r| r.get(0)).optional()?.flatten();
    let mut list: Vec<ChainNote> = have.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
    list.push(note.clone());
    // A project nobody opens for a long time must not grow without bound: the newest 50 are kept.
    let keep = list.len().saturating_sub(50);
    let json = serde_json::to_string(&list[keep..]).map_err(|e| AccountError::Internal(e.to_string()))?;
    tx.execute("UPDATE projects SET chain_notes = ?2 WHERE id = ?1", rusqlite::params![id, json])?;
    Ok(())
}

impl Accounts {
    /// The console, or an active owner of the project (a server administrator who is not a member is not one).
    fn require_owner_or_console(tx: &Transaction<'_>, acting: &str, id: &str) -> Result<()> {
        if acting == CONSOLE {
            return Ok(());
        }
        if Self::is_project_owner(tx, acting, id)? { Ok(()) } else { Err(AccountError::NotAuthorised) }
    }

    /// The console, or an active server administrator.
    fn require_admin_or_console(tx: &Transaction<'_>, acting: &str) -> Result<()> {
        if acting == CONSOLE { Ok(()) } else { Self::require_admin(tx, acting).map(|_| ()) }
    }

    fn project_in(&self, id: &str) -> Result<Project> {
        self.get_project(id)?.ok_or(AccountError::InvalidArgument("no such project"))
    }

    /// Changes a project's state in one transaction: the row, the security-log record and the chain note. `from` are
    /// the states it may leave. `prior` is stored for a state that remembers where it came from.
    #[allow(clippy::too_many_arguments)]
    fn transition(
        &self,
        tx: &Transaction<'_>,
        id: &str,
        from: &[&str],
        to: &str,
        prior: Option<&str>,
        kind: &str,
        acting: &str,
        detail: &str,
    ) -> Result<()> {
        let Some((state, name)) = state_of(tx, id)? else {
            return Err(AccountError::InvalidArgument("no such project"));
        };
        if !from.contains(&state.as_str()) {
            return Err(AccountError::InvalidArgument("the project is not in a state that allows this"));
        }
        let now = self.now();
        tx.execute(
            "UPDATE projects SET state = ?2, state_at = ?3, prior_state = ?4 WHERE id = ?1",
            rusqlite::params![id, to, now, prior],
        )?;
        let by = by_label(acting);
        push_note(tx, id, &ChainNote { at: now, action: kind.into(), by: by.clone(), detail: detail.into() })?;
        // The id and the new state first: the log clips long text, and the name is the part that may be cut.
        self.audit(tx, kind, None, &by, None, &format!("{id} {to} {name}"))
    }

    /// Renames a project (the catalogue's display name; the file is not touched). The owner, or the console.
    pub fn rename_project_by(&self, acting: &str, id: &str, name: &str) -> Result<Project> {
        let name = crate::projects::clean_name(name)?;
        self.tx(|tx| {
            Self::require_owner_or_console(tx, acting, id)?;
            let Some((state, old)) = state_of(tx, id)? else {
                return Err(AccountError::InvalidArgument("no such project"));
            };
            if matches!(state.as_str(), "deleting" | "deleted") {
                return Err(AccountError::InvalidArgument("the project is being deleted"));
            }
            tx.execute("UPDATE projects SET name = ?2 WHERE id = ?1", rusqlite::params![id, name])?;
            let by = by_label(acting);
            push_note(
                tx,
                id,
                &ChainNote {
                    at: self.now(),
                    action: "project_renamed".into(),
                    by: by.clone(),
                    detail: format!("{old} -> {name}"),
                },
            )?;
            self.audit(tx, "project_renamed", None, &by, None, &format!("{id} {name}"))
        })?;
        self.project_in(id)
    }

    /// Archives a project: the host closes it and never opens it (no schedules, no checkpoint task, tokens and
    /// requests get the uniform 404) until it is unarchived. The owner, or the console.
    pub fn archive_project(&self, acting: &str, id: &str) -> Result<Project> {
        self.tx(|tx| {
            Self::require_owner_or_console(tx, acting, id)?;
            self.transition(tx, id, &["active"], "archived", None, "project_archived", acting, "")
        })?;
        self.project_in(id)
    }

    /// Makes an archived project active again. The owner, or the console.
    pub fn unarchive_project(&self, acting: &str, id: &str) -> Result<Project> {
        self.tx(|tx| {
            Self::require_owner_or_console(tx, acting, id)?;
            self.transition(tx, id, &["archived"], "active", None, "project_unarchived", acting, "")
        })?;
        self.project_in(id)
    }

    /// Marks an archived project `sealed`: its file has been replaced by a sealed file (`.pmlock`) that the caller made
    /// and checked, and nothing opens it until an owner unseals it. The owner, or the console. The passphrase is not
    /// here and never was: the catalogue records that a project is sealed, not how.
    pub fn seal_project(&self, acting: &str, id: &str) -> Result<Project> {
        self.tx(|tx| {
            Self::require_owner_or_console(tx, acting, id)?;
            self.transition(tx, id, &["archived"], "sealed", None, "project_sealed", acting, "")
        })?;
        self.project_in(id)
    }

    /// Takes a sealed project back to `archived`: its file is plaintext again (the caller unsealed it and checked the
    /// result). The owner, or the console.
    pub fn unseal_project(&self, acting: &str, id: &str) -> Result<Project> {
        self.tx(|tx| {
            Self::require_owner_or_console(tx, acting, id)?;
            self.transition(tx, id, &["sealed"], "archived", None, "project_unsealed", acting, "")
        })?;
        self.project_in(id)
    }

    /// Records a whole-file export (or the arming of an export with secrets) in the security log. `kind` is one of
    /// `project_exported`, `project_exported_with_secrets`, `project_export_secrets_armed`; `detail` is fixed words
    /// and ids (never a passphrase), and the log clips it.
    pub fn note_project_export(&self, acting: &str, id: &str, kind: &str, detail: &str) -> Result<()> {
        if !matches!(kind, "project_exported" | "project_exported_with_secrets" | "project_export_secrets_armed") {
            return Err(AccountError::InvalidArgument("not an export record"));
        }
        self.tx(|tx| {
            let Some((_, name)) = state_of(tx, id)? else {
                return Err(AccountError::InvalidArgument("no such project"));
            };
            self.audit(tx, kind, Some(acting), &by_label(acting), None, &format!("{id} {detail} {name}"))
        })
    }

    /// Suspends a project, for an incident: the host will not open it. A server administrator, or the console. An
    /// active or archived project can be suspended and returns to that state.
    pub fn suspend_project(&self, acting: &str, id: &str, reason: &str) -> Result<Project> {
        self.tx(|tx| {
            Self::require_admin_or_console(tx, acting)?;
            let state = state_of(tx, id)?.map(|s| s.0).unwrap_or_default();
            if state != "active" && state != "archived" {
                return Err(AccountError::InvalidArgument("only an active or archived project can be suspended"));
            }
            self.transition(
                tx,
                id,
                &["active", "archived"],
                "suspended",
                Some(&state),
                "project_suspended",
                acting,
                reason,
            )
        })?;
        self.project_in(id)
    }

    /// Lifts a suspension. A server administrator, or the console.
    pub fn unsuspend_project(&self, acting: &str, id: &str) -> Result<Project> {
        self.tx(|tx| {
            Self::require_admin_or_console(tx, acting)?;
            let back: Option<String> = tx
                .query_row("SELECT prior_state FROM projects WHERE id = ?1 AND state = 'suspended'", [id], |r| r.get(0))
                .optional()?
                .flatten();
            let to = if back.as_deref() == Some("archived") { "archived" } else { "active" };
            self.transition(tx, id, &["suspended"], to, None, "project_unsuspended", acting, "")
        })?;
        self.project_in(id)
    }

    /// Starts deleting a project: its state becomes `deleting` (the host stops opening it at once). The owner (who has
    /// typed the project's name: `confirm_name` must equal it), or the console (`confirm_name` is not asked of it). A
    /// project that is already `deleting` is returned as it is, so a retry is harmless.
    pub fn begin_delete_project(&self, acting: &str, id: &str, confirm_name: Option<&str>) -> Result<Project> {
        self.tx(|tx| {
            Self::require_owner_or_console(tx, acting, id)?;
            let Some((state, name)) = state_of(tx, id)? else {
                return Err(AccountError::InvalidArgument("no such project"));
            };
            if state == "deleting" {
                return Ok(());
            }
            if acting != CONSOLE {
                if confirm_name.map(str::trim) != Some(name.as_str()) {
                    return Err(AccountError::InvalidArgument("type the project's name to confirm deleting it"));
                }
                if state == "sealed" {
                    return Err(AccountError::InvalidArgument(
                        "the project is sealed: unseal it before deleting it (state)",
                    ));
                }
                if state != "active" && state != "archived" {
                    return Err(AccountError::InvalidArgument("the project is not in a state that allows this"));
                }
            }
            if state == "sealed" {
                return Err(AccountError::InvalidArgument(
                    "the project is sealed: unseal it before deleting it (state)",
                ));
            }
            if !matches!(state.as_str(), "active" | "archived" | "suspended") {
                return Err(AccountError::InvalidArgument("the project is not in a state that allows this"));
            }
            let now = self.now();
            tx.execute(
                "UPDATE projects SET state = 'deleting', prior_state = ?2, state_at = ?3, deleted_by = ?4, \
                 delete_logged = 0 WHERE id = ?1",
                rusqlite::params![id, state, now, by_label(acting)],
            )?;
            self.audit(tx, "project_delete_started", None, &by_label(acting), None, &format!("{id} {name}"))
        })?;
        self.project_in(id)
    }

    /// Projects whose deletion began and is not finished: found at start, and finished.
    pub fn deleting_projects(&self) -> Result<Vec<Project>> {
        Ok(self.list_projects()?.into_iter().filter(|p| p.state == "deleting").collect())
    }

    /// The step of a deletion that must happen once: the deletion record in the security log (project id, who, the
    /// project's last chain head and record count, size, name), then the memberships, tokens, invites and trust of the
    /// project are removed, and the default project is unset if it was this one, all in one transaction. A second call
    /// does nothing. `head` is the project's last chain record (its sequence number and hash in hex) when it could be
    /// read, `size` the file's bytes.
    pub fn finish_delete_records(&self, id: &str, head: Option<(i64, &str)>, size: u64) -> Result<()> {
        self.tx(|tx| {
            let row: Option<(String, String, Option<String>, i64)> = tx
                .query_row("SELECT state, name, deleted_by, delete_logged FROM projects WHERE id = ?1", [id], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                })
                .optional()?;
            let Some((state, name, by, logged)) = row else { return Ok(()) };
            if state != "deleting" || logged != 0 {
                return Ok(());
            }
            let now = self.now();
            let (seq, hash) = head.map_or((0, "none"), |(s, h)| (s, h));
            let by = by.unwrap_or_else(|| CONSOLE.to_string());
            // Hash before the name: the log clips long text and the name is the part that may be cut.
            self.audit(
                tx,
                "project_deleted",
                None,
                &by,
                None,
                &format!("{id} head={hash} records={seq} bytes={size} {name}"),
            )?;
            let tokens: Vec<String> = {
                let mut stmt = tx.prepare("SELECT id FROM tokens WHERE project_id = ?1 AND revoked_at IS NULL")?;
                stmt.query_map([id], |r| r.get(0))?.collect::<std::result::Result<_, _>>()?
            };
            for t in &tokens {
                tx.execute(
                    "UPDATE tokens SET revoked_at = ?1, revoked_reason = 'project_deleted' WHERE id = ?2",
                    rusqlite::params![now, t],
                )?;
                self.token_uses.forget(t);
            }
            tx.execute(
                "UPDATE invites SET revoked_at = ?1 WHERE project_id = ?2 AND used_at IS NULL AND revoked_at IS NULL",
                rusqlite::params![now, id],
            )?;
            let members = tx.execute("DELETE FROM memberships WHERE project_id = ?1", [id])?;
            tx.execute("DELETE FROM project_trust WHERE project_id = ?1", [id])?;
            tx.execute("DELETE FROM server_settings WHERE key = 'default_project' AND value = ?1", [id])?;
            tx.execute("UPDATE projects SET delete_logged = 1, chain_notes = NULL WHERE id = ?1", [id])?;
            self.audit(
                tx,
                "project_access_removed",
                None,
                "system",
                None,
                &format!("{id} members={members} tokens={}", tokens.len()),
            )
        })
    }

    /// The directory is in the trash: the project is `deleted` and its trash clock starts now.
    pub fn mark_project_trashed(&self, id: &str, trash_dir: &str) -> Result<()> {
        self.tx(|tx| {
            let n = tx.execute(
                "UPDATE projects SET state = 'deleted', trash_dir = ?2, state_at = ?3, resident = 0 \
                 WHERE id = ?1 AND state = 'deleting' AND delete_logged = 1",
                rusqlite::params![id, trash_dir, self.now()],
            )?;
            if n == 0 {
                // Already marked (a retry after a crash), or the records step has not happened yet.
                return Ok(());
            }
            self.audit(tx, "project_trashed", None, "system", None, &format!("{id} {trash_dir}"))
        })
    }

    /// Deleted projects whose trash has expired: they went there `trash_days` or more days before `now`.
    pub fn expired_trash(&self, trash_days: u64, now: i64) -> Result<Vec<Project>> {
        let span = i64::try_from(trash_days.saturating_mul(86_400)).unwrap_or(i64::MAX);
        Ok(self
            .list_projects()?
            .into_iter()
            .filter(|p| p.state == "deleted" && p.state_at.is_some_and(|t| now.saturating_sub(t) >= span))
            .collect())
    }

    /// Removes a deleted project's row for good, once its trash and backups are gone (the caller removed them). The
    /// security log keeps the deletion record and gets a purge record.
    pub fn forget_project(&self, id: &str) -> Result<()> {
        self.tx(|tx| {
            let Some((state, name)) = state_of(tx, id)? else { return Ok(()) };
            if state != "deleted" {
                return Err(AccountError::InvalidArgument("only a deleted project can be purged"));
            }
            tx.execute("DELETE FROM projects WHERE id = ?1", [id])?;
            self.audit(tx, "project_purged", None, "system", None, &format!("{id} {name}"))
        })
    }

    /// Takes a project out of the trash at the console: it becomes `active` again with `owner` (a user id) as its
    /// owner, because its memberships went with the delete. Its trust record went too, so it opens in safe mode until
    /// an owner confirms its settings. The caller moves the directory back first.
    pub fn restore_project_from_trash(&self, id: &str, owner: &str) -> Result<Project> {
        self.tx(|tx| {
            if state_of(tx, id)?.map(|s| s.0).as_deref() != Some("deleted") {
                return Err(AccountError::InvalidArgument("only a project in the trash can be restored from it"));
            }
            find_user(tx, owner)?.ok_or(AccountError::NoSuchUser)?;
            let now = self.now();
            tx.execute(
                "UPDATE projects SET state = 'active', state_at = ?2, trash_dir = NULL, prior_state = NULL, \
                 deleted_by = NULL, delete_logged = 0, quota_level = 0, chain_notes = NULL WHERE id = ?1",
                rusqlite::params![id, now],
            )?;
            tx.execute(
                "INSERT INTO memberships (project_id, user_id, role, created_at, created_by) \
                 VALUES (?1, ?2, 'owner', ?3, ?4) ON CONFLICT(project_id, user_id) DO UPDATE SET role = 'owner'",
                rusqlite::params![id, owner, now, CONSOLE],
            )?;
            push_note(
                tx,
                id,
                &ChainNote {
                    at: now,
                    action: "project_restored".into(),
                    by: CONSOLE.into(),
                    detail: "from the trash; its members and trust were removed when it was deleted".into(),
                },
            )?;
            self.audit(tx, "project_restored", Some(owner), CONSOLE, None, &format!("{id} trash"))
        })?;
        self.project_in(id)
    }

    /// Notes that a project's file was replaced from a backup at the console (the chain is told on the next open).
    pub fn note_project_restored(&self, id: &str, backup: &str) -> Result<()> {
        self.tx(|tx| {
            let Some((_, name)) = state_of(tx, id)? else {
                return Err(AccountError::InvalidArgument("no such project"));
            };
            push_note(
                tx,
                id,
                &ChainNote {
                    at: self.now(),
                    action: "project_restored".into(),
                    by: CONSOLE.into(),
                    detail: format!("file replaced from backup {backup}"),
                },
            )?;
            tx.execute("UPDATE projects SET quota_level = 0 WHERE id = ?1", [id])?;
            self.audit(tx, "project_restored", None, CONSOLE, None, &format!("{id} backup {backup} {name}"))
        })
    }

    /// Makes `owner` (a user id) an owner of a project that has none (every owner removed or disabled), at the
    /// console: ADR-0023's "assign an owner to an orphaned project". Audited in the security log and the project's
    /// chain. Refused when the project has an active owner already.
    pub fn assign_owner(&self, id: &str, owner: &str) -> Result<()> {
        self.tx(|tx| {
            let Some((state, _)) = state_of(tx, id)? else {
                return Err(AccountError::InvalidArgument("no such project"));
            };
            if matches!(state.as_str(), "deleting" | "deleted") {
                return Err(AccountError::InvalidArgument("the project is being deleted"));
            }
            let user = find_user(tx, owner)?.ok_or(AccountError::NoSuchUser)?;
            let owners: i64 = tx.query_row(
                "SELECT count(*) FROM memberships m JOIN users u ON u.id = m.user_id \
                 WHERE m.project_id = ?1 AND m.role = 'owner' AND u.status = 'active'",
                [id],
                |r| r.get(0),
            )?;
            if owners > 0 {
                return Err(AccountError::InvalidArgument(
                    "the project has an owner; owners are managed by its owners",
                ));
            }
            tx.execute(
                "INSERT INTO memberships (project_id, user_id, role, created_at, created_by) \
                 VALUES (?1, ?2, 'owner', ?3, ?4) ON CONFLICT(project_id, user_id) DO UPDATE SET role = 'owner'",
                rusqlite::params![id, owner, self.now(), CONSOLE],
            )?;
            push_note(
                tx,
                id,
                &ChainNote {
                    at: self.now(),
                    action: "owner_assigned".into(),
                    by: CONSOLE.into(),
                    detail: format!("{} (the project had no active owner)", user.username),
                },
            )?;
            self.audit(tx, "project_owner_assigned", Some(owner), CONSOLE, None, id)
        })
    }

    /// The projects a server administrator may see: names, states, sizes and owners, never content.
    pub fn admin_projects(&self) -> Result<Vec<AdminProject>> {
        let projects = self.list_projects()?;
        let conn = self.conn();
        let mut stmt = conn.prepare(
            "SELECT m.project_id, u.username FROM memberships m JOIN users u ON u.id = m.user_id \
             WHERE m.role = 'owner' AND u.status = 'active' ORDER BY m.project_id, u.username",
        )?;
        let rows: Vec<(String, String)> =
            stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<std::result::Result<_, _>>()?;
        Ok(projects
            .into_iter()
            .map(|project| {
                let owners = rows.iter().filter(|(p, _)| *p == project.id).map(|(_, u)| u.clone()).collect();
                AdminProject { project, owners }
            })
            .collect())
    }

    /// Whether `username` is an active account that is a member of the project with at least `min` (the check
    /// scheduled work asks at fire time). `Err` carries the reason to show.
    pub fn may_run_scheduled(
        &self,
        project_id: &str,
        username: &str,
        min: Role,
    ) -> Result<std::result::Result<(), String>> {
        let conn = self.conn();
        // The actor of a person is `human:<username>`, or `human:<id>` for a name an actor cannot carry.
        let user = match crate::users::find_user_by_name(&conn, username)? {
            Some(u) => Some(u),
            None => find_user(&conn, username)?,
        };
        let Some(user) = user.filter(|u| u.status == crate::model::UserStatus::Active) else {
            return Ok(Err("the account is gone or disabled".into()));
        };
        let role: Option<String> = conn
            .query_row(
                "SELECT role FROM memberships WHERE project_id = ?1 AND user_id = ?2",
                [project_id, user.id.as_str()],
                |r| r.get(0),
            )
            .optional()?;
        Ok(match role.and_then(|r| Role::parse(&r).ok()) {
            None => Err("the person is no longer a member of the project".into()),
            Some(r) if r.rank() < min.rank() => Err(format!("the person's role is now {}", r.as_str())),
            Some(_) => Ok(()),
        })
    }

    // ---- backups, quotas, notes -------------------------------------------------------------------------------

    /// Records when the newest backup of a project was taken.
    pub fn note_backup(&self, id: &str, at: i64) -> Result<()> {
        self.conn().execute("UPDATE projects SET last_backup_at = ?2 WHERE id = ?1", rusqlite::params![id, at])?;
        Ok(())
    }

    /// Sets the project's size limit (a server administrator, or the console). Audited.
    pub fn set_project_max_bytes(&self, acting: &str, id: &str, max_bytes: i64) -> Result<Project> {
        if max_bytes <= 0 {
            return Err(AccountError::InvalidArgument("a size limit is more than zero bytes"));
        }
        self.tx(|tx| {
            Self::require_admin_or_console(tx, acting)?;
            let n = tx.execute(
                "UPDATE projects SET max_bytes = ?2, quota_level = 0 WHERE id = ?1",
                rusqlite::params![id, max_bytes],
            )?;
            if n == 0 {
                return Err(AccountError::InvalidArgument("no such project"));
            }
            self.audit(tx, "project_quota_set", None, &by_label(acting), None, &format!("{id} {max_bytes}"))
        })?;
        self.project_in(id)
    }

    /// Records the project's quota level (0 under 90%, 1 at or over 90%, 2 at the limit) and, when it changed, writes
    /// the security-log entry and a chain note. Returns the previous level, or `None` when nothing changed.
    pub fn set_quota_level(&self, id: &str, level: i64, used: u64, limit: i64) -> Result<Option<i64>> {
        self.tx(|tx| {
            let old: Option<i64> =
                tx.query_row("SELECT quota_level FROM projects WHERE id = ?1", [id], |r| r.get(0)).optional()?;
            let Some(old) = old.filter(|o| *o != level) else { return Ok(None) };
            tx.execute("UPDATE projects SET quota_level = ?2 WHERE id = ?1", rusqlite::params![id, level])?;
            let (kind, text) = match level {
                0 => ("project_quota_ok", "room again"),
                1 => ("project_quota_warning", "90% of the size limit used"),
                _ => ("project_quota_reached", "size limit reached: recording and writes stop"),
            };
            push_note(
                tx,
                id,
                &ChainNote {
                    at: self.now(),
                    action: kind.into(),
                    by: "system".into(),
                    detail: format!("{text} ({used} of {limit} bytes)"),
                },
            )?;
            self.audit(tx, kind, None, "system", None, &format!("{id} used={used} limit={limit}"))?;
            Ok(Some(old))
        })
    }

    /// Notes waiting to be written into a project's own audit chain.
    pub fn chain_notes(&self, id: &str) -> Result<Vec<ChainNote>> {
        let text: Option<String> = self
            .conn()
            .query_row("SELECT chain_notes FROM projects WHERE id = ?1", [id], |r| r.get(0))
            .optional()?
            .flatten();
        Ok(text.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default())
    }

    /// Drops the first `n` notes (the ones just written into the chain); newer ones stay.
    pub fn clear_chain_notes(&self, id: &str, n: usize) -> Result<()> {
        self.tx(|tx| {
            let have: Option<String> = tx
                .query_row("SELECT chain_notes FROM projects WHERE id = ?1", [id], |r| r.get(0))
                .optional()?
                .flatten();
            let mut list: Vec<ChainNote> = have.and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
            list.drain(..n.min(list.len()));
            let json = if list.is_empty() {
                None
            } else {
                Some(serde_json::to_string(&list).map_err(|e| AccountError::Internal(e.to_string()))?)
            };
            tx.execute("UPDATE projects SET chain_notes = ?2 WHERE id = ?1", rusqlite::params![id, json])?;
            Ok(())
        })
    }

    /// How many projects the catalogue holds (deleted ones in the trash count: they still take room).
    pub fn count_projects(&self) -> Result<usize> {
        let n: i64 = self.conn().query_row("SELECT count(*) FROM projects", [], |r| r.get(0))?;
        Ok(usize::try_from(n).unwrap_or(0))
    }

    // ---- import (ADR-0023 step 6) ------------------------------------------------------------------------------

    /// Starts importing a project: a catalogue row in the state `importing` (nothing opens it, nobody is a member of it,
    /// every route answers the uniform 404) under a **new** id. A server administrator, or the console. `owner` is a
    /// user id; it must be an active account. The caller rebuilds the file and then calls
    /// [`Accounts::finish_import_project`] or [`Accounts::abort_import_project`]; a stop in between is cleaned up at the
    /// next start (`importing_projects`).
    pub fn begin_import_project(
        &self,
        acting: &str,
        id: &str,
        name: &str,
        owner: &str,
        max_bytes: Option<i64>,
    ) -> Result<Project> {
        if !valid_project_id(id) {
            return Err(AccountError::InvalidArgument("a project id is 24 lower-case hex digits"));
        }
        let name = crate::projects::clean_name(name)?;
        self.tx(|tx| {
            Self::require_admin_or_console(tx, acting)?;
            let user = find_user(tx, owner)?.ok_or(AccountError::NoSuchUser)?;
            if user.status != crate::model::UserStatus::Active {
                return Err(AccountError::InvalidArgument("the first owner's account is disabled"));
            }
            tx.execute(
                "INSERT INTO projects (id, name, state, created_by, created_at, path_kind, path, max_bytes, audit_key, state_at) \
                 VALUES (?1, ?2, 'importing', ?3, ?4, 'managed', NULL, ?5, 'project', ?4)",
                rusqlite::params![id, name, acting, self.now(), max_bytes.unwrap_or(crate::projects::DEFAULT_MAX_BYTES)],
            )?;
            self.audit(tx, "project_import_started", Some(owner), &by_label(acting), None, &format!("{id} {name}"))
        })?;
        self.project_in(id)
    }

    /// The rebuilt file is in place and checked: the project becomes `active`, `owner` its first owner. It has **no
    /// trust record**, so it opens in safe mode until an owner confirms its settings (F-2). `detail` (the imported
    /// file's hash and the original id) goes into the security log.
    pub fn finish_import_project(&self, acting: &str, id: &str, owner: &str, detail: &str) -> Result<Project> {
        self.tx(|tx| {
            if state_of(tx, id)?.map(|s| s.0).as_deref() != Some("importing") {
                return Err(AccountError::InvalidArgument("the project is not being imported (state)"));
            }
            let user = find_user(tx, owner)?.ok_or(AccountError::NoSuchUser)?;
            if user.status != crate::model::UserStatus::Active {
                return Err(AccountError::InvalidArgument("the first owner's account is disabled"));
            }
            let now = self.now();
            tx.execute(
                "UPDATE projects SET state = 'active', state_at = ?2, prior_state = NULL WHERE id = ?1",
                rusqlite::params![id, now],
            )?;
            tx.execute(
                "INSERT INTO memberships (project_id, user_id, role, created_at, created_by) \
                 VALUES (?1, ?2, 'owner', ?3, ?4) ON CONFLICT(project_id, user_id) DO UPDATE SET role = 'owner'",
                rusqlite::params![id, owner, now, acting],
            )?;
            tx.execute("DELETE FROM project_trust WHERE project_id = ?1", [id])?;
            self.audit(tx, "project_imported", Some(owner), &by_label(acting), None, &format!("{id} {detail}"))
        })?;
        self.project_in(id)
    }

    /// An import that did not finish: the row goes (it never had members, tokens or trust). Does nothing for a project
    /// that is not `importing`.
    pub fn abort_import_project(&self, id: &str, why: &str) -> Result<()> {
        self.tx(|tx| {
            if state_of(tx, id)?.map(|s| s.0).as_deref() != Some("importing") {
                return Ok(());
            }
            tx.execute("DELETE FROM projects WHERE id = ?1 AND state = 'importing'", [id])?;
            self.audit(tx, "project_import_failed", None, "system", None, &format!("{id} {why}"))
        })
    }

    /// Imports that a stop left half done: found at start, and cleaned up (`abort_import_project`, and the directory).
    pub fn importing_projects(&self) -> Result<Vec<Project>> {
        Ok(self.list_projects()?.into_iter().filter(|p| p.state == "importing").collect())
    }

    /// Validates an id the caller is about to use as a directory name.
    pub fn checked_project_id(id: &str) -> Result<&str> {
        if valid_project_id(id) {
            Ok(id)
        } else {
            Err(AccountError::InvalidArgument("a project id is 24 lower-case hex digits"))
        }
    }
}
