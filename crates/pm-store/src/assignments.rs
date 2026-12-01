//! Assignment of findings and Organizer items (ADR-0025 step 2): one current row per target. This module only stores
//! and lists; who may assign, who may be assigned and what a state move means are `pm-service`'s (`assignments.rs`
//! there). The history of an item is the audit chain, not a table. Every method that reads and then writes does it in
//! one transaction, so two people assigning the same item end with one row.

use anyhow::Result;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::Store;

const COLS: &str = "target_kind, target_id, assignee_user, assignee_name, state, assigned_by, assigned_ms, updated_ms";

/// Most rows one listing returns (a project has far fewer findings and Organizer items in work).
pub const ASSIGNMENTS_LIST_MAX: usize = 5_000;

/// An assignment as stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AssignmentRow {
    /// `finding` or `organizer`.
    pub target_kind: String,
    /// The finding's or the Organizer item's id.
    pub target_id: i64,
    /// The member's account id (the actor id in single-user mode); `None` when nobody holds the item.
    pub assignee_user: Option<String>,
    /// The assignee's handle; for an imported row, the old handle as a label; empty for a released or unassigned one.
    pub assignee_name: String,
    /// `open`, `in_progress`, `review` or `done`; always `open` while nobody holds the item.
    pub state: String,
    /// The handle of whoever made the last assignment.
    pub assigned_by: String,
    pub assigned_ms: i64,
    pub updated_ms: i64,
}

/// Whom a listing is about.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssigneeFilter {
    Any,
    /// Items nobody holds.
    Nobody,
    /// Items held by this account.
    User(String),
}

fn row_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<AssignmentRow> {
    Ok(AssignmentRow {
        target_kind: r.get(0)?,
        target_id: r.get(1)?,
        assignee_user: r.get(2)?,
        assignee_name: r.get(3)?,
        state: r.get(4)?,
        assigned_by: r.get(5)?,
        assigned_ms: r.get(6)?,
        updated_ms: r.get(7)?,
    })
}

impl Store {
    /// One target's assignment.
    pub fn get_assignment(&self, kind: &str, id: i64) -> Result<Option<AssignmentRow>> {
        Ok(self
            .conn
            .query_row(
                &format!("SELECT {COLS} FROM assignments WHERE target_kind = ?1 AND target_id = ?2"),
                params![kind, id],
                row_of,
            )
            .optional()?)
    }

    /// Assignments, most recently changed first, at most [`ASSIGNMENTS_LIST_MAX`]; filtered by kind, assignee and states
    /// (an empty list of states means every state).
    pub fn list_assignments(
        &self,
        kind: Option<&str>,
        assignee: &AssigneeFilter,
        states: &[String],
    ) -> Result<Vec<AssignmentRow>> {
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT {COLS} FROM assignments
             WHERE (?1 IS NULL OR target_kind = ?1)
               AND (?2 = 0 OR (?2 = 1 AND assignee_user IS NULL) OR (?2 = 2 AND assignee_user = ?3))
             ORDER BY updated_ms DESC, target_kind, target_id LIMIT ?4"
        ))?;
        let (mode, who) = match assignee {
            AssigneeFilter::Any => (0, ""),
            AssigneeFilter::Nobody => (1, ""),
            AssigneeFilter::User(u) => (2, u.as_str()),
        };
        let rows = stmt.query_map(params![kind, mode, who, ASSIGNMENTS_LIST_MAX as i64], row_of)?;
        let all: Vec<AssignmentRow> = rows.collect::<rusqlite::Result<_>>()?;
        Ok(if states.is_empty() { all } else { all.into_iter().filter(|r| states.contains(&r.state)).collect() })
    }

    /// Writes the row for its target (replacing the one there) and returns what was there. One transaction: two
    /// people assigning the same item end with one row, the last writer's.
    pub fn put_assignment(&mut self, row: &AssignmentRow) -> Result<Option<AssignmentRow>> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let before = tx
            .query_row(
                &format!("SELECT {COLS} FROM assignments WHERE target_kind = ?1 AND target_id = ?2"),
                params![row.target_kind, row.target_id],
                row_of,
            )
            .optional()?;
        tx.execute(
            "INSERT OR REPLACE INTO assignments (target_kind, target_id, assignee_user, assignee_name, state, assigned_by,
                 assigned_ms, updated_ms) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                row.target_kind,
                row.target_id,
                row.assignee_user,
                row.assignee_name,
                row.state,
                row.assigned_by,
                row.assigned_ms,
                row.updated_ms
            ],
        )?;
        tx.commit()?;
        Ok(before)
    }

    /// Removes a target's row (the Organizer item was deleted). `false` when there was none.
    pub fn delete_assignment(&mut self, kind: &str, id: i64) -> Result<bool> {
        let n = self
            .conn
            .execute("DELETE FROM assignments WHERE target_kind = ?1 AND target_id = ?2", params![kind, id])?;
        Ok(n == 1)
    }

    /// The accounts that hold something, once each.
    pub fn assignee_users(&self) -> Result<Vec<String>> {
        let mut stmt = self
            .conn
            .prepare_cached("SELECT DISTINCT assignee_user FROM assignments WHERE assignee_user IS NOT NULL")?;
        let rows = stmt.query_map([], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Releases everything `user` holds, in one transaction: the assignee is cleared and the state goes back to `open`.
    /// Returns the rows as they were before, oldest target first.
    pub fn release_assignments_of(&mut self, user: &str, ts_ms: i64) -> Result<Vec<AssignmentRow>> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let before: Vec<AssignmentRow> = {
            let mut stmt = tx.prepare(&format!(
                "SELECT {COLS} FROM assignments WHERE assignee_user = ?1 ORDER BY target_kind, target_id"
            ))?;
            let rows = stmt.query_map([user], row_of)?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        tx.execute(
            "UPDATE assignments SET assignee_user = NULL, assignee_name = '', state = 'open', updated_ms = ?2
             WHERE assignee_user = ?1",
            params![user, ts_ms],
        )?;
        tx.commit()?;
        Ok(before)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(kind: &str, id: i64, user: Option<&str>, state: &str, ts: i64) -> AssignmentRow {
        AssignmentRow {
            target_kind: kind.into(),
            target_id: id,
            assignee_user: user.map(String::from),
            assignee_name: user.map(|u| format!("name-{u}")).unwrap_or_default(),
            state: state.into(),
            assigned_by: "boss".into(),
            assigned_ms: ts,
            updated_ms: ts,
        }
    }

    #[test]
    fn one_row_per_target_and_the_last_writer_wins() {
        let mut s = Store::open_in_memory().unwrap();
        assert!(s.put_assignment(&row("finding", 1, Some("u_a"), "open", 10)).unwrap().is_none());
        let before = s.put_assignment(&row("finding", 1, Some("u_b"), "open", 20)).unwrap().unwrap();
        assert_eq!(before.assignee_user.as_deref(), Some("u_a"));
        assert_eq!(s.list_assignments(None, &AssigneeFilter::Any, &[]).unwrap().len(), 1);
        assert_eq!(s.get_assignment("finding", 1).unwrap().unwrap().assignee_user.as_deref(), Some("u_b"));
        // The same id of another kind is another target.
        s.put_assignment(&row("organizer", 1, Some("u_a"), "review", 30)).unwrap();
        assert_eq!(s.list_assignments(None, &AssigneeFilter::Any, &[]).unwrap().len(), 2);
    }

    #[test]
    fn the_schema_refuses_a_bad_kind_state_and_a_state_without_a_holder() {
        let mut s = Store::open_in_memory().unwrap();
        assert!(s.put_assignment(&row("exchange", 1, Some("u_a"), "open", 1)).is_err());
        assert!(s.put_assignment(&row("finding", 1, Some("u_a"), "blocked", 1)).is_err());
        assert!(s.put_assignment(&row("finding", 0, Some("u_a"), "open", 1)).is_err());
        assert!(s.put_assignment(&row("finding", 1, None, "done", 1)).is_err(), "nobody holds a done item");
        assert!(s.put_assignment(&row("finding", 1, None, "open", 1)).is_ok());
    }

    #[test]
    fn listing_filters_by_kind_assignee_and_state() {
        let mut s = Store::open_in_memory().unwrap();
        s.put_assignment(&row("finding", 1, Some("u_a"), "open", 1)).unwrap();
        s.put_assignment(&row("finding", 2, Some("u_a"), "done", 2)).unwrap();
        s.put_assignment(&row("organizer", 3, Some("u_b"), "in_progress", 3)).unwrap();
        s.put_assignment(&row("organizer", 4, None, "open", 4)).unwrap();
        let ids = |rows: Vec<AssignmentRow>| rows.iter().map(|r| r.target_id).collect::<Vec<_>>();
        let mine = AssigneeFilter::User("u_a".into());
        assert_eq!(ids(s.list_assignments(None, &mine, &[]).unwrap()), [2, 1]);
        assert_eq!(ids(s.list_assignments(None, &mine, &["open".into(), "in_progress".into()]).unwrap()), [1]);
        assert_eq!(ids(s.list_assignments(Some("organizer"), &AssigneeFilter::Any, &[]).unwrap()), [4, 3]);
        assert_eq!(ids(s.list_assignments(None, &AssigneeFilter::Nobody, &[]).unwrap()), [4]);
    }

    #[test]
    fn a_release_clears_everything_one_account_holds_and_nothing_else() {
        let mut s = Store::open_in_memory().unwrap();
        s.put_assignment(&row("finding", 1, Some("u_a"), "review", 1)).unwrap();
        s.put_assignment(&row("organizer", 2, Some("u_a"), "done", 2)).unwrap();
        s.put_assignment(&row("finding", 3, Some("u_b"), "in_progress", 3)).unwrap();
        let before = s.release_assignments_of("u_a", 99).unwrap();
        assert_eq!(before.len(), 2);
        assert_eq!(before[0].state, "review");
        let freed = s.get_assignment("finding", 1).unwrap().unwrap();
        assert_eq!((freed.assignee_user, freed.assignee_name.as_str(), freed.state.as_str()), (None, "", "open"));
        assert_eq!(freed.updated_ms, 99);
        assert_eq!(s.get_assignment("finding", 3).unwrap().unwrap().state, "in_progress");
        assert!(s.release_assignments_of("u_a", 100).unwrap().is_empty(), "nothing left to release");
        assert_eq!(s.assignee_users().unwrap(), ["u_b"]);
    }
}
