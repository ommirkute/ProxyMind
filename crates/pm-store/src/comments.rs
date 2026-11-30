//! Comments on exchanges, findings and scanner leads (ADR-0025 step 1): the head of each comment and its append-only
//! revisions. This module only stores and counts; who may write, what a viewer sees, the secret check and the limits'
//! meaning are `pm-service`'s (`comments.rs` there). Every method that changes more than one row does it in one
//! transaction, so a comment never exists without its first revision.
//!
//! `comment_revisions` refuses UPDATE and DELETE (triggers), with one exception that is the point of a purge: an UPDATE
//! that only sets `body` to the empty text. A tombstone keeps its head row with an empty `body`; its revisions stay for
//! the owners' audit view until they are purged.

use anyhow::Result;
use rusqlite::{OptionalExtension, params};
use serde::Serialize;

use crate::Store;

/// The comment head's columns, in the order [`CommentRow`] reads them.
const COLS: &str = "id, target_kind, target_id, issue_key, author_user, author_name, author_kind, author_role, audience, \
                    body, mentions, revision, created_ms, edited_ms, deleted_ms, deleted_by";

/// A comment as stored (the head).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommentRow {
    pub id: i64,
    /// `exchange`, `finding` or `issue`.
    pub target_kind: String,
    /// The exchange or finding id; 0 for an issue.
    pub target_id: i64,
    /// The scanner lead's key; empty for the other kinds.
    pub issue_key: String,
    /// The account behind the author; `None` in single-user mode and for an imported comment.
    pub author_user: Option<String>,
    /// The handle (a person) or the token's name (an agent).
    pub author_name: String,
    /// `human` or `agent`.
    pub author_kind: String,
    /// The author's role when they wrote it.
    pub author_role: String,
    /// `working` or `all`.
    pub audience: String,
    /// The current text; empty once deleted.
    pub body: String,
    /// JSON list of user ids.
    pub mentions: String,
    pub revision: i64,
    pub created_ms: i64,
    pub edited_ms: Option<i64>,
    pub deleted_ms: Option<i64>,
    pub deleted_by: Option<String>,
}

/// One text a comment had.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CommentRevisionRow {
    pub comment_id: i64,
    pub revision: i64,
    pub body: String,
    pub audience: String,
    /// Who wrote this revision (a handle or token name).
    pub actor: String,
    pub ts_ms: i64,
}

/// A comment to store. Revision 1 is written with it.
#[derive(Debug, Clone, Default)]
pub struct NewComment {
    pub target_kind: String,
    pub target_id: i64,
    pub issue_key: String,
    pub author_user: Option<String>,
    pub author_name: String,
    pub author_kind: String,
    pub author_role: String,
    pub audience: String,
    pub body: String,
    /// JSON list of user ids.
    pub mentions: String,
    pub ts_ms: i64,
}

/// What storing a comment came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CommentInsert {
    /// Stored, with this id.
    Added(i64),
    /// The target already has the most live comments it may have.
    TargetFull,
    /// The project already has the most live comments it may have.
    ProjectFull,
}

/// A change to a comment's text, audience or mentions (a new revision).
#[derive(Debug, Clone)]
pub struct CommentChange {
    pub body: String,
    pub audience: String,
    pub mentions: String,
    /// Who made the change (a handle or token name).
    pub actor: String,
    pub ts_ms: i64,
}

fn row_of(r: &rusqlite::Row<'_>) -> rusqlite::Result<CommentRow> {
    Ok(CommentRow {
        id: r.get(0)?,
        target_kind: r.get(1)?,
        target_id: r.get(2)?,
        issue_key: r.get(3)?,
        author_user: r.get(4)?,
        author_name: r.get(5)?,
        author_kind: r.get(6)?,
        author_role: r.get(7)?,
        audience: r.get(8)?,
        body: r.get(9)?,
        mentions: r.get(10)?,
        revision: r.get(11)?,
        created_ms: r.get(12)?,
        edited_ms: r.get(13)?,
        deleted_ms: r.get(14)?,
        deleted_by: r.get(15)?,
    })
}

/// What a scanner lead or an exchange or finding says about where it is (for an agent's scope check).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExchangeWhere {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
}

impl Store {
    /// The scheme, host, port and path of an exchange, without reading its bytes; `None` when there is no such exchange.
    pub fn exchange_where(&self, id: i64) -> Result<Option<ExchangeWhere>> {
        Ok(self
            .conn
            .query_row("SELECT scheme, host, port, path FROM exchanges WHERE id = ?1", [id], |r| {
                Ok(ExchangeWhere {
                    scheme: r.get(0)?,
                    host: r.get(1)?,
                    port: u16::try_from(r.get::<_, i64>(2)?).unwrap_or(0),
                    path: r.get(3)?,
                })
            })
            .optional()?)
    }

    /// The URL of a finding; `None` when there is no such finding.
    pub fn finding_url(&self, id: i64) -> Result<Option<String>> {
        Ok(self.conn.query_row("SELECT url FROM findings WHERE id = ?1", [id], |r| r.get(0)).optional()?)
    }

    /// Stores a comment and its revision 1, unless the target holds `max_per_target` live comments already or the
    /// project holds `max_per_project`. The counts and the insert are one transaction.
    pub fn insert_comment(
        &mut self,
        c: &NewComment,
        max_per_target: u64,
        max_per_project: u64,
    ) -> Result<CommentInsert> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let live_target: i64 = tx.query_row(
            "SELECT count(*) FROM comments WHERE target_kind = ?1 AND target_id = ?2 AND issue_key = ?3
             AND deleted_ms IS NULL",
            params![c.target_kind, c.target_id, c.issue_key],
            |r| r.get(0),
        )?;
        if live_target.max(0) as u64 >= max_per_target {
            return Ok(CommentInsert::TargetFull);
        }
        let live_project: i64 =
            tx.query_row("SELECT count(*) FROM comments WHERE deleted_ms IS NULL", [], |r| r.get(0))?;
        if live_project.max(0) as u64 >= max_per_project {
            return Ok(CommentInsert::ProjectFull);
        }
        tx.execute(
            "INSERT INTO comments (target_kind, target_id, issue_key, author_user, author_name, author_kind,
                 author_role, audience, body, mentions, revision, created_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 1, ?11)",
            params![
                c.target_kind,
                c.target_id,
                c.issue_key,
                c.author_user,
                c.author_name,
                c.author_kind,
                c.author_role,
                c.audience,
                c.body,
                c.mentions,
                c.ts_ms
            ],
        )?;
        let id = tx.last_insert_rowid();
        tx.execute(
            "INSERT INTO comment_revisions (comment_id, revision, body, audience, actor, ts_ms)
             VALUES (?1, 1, ?2, ?3, ?4, ?5)",
            params![id, c.body, c.audience, c.author_name, c.ts_ms],
        )?;
        tx.commit()?;
        Ok(CommentInsert::Added(id))
    }

    /// One comment's head.
    pub fn get_comment(&self, id: i64) -> Result<Option<CommentRow>> {
        Ok(self.conn.query_row(&format!("SELECT {COLS} FROM comments WHERE id = ?1"), [id], row_of).optional()?)
    }

    /// The comments of one target, oldest first (tombstones included: the caller decides who sees what).
    pub fn comments_of(&self, kind: &str, target_id: i64, issue_key: &str) -> Result<Vec<CommentRow>> {
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT {COLS} FROM comments WHERE target_kind = ?1 AND target_id = ?2 AND issue_key = ?3 ORDER BY id"
        ))?;
        let rows = stmt.query_map(params![kind, target_id, issue_key], row_of)?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Live (not deleted) comments per target of `kind`, for the targets in `keys` (ids as text for exchanges and
    /// findings, issue keys for leads); a target with none is absent. With `shared_only`, only comments for everyone.
    pub fn comment_counts(&self, kind: &str, keys: &[String], shared_only: bool) -> Result<Vec<(String, i64)>> {
        let expr = if kind == "issue" { "issue_key" } else { "CAST(target_id AS TEXT)" };
        let mut out = Vec::new();
        let mut stmt = self.conn.prepare_cached(&format!(
            "SELECT count(*) FROM comments WHERE target_kind = ?1 AND {expr} = ?2 AND deleted_ms IS NULL
             AND (?3 = 0 OR audience = 'all')"
        ))?;
        for key in keys {
            let n: i64 = stmt.query_row(params![kind, key, i64::from(shared_only)], |r| r.get(0))?;
            if n > 0 {
                out.push((key.clone(), n));
            }
        }
        Ok(out)
    }

    /// Every revision of a comment, oldest first.
    pub fn comment_revisions(&self, id: i64) -> Result<Vec<CommentRevisionRow>> {
        let mut stmt = self.conn.prepare_cached(
            "SELECT comment_id, revision, body, audience, actor, ts_ms FROM comment_revisions
             WHERE comment_id = ?1 ORDER BY revision",
        )?;
        let rows = stmt.query_map([id], |r| {
            Ok(CommentRevisionRow {
                comment_id: r.get(0)?,
                revision: r.get(1)?,
                body: r.get(2)?,
                audience: r.get(3)?,
                actor: r.get(4)?,
                ts_ms: r.get(5)?,
            })
        })?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// Writes a new revision and makes it the head. `Ok(None)` when there is no such live comment, else the new
    /// revision number.
    pub fn change_comment(&mut self, id: i64, c: &CommentChange) -> Result<Option<i64>> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let current: Option<i64> = tx
            .query_row("SELECT revision FROM comments WHERE id = ?1 AND deleted_ms IS NULL", [id], |r| r.get(0))
            .optional()?;
        let Some(current) = current else { return Ok(None) };
        let next = current + 1;
        tx.execute(
            "INSERT INTO comment_revisions (comment_id, revision, body, audience, actor, ts_ms)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![id, next, c.body, c.audience, c.actor, c.ts_ms],
        )?;
        tx.execute(
            "UPDATE comments SET body = ?2, audience = ?3, mentions = ?4, revision = ?5, edited_ms = ?6 WHERE id = ?1",
            params![id, c.body, c.audience, c.mentions, next, c.ts_ms],
        )?;
        tx.commit()?;
        Ok(Some(next))
    }

    /// Turns a live comment into a tombstone: the head's text goes (the revisions stay). `false` when there is no such
    /// live comment.
    pub fn delete_comment(&mut self, id: i64, by: &str, ts_ms: i64) -> Result<bool> {
        let n = self.conn.execute(
            "UPDATE comments SET body = '', deleted_ms = ?2, deleted_by = ?3 WHERE id = ?1 AND deleted_ms IS NULL",
            params![id, ts_ms, by],
        )?;
        Ok(n == 1)
    }

    /// Purges a comment: it becomes a tombstone if it is not one yet, and the text of every revision is blanked (the
    /// metadata stays). `false` when there is no such comment. Safe to repeat.
    pub fn purge_comment(&mut self, id: i64, by: &str, ts_ms: i64) -> Result<bool> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let exists: Option<i64> =
            tx.query_row("SELECT 1 FROM comments WHERE id = ?1", [id], |r| r.get(0)).optional()?;
        if exists.is_none() {
            return Ok(false);
        }
        tx.execute(
            "UPDATE comments SET body = '', deleted_ms = COALESCE(deleted_ms, ?2), deleted_by = COALESCE(deleted_by, ?3)
             WHERE id = ?1",
            params![id, ts_ms, by],
        )?;
        tx.execute("UPDATE comment_revisions SET body = '' WHERE comment_id = ?1", [id])?;
        tx.commit()?;
        Ok(true)
    }

    /// For an export without secrets, on a private copy: every live comment's text becomes `marker`, and all revisions
    /// are dropped (the metadata stays, so counts and "who talked" survive). The copy's append-only triggers are
    /// taken off for the delete and put back exactly as they were. Returns `(comments, revisions dropped)`.
    pub fn scrub_comments(&mut self, marker: &str) -> Result<(u64, u64)> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let triggers: Vec<(String, String)> = {
            let mut stmt = tx.prepare(
                "SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'comment_revisions'",
            )?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        for (name, _) in &triggers {
            tx.execute_batch(&format!("DROP TRIGGER \"{name}\""))?;
        }
        let revisions = tx.execute("DELETE FROM comment_revisions", [])? as u64;
        let comments = tx.execute("UPDATE comments SET body = ?1 WHERE deleted_ms IS NULL", [marker])? as u64;
        for (_, sql) in &triggers {
            tx.execute_batch(sql)?;
        }
        tx.commit()?;
        Ok((comments, revisions))
    }

    /// Live comments in the project.
    pub fn live_comment_count(&self) -> Result<u64> {
        let n: i64 = self.conn.query_row("SELECT count(*) FROM comments WHERE deleted_ms IS NULL", [], |r| r.get(0))?;
        Ok(n.max(0) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn new(body: &str) -> NewComment {
        NewComment {
            target_kind: "exchange".into(),
            target_id: 7,
            author_name: "alice".into(),
            author_kind: "human".into(),
            author_role: "tester".into(),
            audience: "working".into(),
            body: body.into(),
            mentions: "[]".into(),
            ts_ms: 10,
            ..Default::default()
        }
    }

    fn added(r: CommentInsert) -> i64 {
        match r {
            CommentInsert::Added(id) => id,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_comment_comes_with_revision_one_and_edits_add_revisions() {
        let mut s = Store::open_in_memory().unwrap();
        let id = added(s.insert_comment(&new("first"), 200, 20_000).unwrap());
        let r = s.comment_revisions(id).unwrap();
        assert_eq!((r.len(), r[0].revision, r[0].body.as_str()), (1, 1, "first"));
        let change = CommentChange {
            body: "second".into(),
            audience: "all".into(),
            mentions: "[]".into(),
            actor: "alice".into(),
            ts_ms: 20,
        };
        assert_eq!(s.change_comment(id, &change).unwrap(), Some(2));
        let head = s.get_comment(id).unwrap().unwrap();
        assert_eq!(
            (head.body.as_str(), head.audience.as_str(), head.revision, head.edited_ms),
            ("second", "all", 2, Some(20))
        );
        let bodies: Vec<String> = s.comment_revisions(id).unwrap().into_iter().map(|r| r.body).collect();
        assert_eq!(bodies, ["first", "second"]);
        assert_eq!(s.change_comment(999, &change).unwrap(), None);
    }

    #[test]
    fn revisions_refuse_update_and_delete_but_a_purge_may_blank_them() {
        let mut s = Store::open_in_memory().unwrap();
        let id = added(s.insert_comment(&new("secret text"), 200, 20_000).unwrap());
        let refused = |s: &Store, sql: &str| {
            let e = s.conn.execute(sql, []).unwrap_err().to_string();
            assert!(e.contains("append-only"), "{sql}: {e}");
        };
        refused(&s, "UPDATE comment_revisions SET body = 'changed'");
        refused(&s, "UPDATE comment_revisions SET revision = 5");
        refused(&s, "UPDATE comment_revisions SET actor = 'mallory'");
        refused(&s, "UPDATE comment_revisions SET audience = 'all'");
        refused(&s, "DELETE FROM comment_revisions");
        assert_eq!(s.comment_revisions(id).unwrap()[0].body, "secret text");
        assert!(s.purge_comment(id, "owner", 30).unwrap());
        let r = s.comment_revisions(id).unwrap();
        assert_eq!((r[0].body.as_str(), r[0].actor.as_str()), ("", "alice"), "text gone, metadata kept");
        let head = s.get_comment(id).unwrap().unwrap();
        assert_eq!((head.body.as_str(), head.deleted_by.as_deref()), ("", Some("owner")));
        assert!(s.purge_comment(id, "owner", 40).unwrap(), "safe to repeat");
        assert_eq!(s.get_comment(id).unwrap().unwrap().deleted_ms, Some(30), "the first deletion time stays");
        assert!(!s.purge_comment(999, "owner", 40).unwrap());
    }

    #[test]
    fn deleting_leaves_a_tombstone_with_its_revisions() {
        let mut s = Store::open_in_memory().unwrap();
        let id = added(s.insert_comment(&new("hello"), 200, 20_000).unwrap());
        assert!(s.delete_comment(id, "alice", 50).unwrap());
        assert!(!s.delete_comment(id, "alice", 60).unwrap(), "already a tombstone");
        let head = s.get_comment(id).unwrap().unwrap();
        assert_eq!((head.body.as_str(), head.deleted_ms, head.deleted_by.as_deref()), ("", Some(50), Some("alice")));
        assert_eq!(s.comment_revisions(id).unwrap()[0].body, "hello", "owners can still audit it");
        assert_eq!(s.live_comment_count().unwrap(), 0);
        let change = CommentChange {
            body: "x".into(),
            audience: "all".into(),
            mentions: "[]".into(),
            actor: "a".into(),
            ts_ms: 1,
        };
        assert_eq!(s.change_comment(id, &change).unwrap(), None, "a tombstone is not edited");
    }

    #[test]
    fn limits_count_live_comments_only() {
        let mut s = Store::open_in_memory().unwrap();
        let first = added(s.insert_comment(&new("a"), 2, 3).unwrap());
        added(s.insert_comment(&new("b"), 2, 3).unwrap());
        assert_eq!(s.insert_comment(&new("c"), 2, 3).unwrap(), CommentInsert::TargetFull);
        s.delete_comment(first, "alice", 1).unwrap();
        added(s.insert_comment(&new("c"), 2, 3).unwrap());
        let mut other = new("d");
        other.target_id = 8;
        added(s.insert_comment(&other, 2, 3).unwrap());
        let mut third = new("e");
        third.target_id = 9;
        assert_eq!(s.insert_comment(&third, 2, 3).unwrap(), CommentInsert::ProjectFull);
    }

    #[test]
    fn counts_come_per_target_and_can_skip_internal_comments() {
        let mut s = Store::open_in_memory().unwrap();
        s.insert_comment(&new("internal"), 200, 20_000).unwrap();
        let mut shared = new("shared");
        shared.audience = "all".into();
        s.insert_comment(&shared, 200, 20_000).unwrap();
        let mut lead = new("lead");
        lead.target_kind = "issue".into();
        lead.target_id = 0;
        lead.issue_key = "0123456789abcdef".into();
        s.insert_comment(&lead, 200, 20_000).unwrap();
        let keys = ["7".to_string(), "8".to_string()];
        assert_eq!(s.comment_counts("exchange", &keys, false).unwrap(), [("7".to_string(), 2)]);
        assert_eq!(s.comment_counts("exchange", &keys, true).unwrap(), [("7".to_string(), 1)]);
        assert_eq!(s.comment_counts("issue", &["0123456789abcdef".to_string()], false).unwrap().len(), 1);
        assert_eq!(s.comments_of("exchange", 7, "").unwrap().len(), 2);
        assert_eq!(s.comments_of("issue", 0, "0123456789abcdef").unwrap().len(), 1);
    }

    #[test]
    fn the_schema_checks_kinds_and_the_issue_key() {
        let mut s = Store::open_in_memory().unwrap();
        let mut bad = new("x");
        bad.target_kind = "report".into();
        assert!(s.insert_comment(&bad, 200, 20_000).is_err());
        let mut bad = new("x");
        bad.target_kind = "issue".into();
        assert!(s.insert_comment(&bad, 200, 20_000).is_err(), "a lead needs its key");
        let mut bad = new("x");
        bad.issue_key = "abc".into();
        assert!(s.insert_comment(&bad, 200, 20_000).is_err(), "only a lead has a key");
        let mut bad = new(&"x".repeat(8193));
        bad.audience = "all".into();
        assert!(s.insert_comment(&bad, 200, 20_000).is_err(), "8 KiB at most");
        assert_eq!(s.live_comment_count().unwrap(), 0);
    }

    #[test]
    fn a_scrub_replaces_text_with_the_marker_drops_revisions_and_keeps_the_triggers() {
        let mut s = Store::open_in_memory().unwrap();
        let id = added(s.insert_comment(&new("S3CR3T one"), 200, 20_000).unwrap());
        let change = CommentChange {
            body: "S3CR3T two".into(),
            audience: "working".into(),
            mentions: "[]".into(),
            actor: "alice".into(),
            ts_ms: 2,
        };
        s.change_comment(id, &change).unwrap();
        let gone = added(s.insert_comment(&new("S3CR3T three"), 200, 20_000).unwrap());
        s.delete_comment(gone, "alice", 3).unwrap();
        assert_eq!(s.scrub_comments("[removed]").unwrap(), (1, 3));
        let head = s.get_comment(id).unwrap().unwrap();
        assert_eq!((head.body.as_str(), head.revision, head.author_name.as_str()), ("[removed]", 2, "alice"));
        assert_eq!(s.get_comment(gone).unwrap().unwrap().body, "", "a tombstone stays empty");
        assert!(s.comment_revisions(id).unwrap().is_empty());
        assert!(!s.all_text().unwrap().contains("S3CR3T"));
        // The triggers are back: the schema is what the migrations make.
        let n: i64 = s
            .conn
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'comment_revisions'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 2);
        let again = CommentChange {
            body: "S3CR3T four".into(),
            audience: "working".into(),
            mentions: "[]".into(),
            actor: "alice".into(),
            ts_ms: 4,
        };
        s.change_comment(id, &again).unwrap();
        assert!(s.conn.execute("DELETE FROM comment_revisions", []).is_err(), "append-only again");
    }
}
