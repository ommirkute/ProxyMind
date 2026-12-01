//! Per-person preferences in `server.db` (ADR-0025 step 3), kept in `user_prefs`: one row per account, made on the first
//! change. A person with no row has every preference at its default, so reading never writes.
//!
//! Today there is one: `presence_share`, whether the person appears in a project's presence ("who is here now"). It is on
//! by default and is the person's own to turn off. A change is a record in the security log (`presence_pref_set`) with
//! the account and the new word, nothing else.

use rusqlite::OptionalExtension;

use crate::error::{AccountError, Result};
use crate::store::Accounts;

impl Accounts {
    /// Whether the account appears in presence. `true` when it never said (the default) and for an unknown account.
    pub fn presence_share(&self, user_id: &str) -> Result<bool> {
        let row: Option<i64> = self
            .conn()
            .query_row("SELECT presence_share FROM user_prefs WHERE user_id = ?1", [user_id], |r| r.get(0))
            .optional()?;
        Ok(row.is_none_or(|v| v != 0))
    }

    /// Sets whether the account appears in presence. Returns whether the value changed (a repeat of the same value
    /// makes no record). The acting person is the account itself: the route that calls this is session-only.
    pub fn set_presence_share(&self, user_id: &str, share: bool) -> Result<bool> {
        self.tx(|tx| {
            let known: bool =
                tx.query_row("SELECT EXISTS(SELECT 1 FROM users WHERE id = ?1)", [user_id], |r| r.get(0))?;
            if !known {
                return Err(AccountError::NoSuchUser);
            }
            let before: Option<i64> = tx
                .query_row("SELECT presence_share FROM user_prefs WHERE user_id = ?1", [user_id], |r| r.get(0))
                .optional()?;
            if before.is_none_or(|v| v != 0) == share {
                // Nothing to change (and a first explicit "on" has no reason to make a row).
                return Ok(false);
            }
            tx.execute(
                "INSERT INTO user_prefs (user_id, presence_share, updated_at) VALUES (?1, ?2, ?3) \
                 ON CONFLICT(user_id) DO UPDATE SET presence_share = ?2, updated_at = ?3",
                rusqlite::params![user_id, i64::from(share), self.now()],
            )?;
            let detail = if share { "presence_share=on" } else { "presence_share=off" };
            self.audit(tx, "presence_pref_set", Some(user_id), &format!("user:{user_id}"), None, detail)?;
            Ok(true)
        })
    }
}
