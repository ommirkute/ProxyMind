//! The server's egress settings (ADR-0023, threat model F-23), kept as one JSON text under the `egress` key of
//! `server_settings`. `pm-accounts` stores and audits it and knows nothing of its shape: the server (`pm-api`) parses
//! and checks it before it asks to save.

use rusqlite::OptionalExtension;

use crate::error::{AccountError, Result};
use crate::store::Accounts;

const KEY: &str = "egress";
/// More than any sensible list; the text is stored whole.
const MAX_LEN: usize = 64 * 1024;

impl Accounts {
    /// The saved egress settings (JSON text), if an administrator saved any.
    pub fn egress_settings(&self) -> Result<Option<String>> {
        Ok(self.conn().query_row("SELECT value FROM server_settings WHERE key = ?1", [KEY], |r| r.get(0)).optional()?)
    }

    /// Saves the egress settings. Only an active server administrator; audited with `summary` (a short, human-readable
    /// account of what the settings now hold: the audit log keeps 200 characters).
    pub fn set_egress_settings(&self, acting: &str, json: &str, summary: &str) -> Result<()> {
        if json.len() > MAX_LEN {
            return Err(AccountError::InvalidArgument("the egress settings are too long"));
        }
        self.tx(|tx| {
            Self::require_admin(tx, acting)?;
            tx.execute(
                "INSERT INTO server_settings (key, value, updated_at, updated_by) VALUES (?1, ?2, ?3, ?4) \
                 ON CONFLICT(key) DO UPDATE SET value = ?2, updated_at = ?3, updated_by = ?4",
                rusqlite::params![KEY, json, self.now(), acting],
            )?;
            self.audit(tx, "egress_settings_changed", Some(acting), &format!("user:{acting}"), None, summary)
        })
    }
}
