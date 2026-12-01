//! What an export without secrets removes from a project file besides credentials (threat model F-34): state that is
//! free-form or derived and can hold a credential or request bytes. Works on a private copy only (the export calls it
//! on the copy it made; never call it on a live project).
//!
//! * **`ui:*` settings** (the web UI's saved state: Replay drafts hold whole requests, with their cookies and tokens)
//!   are deleted. Every `ui:` key goes, not just the ones known today: a draft the UI learns to keep later is covered
//!   without anyone remembering to add it here.
//! * **Approvals** keep id, action, tier, target, actor, times and the decision. The parameters (the request an agent
//!   asked to send), their hash and the summary are blanked; an approval still pending or granted becomes denied, as
//!   the import does, so a copy opened as it is cannot act on an emptied request.
//! * **Workflow runs** keep what ran, in what order and how it ended; the values of the run's variables (what the
//!   extract steps pulled out of responses: session ids, CSRF tokens) and a pending approval's summary are blanked.
//! * **Callback tokens** (`oast_payloads`, `oast_probes`) are blanked: a token is what a callback server accepts for
//!   the project, so one that travels in a file is a credential. Notes, titles, checks and findings stay. Callbacks
//!   already received (`oast_interactions`) are recorded traffic and stay as they came, like exchanges (ADR-0002).
//!
//! The audit chain is **not** touched: it must verify, and what it records is designed to hold no secret (the service
//! tests read every action's detail for credentials).

use anyhow::Result;
use rusqlite::params;
use serde_json::Value;

use crate::Store;

/// What [`Store::scrub_state_for_export`] changed.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct StateScrub {
    /// `ui:*` settings deleted.
    pub ui_drafts: usize,
    /// Approvals whose parameters were blanked.
    pub approvals: usize,
    /// Workflow runs whose variables were blanked.
    pub workflow_runs: usize,
    /// Callback tokens blanked (payloads and probes).
    pub oast_tokens: usize,
}

/// The text that replaces a summary or a value that is not sent.
pub const REMOVED: &str = "[removed from this export]";

/// Blanks what a workflow run's record holds that came out of responses.
fn scrub_run_record(text: &str) -> Option<String> {
    let mut v: Value = serde_json::from_str(text).ok()?;
    v.as_object()?;
    if let Some(vars) = v.get_mut("variables").and_then(Value::as_object_mut) {
        for value in vars.values_mut() {
            *value = Value::String(String::new());
        }
    }
    if let Some(Value::String(s)) = v.pointer_mut("/pending/summary") {
        *s = REMOVED.into();
    }
    serde_json::to_string(&v).ok()
}

impl Store {
    /// See the module documentation. One transaction; returns what changed.
    pub fn scrub_state_for_export(&mut self) -> Result<StateScrub> {
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let ui_drafts = tx.execute("DELETE FROM settings WHERE key LIKE 'ui:%'", [])?;
        let approvals = tx.execute(
            "UPDATE approvals SET
                 status = CASE WHEN status IN ('pending', 'approved') THEN 'denied' ELSE status END,
                 decided_by = CASE WHEN status IN ('pending', 'approved') THEN 'export' ELSE decided_by END,
                 decided_ms = CASE WHEN status IN ('pending', 'approved') THEN COALESCE(decided_ms, created_ms)
                                   ELSE decided_ms END,
                 params = '{}', params_hash = '', summary = ?1
             WHERE params != '{}' OR params_hash != '' OR summary != ?1",
            [REMOVED],
        )?;
        let runs: Vec<(i64, String)> = {
            let mut stmt = tx.prepare("SELECT id, record FROM workflow_runs")?;
            let rows = stmt.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?;
            rows.collect::<rusqlite::Result<_>>()?
        };
        let mut workflow_runs = 0;
        for (id, record) in runs {
            // Fail closed: a record that cannot be read keeps nothing.
            let new = scrub_run_record(&record).unwrap_or_else(|| "{}".into());
            if new != record {
                tx.execute("UPDATE workflow_runs SET record = ?2 WHERE id = ?1", params![id, new])?;
                workflow_runs += 1;
            }
        }
        let oast_tokens = tx
            .execute("UPDATE oast_payloads SET token = 'removed-' || id WHERE token NOT LIKE 'removed-%'", [])?
            + tx.execute("UPDATE oast_probes SET token = '' WHERE token != ''", [])?;
        tx.commit()?;
        Ok(StateScrub { ui_drafts, approvals, workflow_runs, oast_tokens })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_run_record_keeps_its_shape_and_loses_the_values() {
        let rec = r#"{"id":1,"variables":{"csrf":"S3CR3T","sid":"S3CR3T2"},"steps":[{"step":1,"message":"ok"}],
            "pending":{"step":2,"approval_id":"a","summary":"POST /x?t=S3CR3T","reasons":[]}}"#;
        let out = scrub_run_record(rec).unwrap();
        assert!(!out.contains("S3CR3T"), "{out}");
        let v: Value = serde_json::from_str(&out).unwrap();
        assert_eq!(v["variables"]["csrf"], "");
        assert_eq!(v["steps"][0]["message"], "ok");
        assert_eq!(v["pending"]["approval_id"], "a");
        assert_eq!(scrub_run_record("not json"), None);
    }
}
