//! What a project host (ADR-0023 section 1, `pm-api`'s `ProjectHost`) needs to know about an open project to decide
//! whether it may close it: is it busy now, and does it need to stay open at all?
//!
//! * **Busy** means work that holds its own `Arc<Service>` until it ends and that [`Service::shutdown`] does not wait
//!   for: a running scan task, a running attack, an AI scan, a workflow run, an integration delivery in flight. Closing
//!   such a project would cut the work off.
//! * **Resident** means the project has something that must be able to start by itself: an enabled scan schedule, an
//!   enabled workflow trigger, or an integration that will send. Those need a live `Service`, so the host never
//!   idle-closes the project and opens it at start. Work that safe mode holds back does not count: it would not run.

use crate::{Service, workflow_service};

impl Service {
    /// What keeps this project from being closed right now, one short phrase per kind of work (empty: nothing).
    pub fn busy_work(&self) -> Vec<&'static str> {
        let mut busy = Vec::new();
        if self.any_scan_task_running() {
            busy.push("a scan task is running");
        }
        if self.any_attack_running() {
            busy.push("an attack is running");
        }
        let ai = self.store.read(|db| db.rows("ai_scans", Some(("status", &serde_json::json!("running"))), 1));
        if ai.is_ok_and(|r| !r.is_empty()) {
            busy.push("an AI scan is running");
        }
        if self.workflows_in_flight() > 0 {
            busy.push("a workflow is running");
        }
        if !self.integrations.lock().in_flight.is_empty() {
            busy.push("an integration delivery is in flight");
        }
        busy
    }

    /// Whether this project must stay open (see the module doc): it has an enabled schedule, workflow trigger or
    /// integration that would run. Read from the project's own settings each time; cheap.
    pub fn resident(&self) -> bool {
        if self.safe_mode() {
            return false;
        }
        if self.schedule_list().is_ok_and(|l| l.iter().any(|s| s.enabled)) {
            return true;
        }
        if self.store.read(workflow_service::load_workflows).is_ok_and(|l| l.iter().any(|w| w.trigger.enabled)) {
            return true;
        }
        self.integrations_load().is_ok_and(|l| l.iter().any(|i| self.integration_active(i)))
    }

    /// What the catalogue caches about the project: the exchange count, the id of the newest exchange and the file's
    /// size on disk (the database and its write-ahead log). Read without any other effect.
    pub fn catalogue_stats(&self) -> (i64, i64, u64) {
        let (count, last) = self
            .store
            .read(|db| Ok::<_, anyhow::Error>((db.count_exchanges()?, db.last_exchange_id()?)))
            .unwrap_or((0, 0));
        let size = self.store.read(|db| Ok::<_, anyhow::Error>(db.path())).ok().flatten().map_or(0, |p| {
            ["", "-wal"]
                .iter()
                .filter_map(|ext| std::fs::metadata(format!("{}{ext}", p.display())).ok())
                .map(|m| m.len())
                .sum()
        });
        (count, last, size)
    }
}
