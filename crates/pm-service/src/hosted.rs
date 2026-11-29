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

    /// Stops the unattended and long-running work the project has: scan tasks and attacks are asked to stop (the
    /// next operation is not started). A project that is archived, suspended or deleted must not keep sending
    /// traffic. [`Service::shutdown`] then stops the schedules, triggers and the rest of the background work.
    pub fn cancel_running_work(&self) {
        self.cancel_all_scan_tasks();
        self.cancel_all_attacks();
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

/// A pool of `max` slots (a cap that is shared by everything holding a clone of the `Arc`): the server-wide cap on
/// running scan tasks and on outbound connections (ADR-0023 section 1). Taking and giving back a slot is lock-free.
#[derive(Debug)]
pub struct SlotPool {
    max: usize,
    used: std::sync::atomic::AtomicUsize,
}

/// One taken slot of a [`SlotPool`]; dropping it gives the slot back.
#[derive(Debug)]
pub struct Slot(std::sync::Arc<SlotPool>);

impl SlotPool {
    pub fn new(max: usize) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self { max, used: std::sync::atomic::AtomicUsize::new(0) })
    }

    /// Takes a slot, or `None` when all `max` are taken.
    pub fn try_acquire(self: &std::sync::Arc<Self>) -> Option<Slot> {
        use std::sync::atomic::Ordering::SeqCst;
        let mut cur = self.used.load(SeqCst);
        loop {
            if cur >= self.max {
                return None;
            }
            match self.used.compare_exchange(cur, cur + 1, SeqCst, SeqCst) {
                Ok(_) => return Some(Slot(self.clone())),
                Err(now) => cur = now,
            }
        }
    }

    pub fn max(&self) -> usize {
        self.max
    }

    pub fn in_use(&self) -> usize {
        self.used.load(std::sync::atomic::Ordering::SeqCst)
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.used.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// The limits a project host puts on a hosted project beyond its storage: how many scan tasks it may run, how many
/// of the server's, and the server's cap on outbound connections. All unset (no limit) in single-user mode.
#[derive(Default)]
pub(crate) struct HostedLimits {
    pub(crate) connections: parking_lot::RwLock<Option<std::sync::Arc<SlotPool>>>,
    pub(crate) scans_here: parking_lot::RwLock<Option<std::sync::Arc<SlotPool>>>,
    pub(crate) scans_server: parking_lot::RwLock<Option<std::sync::Arc<SlotPool>>>,
    pub(crate) run_as: parking_lot::RwLock<Option<std::sync::Arc<dyn RunAsCheck>>>,
}

/// What a running scan task holds: a slot of the project's cap and of the server's.
#[derive(Debug)]
pub(crate) struct ScanSlots {
    _here: Option<Slot>,
    _server: Option<Slot>,
}

/// A hosted project's storage as the host sees it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StorageState {
    /// Bytes the project's database holds (freed pages included, since they are reused before the file grows).
    pub used_bytes: u64,
    /// SQLite's page size: the file grows, and so reaches its limit, in whole pages.
    pub page_size: u64,
    /// The size the file may not grow past now (`None`: no limit). Lower than the quota while growth is frozen.
    pub limit_bytes: Option<u64>,
    /// The file may not grow at all (the server's disk is below its watermark).
    pub frozen: bool,
}

impl Service {
    /// Sets how much the project's file may hold and whether it may grow at all (ADR-0023 quotas): once the limit is
    /// reached any write that needs more room fails with [`crate::ServiceError::StorageFull`] (and the recorder drops
    /// and counts), while reads and deletes keep working. `frozen` keeps the current size as the limit (the free-disk
    /// watermark). Takes effect at once for every writer of the project.
    pub fn set_storage(&self, quota: Option<u64>, frozen: bool) -> crate::Result<StorageState> {
        let (stats, limit) = self.store.write(|db| {
            let limit = if frozen {
                db.freeze_growth()?;
                None
            } else {
                db.set_max_bytes(quota)?
            };
            Ok::<_, anyhow::Error>((db.page_stats()?, limit))
        })?;
        let used = stats.used_bytes();
        Ok(StorageState {
            used_bytes: used,
            page_size: stats.page_size,
            limit_bytes: limit.or(frozen.then_some(used)),
            frozen,
        })
    }

    /// The bytes the project's database holds now.
    pub fn storage_used(&self) -> crate::Result<u64> {
        Ok(self.store.read(|db| db.page_stats().map(|p| p.used_bytes()))?)
    }

    /// The last record of the project's audit chain: its sequence number (the count) and its hash in hex, for the
    /// deletion record in the server's security log. `None` when the chain is empty.
    pub fn audit_head(&self) -> crate::Result<Option<(i64, String)>> {
        let last = self.store.read(|db| db.last_audit())?;
        Ok(last.map(|r| (r.seq, r.hash.iter().map(|b| format!("{b:02x}")).collect())))
    }

    /// Caps the scan tasks this project runs at once (`max_running_scans`) and shares the server's cap
    /// (`max_running_scans_total`) with every other project. `None`: no cap.
    pub fn set_scan_limits(&self, per_project: Option<usize>, server: Option<std::sync::Arc<SlotPool>>) {
        *self.limits.scans_here.write() = per_project.map(SlotPool::new);
        *self.limits.scans_server.write() = server;
    }

    /// Shares the server's cap on outbound connections with every other project (`max_outbound_connections`).
    pub fn set_connection_cap(&self, cap: Option<std::sync::Arc<SlotPool>>) {
        *self.limits.connections.write() = cap;
    }

    /// Takes the scan slots a new or resumed scan task needs, or says which cap is reached.
    pub(crate) fn acquire_scan_slots(&self) -> crate::Result<ScanSlots> {
        let take = |pool: &parking_lot::RwLock<Option<std::sync::Arc<SlotPool>>>, what: &str| {
            let pool = pool.read().clone();
            match pool {
                None => Ok(None),
                Some(p) => p.try_acquire().map(Some).ok_or_else(|| {
                    crate::ServiceError::Invalid(format!(
                        "{what} scan tasks are running already (the limit is {}): wait for one to finish",
                        p.max()
                    ))
                }),
            }
        };
        let here = take(&self.limits.scans_here, "this project's")?;
        let server = take(&self.limits.scans_server, "the server's")?;
        Ok(ScanSlots { _here: here, _server: server })
    }
}

/// What a project host tells a hosted `Service` about the people behind its unattended work (ADR-0023 section 4): a
/// schedule, workflow trigger or integration runs as the person who vouched for the project, so at fire time that
/// person must still be a member who may run it. `pm-service` knows nothing about accounts; the host answers.
pub trait RunAsCheck: Send + Sync {
    /// `Ok` when `actor` is still a member of the project with at least the tester role (and an active account);
    /// `Err` with the reason to show otherwise.
    fn may_run(&self, project_id: &str, actor: &pm_policy::Actor) -> std::result::Result<(), String>;
}

impl Service {
    /// Installs the check scheduled work asks before it runs (a project host does this for every project it opens).
    pub fn set_run_as_check(&self, check: Option<std::sync::Arc<dyn RunAsCheck>>) {
        *self.limits.run_as.write() = check;
    }

    /// Says what a refused scheduled run was, in the project's event stream and its log.
    pub(crate) fn skip_scheduled(&self, why: &str) {
        tracing::warn!(project = %self.project_id, "scheduled work skipped: {why}");
        self.publish(crate::events::Event::ProjectNotice {
            what: "scheduled_run_skipped".into(),
            message: why.to_string(),
        });
    }

    /// Tells the people on the project something about it (a storage warning, say) in its event stream.
    pub fn notify_project(&self, what: &str, message: &str) {
        self.publish(crate::events::Event::ProjectNotice { what: what.into(), message: message.into() });
    }

    /// The scheduled-work check, when a host installed one.
    pub(crate) fn run_as_check(&self, actor: &pm_policy::Actor) -> std::result::Result<(), String> {
        let check = self.limits.run_as.read().clone();
        match check {
            None => Ok(()),
            Some(c) => c.may_run(&self.project_id, actor),
        }
    }
}
