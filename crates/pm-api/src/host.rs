//! The project host (ADR-0023 section 1): many projects in one process, each opened on first use.
//!
//! `ProjectHost::get(id)` returns a [`Lease`] on the project's open [`Service`], opening the file if it is not open.
//! The host knows nothing about who is asking: callers check membership first, so a non-member never causes a project
//! to be opened.
//!
//! * **Lazy open, LRU, idle close.** At most `max_open_projects` are open. When the cap is reached the least recently
//!   used project that nothing needs closes; if every one is needed the caller gets [`HostError::Busy`] (`503 busy`
//!   with `Retry-After`). A project nothing needs for `idle_close` closes by itself.
//! * **What pins a project:** a [`Lease`] (an open request, an event stream), a running scan task, attack, AI scan,
//!   workflow run or integration delivery (`Service::busy_work`), and **residency** (`Service::resident`: an enabled
//!   schedule, workflow trigger or integration). A fixed project (the default project when `serve --proxy` runs, or one
//!   handed in with [`ProjectHost::adopt`]) is never closed.
//! * **One transition at a time per project.** Opening and closing a project hold that project's gate, so a request
//!   that arrives while a project closes waits for it and then opens it afresh; two files are never open for one id.
//!   A closing victim is chosen only among projects whose gate is free, so two opens cannot wait for each other.
//! * **Storage** (`serve` and the console): `<server home>/projects/<id>/project.pmproj` and `.../home/` for a
//!   managed project, the registered path for an external one (its `home/` is still under the server home). A hosted
//!   `Service` has the project's `home/` as its home and the server's `project_trust` table as its trust store, and
//!   reads nothing from the install's home folder.
//! * **Keys:** the audit chain's HMAC key is `derive_for(AuditChain, project_id)` (a registered project that already
//!   had a chain keyed with the server-wide key keeps that key: `audit_key = server` in the catalogue).

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use parking_lot::{Mutex, RwLock};
use pm_accounts::{
    Accounts, AuditKeyScheme, CONSOLE, HostLimits, KeyPurpose, NewProject, PathKind, Project, TrustRow,
    valid_project_id,
};
use pm_service::pm_policy::{Floor, Policy, Roe};
use pm_service::pm_store::Store;
use pm_service::{
    AuditSecurity, BackgroundOptions, PROJECT_ID_SETTING, ProxyOptions, ROE_SETTING, RunAsCheck, Service, SlotPool,
    TrustBackend, TrustRecord,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::ProxySetup;
use crate::lifecycle::Lifecycle;

/// How much room the server's disk has where `path` is, in bytes (`None`: not known).
pub type FreeDisk = Arc<dyn Fn(&Path) -> Option<u64> + Send + Sync>;

/// Free bytes on the file system of `path`, from `df` (the workspace forbids `unsafe`, so there is no `statvfs`
/// call). `None` where `df` is missing or answers in a form this does not read: the watermark is then not enforced
/// (and the server says so once at start).
pub fn disk_free(path: &Path) -> Option<u64> {
    let out = std::process::Command::new("df").arg("-Pk").arg(path).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&out.stdout);
    let line = text.lines().nth(1)?;
    let kib: u64 = line.split_whitespace().nth(3)?.parse().ok()?;
    kib.checked_mul(1024)
}

/// Why [`ProjectHost::get`] gave no project.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HostError {
    /// No such project, or one that is not active (archived, suspended...): the caller answers the uniform 404.
    NotFound,
    /// Every open project is needed and the cap is reached: `503 busy`, try again shortly.
    Busy,
    /// The project could not be opened (a missing or damaged file). The text goes to the log, not to the client.
    Failed(String),
}

/// What opening a project on this server needs beyond the catalogue.
#[derive(Clone)]
pub struct HostConfig {
    pub server_home: PathBuf,
    pub limits: HostLimits,
    /// The server's checkpoint signing key (PKCS#8 Ed25519), shared by every project.
    pub signing_key: Option<Arc<Vec<u8>>>,
    /// Sign a checkpoint this often while a project's log grows.
    pub checkpoint_every: Option<Duration>,
    /// `serve --proxy`: the loopback proxy of the default project (which is then fixed and opened at start).
    pub proxy: Option<DefaultProxy>,
    /// How the server's free disk space is read (`disk_free`; tests inject their own).
    pub free_disk: FreeDisk,
    /// How often the maintenance pass runs: storage quotas and the free-disk watermark, daily backups, the trash.
    pub maintenance_every: Duration,
    /// The Argon2id cost a project is sealed with (a sealed export, seal at rest). The default is `pm-vault`'s; a
    /// sealed file records its own, so a different value here never stops an older file from opening.
    pub vault_cost: pm_vault::Cost,
    /// A request body that sends nothing for this long is cut (the request ends with an error and gives its slot
    /// back). Without it a member, or a stolen capture token, could hold every request slot of a project with
    /// connections that announce a body and never send it (F-25).
    pub request_body_idle: Duration,
}

/// The one interception proxy a server may run (loopback, default project only).
#[derive(Debug, Clone)]
pub struct DefaultProxy {
    pub listen: std::net::SocketAddr,
    pub http2: bool,
}

impl HostConfig {
    pub fn new(server_home: PathBuf, limits: HostLimits) -> Self {
        Self {
            server_home,
            limits,
            signing_key: None,
            checkpoint_every: None,
            proxy: None,
            free_disk: Arc::new(disk_free),
            maintenance_every: Duration::from_secs(60),
            vault_cost: pm_vault::Cost::default(),
            request_body_idle: Duration::from_secs(30),
        }
    }
}

/// Trust records in `server.db`'s `project_trust` table.
struct AccountsTrust(Arc<Accounts>);

impl TrustBackend for AccountsTrust {
    fn get(&self, project_id: &str) -> Option<TrustRecord> {
        let r = self.0.project_trust(project_id).ok().flatten()?;
        Some(TrustRecord { digest: r.digest, by: r.by, at_ms: r.at_ms, basis: r.basis })
    }

    fn put(&self, project_id: &str, record: &TrustRecord) -> Result<(), String> {
        let row = TrustRow {
            digest: record.digest.clone(),
            by: record.by.clone(),
            at_ms: record.at_ms,
            basis: record.basis.clone(),
        };
        self.0.set_project_trust(project_id, &row).map_err(|e| e.to_string())
    }
}

/// Whether the person behind scheduled work still counts (ADR-0023 section 4): a member with at least the tester role.
struct MembersCheck(Arc<Accounts>);

impl RunAsCheck for MembersCheck {
    fn may_run(&self, project_id: &str, actor: &pm_service::pm_policy::Actor) -> Result<(), String> {
        match self.0.may_run_scheduled(project_id, &actor.name, pm_accounts::Role::Tester) {
            Ok(answer) => answer,
            Err(e) => Err(e.to_string()),
        }
    }
}

/// Who is on a project, for `@handle` mentions in comments (ADR-0025): the members whose account is active, by handle.
impl pm_service::MemberDirectory for MembersCheck {
    fn members(&self, project_id: &str) -> Vec<pm_service::Member> {
        self.try_members(project_id).unwrap_or_default()
    }

    /// `None` when the accounts could not be read: assignment releases work from this list, and a failing read is not
    /// an empty team.
    fn try_members(&self, project_id: &str) -> Option<Vec<pm_service::Member>> {
        let memberships = self.0.members_of_project(project_id).ok()?;
        let mut out = Vec::new();
        for m in memberships {
            let user = self.0.get_user(&m.user_id).ok()??;
            if user.status == pm_accounts::UserStatus::Active {
                out.push(pm_service::Member {
                    user_id: user.id,
                    handle: user.username,
                    role: crate::server_mode::access_role(m.role),
                });
            }
        }
        Some(out)
    }

    /// The person's own `presence_share` preference; an account store that cannot be read means "no": presence is never shown
    /// for someone who may have turned it off.
    fn shares_presence(&self, user_id: &str) -> bool {
        self.0.presence_share(user_id).unwrap_or(false)
    }
}

/// A passphrase on its way to a key derivation (ADR-0023 step 5). It has no `Debug` text, no `Display`, no `Clone`, a
/// deserializer whose errors say nothing about the value, and it overwrites its bytes when dropped. It is never put in a
/// log line, an audit record or an error.
pub struct Passphrase(String);

impl Passphrase {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into())
    }

    /// The text, for the key derivation only.
    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Whether it is long enough to seal with (12 characters, as `pm-vault` and the passwords of accounts require).
    pub fn is_strong_enough(&self) -> bool {
        self.0.chars().count() >= 12
    }
}

impl std::fmt::Debug for Passphrase {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Passphrase([redacted])")
    }
}

impl Drop for Passphrase {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
        std::hint::black_box(&bytes);
    }
}

impl<'de> serde::Deserialize<'de> for Passphrase {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl serde::de::Visitor<'_> for V {
            type Value = Passphrase;
            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("the passphrase as text")
            }
            fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Passphrase, E> {
                Ok(Passphrase(v.to_string()))
            }
            fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Passphrase, E> {
                Ok(Passphrase(v))
            }
        }
        // `invalid type` errors of serde name the value they met; this one says only what was wanted.
        d.deserialize_str(V).map_err(|_: D::Error| serde::de::Error::custom("the passphrase must be text"))
    }
}

impl schemars::JsonSchema for Passphrase {
    fn inline_schema() -> bool {
        true
    }
    fn schema_name() -> std::borrow::Cow<'static, str> {
        String::schema_name()
    }
    fn json_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        String::json_schema(generator)
    }
}

/// Why sealing or unsealing a project did not happen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealError {
    NotFound,
    /// The project is not in a state that allows it (the text says which).
    State(String),
    /// An export, seal or unseal of this project is running.
    Busy,
    /// Every hashing slot is busy, or too many wrong passphrases were tried.
    Throttled,
    /// Fewer than 12 characters.
    Weak,
    /// Wrong passphrase, or the sealed file was changed.
    Wrong,
    Failed(String),
}

impl From<crate::lifecycle::SealFailure> for SealError {
    fn from(f: crate::lifecycle::SealFailure) -> Self {
        match f {
            crate::lifecycle::SealFailure::Weak => SealError::Weak,
            crate::lifecycle::SealFailure::Wrong => SealError::Wrong,
            crate::lifecycle::SealFailure::Other(m) => SealError::Failed(m),
        }
    }
}

/// The one export, seal or unseal a project may have running; dropping it makes room for the next.
pub struct OpGuard {
    host: Arc<ProjectHost>,
    id: String,
}

impl Drop for OpGuard {
    fn drop(&mut self) {
        self.host.ops.lock().remove(&self.id);
    }
}

/// One open project.
pub struct Entry {
    id: String,
    name: Mutex<String>,
    service: Arc<Service>,
    assistant: Arc<pm_assistant::Assistant>,
    setup: Arc<ProxySetup>,
    pins: AtomicUsize,
    last_used: Mutex<Instant>,
    fixed: bool,
    resident: AtomicBool,
    streams: AtomicUsize,
    inflight: Arc<Semaphore>,
    max_streams: usize,
    body_idle: Duration,
    /// The project is being taken out of service (archived, suspended, deleted): nothing new pins it, and it closes
    /// as soon as what holds it lets go.
    retired: AtomicBool,
}

impl Entry {
    fn touch(&self) {
        *self.last_used.lock() = Instant::now();
    }
}

/// A hold on an open project: while it exists the project is not closed. Requests and event streams keep one.
pub struct Lease {
    entry: Arc<Entry>,
}

impl Lease {
    pub fn id(&self) -> &str {
        &self.entry.id
    }
    pub fn name(&self) -> String {
        self.entry.name.lock().clone()
    }
    pub fn service(&self) -> &Arc<Service> {
        &self.entry.service
    }
    pub fn assistant(&self) -> &Arc<pm_assistant::Assistant> {
        &self.entry.assistant
    }
    pub fn setup(&self) -> &Arc<ProxySetup> {
        &self.entry.setup
    }

    /// Whether the project is being archived, suspended or deleted: a long-lived holder (an event stream) lets go.
    pub fn retired(&self) -> bool {
        self.entry.retired.load(Ordering::SeqCst)
    }

    /// How long a request body may send nothing before it is cut.
    pub fn body_idle(&self) -> Duration {
        self.entry.body_idle
    }

    /// A slot for one request in this project (`max_inflight_requests`), or `None` when they are all taken.
    pub fn try_inflight(&self) -> Option<OwnedSemaphorePermit> {
        self.entry.inflight.clone().try_acquire_owned().ok()
    }

    /// A slot for one event stream (`max_event_streams`), or `None` when they are all taken. Held until dropped.
    pub fn stream_slot(&self) -> Option<StreamSlot> {
        let n = self.entry.streams.fetch_add(1, Ordering::SeqCst);
        if n >= self.entry.max_streams {
            self.entry.streams.fetch_sub(1, Ordering::SeqCst);
            return None;
        }
        Some(StreamSlot(self.entry.clone()))
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.entry.touch();
        self.entry.pins.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One of a project's event stream slots.
pub struct StreamSlot(Arc<Entry>);

impl Drop for StreamSlot {
    fn drop(&mut self) {
        self.0.streams.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
struct State {
    open: HashMap<String, Arc<Entry>>,
    /// Slots promised to opens in progress.
    reserved: usize,
}

/// The egress floor every project is opened with, and changed live (ADR-0023, F-23).
#[derive(Clone)]
pub struct FloorSlot(Arc<RwLock<Arc<Floor>>>);

impl Default for FloorSlot {
    fn default() -> Self {
        Self(Arc::new(RwLock::new(Arc::new(Floor::off()))))
    }
}

impl FloorSlot {
    pub fn get(&self) -> Arc<Floor> {
        self.0.read().clone()
    }
}

/// The server's floor as an [`pm_replay::Egress`], read live: what the server's own senders (OIDC discovery and key
/// fetches, which belong to no project) are held to.
struct FloorEgress(FloorSlot);

impl pm_replay::Egress for FloorEgress {
    fn active(&self) -> bool {
        self.0.get().is_active()
    }
    fn check_host(&self, host: &str) -> Result<(), String> {
        self.0.get().check_host(host)
    }
    fn check_addrs(&self, addrs: &[std::net::IpAddr]) -> Result<(), String> {
        self.0.get().check_addrs(addrs)
    }
    fn check_upstream(&self, host: &str) -> Result<(), String> {
        self.0.get().check_upstream(host)
    }
}

/// See the module documentation.
pub struct ProjectHost {
    network: pm_replay::Network,
    accounts: Arc<Accounts>,
    cfg: HostConfig,
    state: Mutex<State>,
    gates: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
    floor: FloorSlot,
    trust: Arc<AccountsTrust>,
    lifecycle: Lifecycle,
    /// The server's caps shared by every project (ADR-0023 section 1).
    scans_total: Arc<SlotPool>,
    connections: Arc<SlotPool>,
    /// The server's disk is below its watermark: every project's file is frozen at its size.
    frozen: AtomicBool,
    members: Arc<MembersCheck>,
    /// Projects opened since this process started (`server_start` goes into a chain once per process).
    started: Mutex<std::collections::HashSet<String>>,
    /// Projects whose deletion is being finished now (one task per project).
    finishing: Mutex<std::collections::HashSet<String>>,
    /// Projects with an export, seal or unseal running (one at a time per project, ADR-0023 section 1).
    ops: Mutex<std::collections::HashSet<String>>,
    /// Wrong-passphrase attempts at unsealing, per project: how many and since when.
    unseal_failures: Mutex<HashMap<String, (u32, Instant)>>,
}

impl ProjectHost {
    pub fn new(accounts: Arc<Accounts>, cfg: HostConfig) -> Arc<Self> {
        let floor = FloorSlot::default();
        let network = pm_replay::Network::new();
        network.egress_handle().set(Some(Arc::new(FloorEgress(floor.clone()))));
        let host = Arc::new(Self {
            network,
            trust: Arc::new(AccountsTrust(accounts.clone())),
            lifecycle: Lifecycle::new(accounts.clone(), cfg.server_home.clone(), cfg.limits.clone()),
            scans_total: SlotPool::new(cfg.limits.max_running_scans_total),
            connections: SlotPool::new(cfg.limits.max_outbound_connections),
            frozen: AtomicBool::new(false),
            members: Arc::new(MembersCheck(accounts.clone())),
            accounts,
            cfg,
            state: Mutex::default(),
            gates: Mutex::default(),
            floor,
            started: Mutex::default(),
            finishing: Mutex::default(),
            ops: Mutex::default(),
            unseal_failures: Mutex::default(),
        });
        host.spawn_sweeper();
        host.spawn_maintenance();
        host
    }

    /// The files of the lifecycle (backups, trash, restore) for this server home.
    pub fn lifecycle(&self) -> &Lifecycle {
        &self.lifecycle
    }

    /// The network of the server's own senders (identity-provider fetches), held to the server floor.
    pub fn network(&self) -> &pm_replay::Network {
        &self.network
    }

    pub fn limits(&self) -> &HostLimits {
        &self.cfg.limits
    }

    /// The server-wide floor (what a project is opened with).
    pub fn floor(&self) -> Arc<Floor> {
        self.floor.get()
    }

    /// Sets the floor of the server: every project opened later gets it, every open one gets it now.
    pub fn set_floor(&self, floor: Floor) {
        *self.floor.0.write() = Arc::new(floor.clone());
        for e in self.state.lock().open.values() {
            e.service.set_egress_floor(floor.clone());
        }
    }

    /// Runs `f` on every open project's `Service` (a change that reaches the principals each registered).
    pub fn for_each_open(&self, f: impl Fn(&Arc<Service>)) {
        let list: Vec<Arc<Entry>> = self.state.lock().open.values().cloned().collect();
        for e in list {
            f(&e.service);
        }
    }

    /// A project was renamed in the catalogue: an open project's context shows the new name from the next request.
    pub fn set_name(&self, id: &str, name: &str) {
        if let Some(e) = self.state.lock().open.get(id) {
            *e.name.lock() = name.to_string();
        }
    }

    /// Ids of the projects that are open now.
    pub fn open_ids(&self) -> Vec<String> {
        let mut ids: Vec<String> = self.state.lock().open.keys().cloned().collect();
        ids.sort();
        ids
    }

    /// Hands in a `Service` that is already running as a fixed project (the library path and tests: one project,
    /// opened by the caller). It is registered in the catalogue under its own id when it is not there yet and becomes
    /// the default project when there is none.
    pub fn adopt(&self, service: Arc<Service>, assistant: Arc<pm_assistant::Assistant>, name: &str, path: &str) {
        let Ok(id) = service.project_id() else { return };
        // A floor the caller already set on its service is the server's floor.
        if !self.floor.get().is_active() && service.egress_floor().is_active() {
            *self.floor.0.write() = service.egress_floor();
        }
        let entry = Arc::new(self.entry(&id, name, service, assistant, Arc::new(ProxySetup::default()), true));
        self.state.lock().open.insert(id.clone(), entry);
        let new = NewProject {
            id: &id,
            name,
            path_kind: PathKind::External,
            path: Some(path),
            owner: None,
            max_bytes: None,
            audit_key: AuditKeyScheme::Server,
        };
        if valid_project_id(&id) {
            match self.accounts.register_project(CONSOLE, &new) {
                Ok(_) => {
                    let _ = self.accounts.set_default_project_if_unset(CONSOLE, &id);
                }
                Err(e) => tracing::warn!("the served project is not in the catalogue: {e}"),
            }
        }
    }

    fn entry(
        &self,
        id: &str,
        name: &str,
        service: Arc<Service>,
        assistant: Arc<pm_assistant::Assistant>,
        setup: Arc<ProxySetup>,
        fixed: bool,
    ) -> Entry {
        // Mentions in comments are matched against this server's accounts, for the served project and an opened one alike.
        service.set_member_directory(Some(self.members.clone() as Arc<dyn pm_service::MemberDirectory>));
        // Whoever left the team while the project was closed (demoted, removed, disabled) no longer holds work (ADR-0025).
        service.assignments_sweep();
        Entry {
            id: id.to_string(),
            name: Mutex::new(name.to_string()),
            service,
            assistant,
            setup,
            pins: AtomicUsize::new(0),
            last_used: Mutex::new(Instant::now()),
            fixed,
            resident: AtomicBool::new(false),
            streams: AtomicUsize::new(0),
            inflight: Arc::new(Semaphore::new(self.cfg.limits.max_inflight_requests)),
            max_streams: self.cfg.limits.max_event_streams,
            body_idle: self.cfg.request_body_idle,
            retired: AtomicBool::new(false),
        }
    }

    fn pin(&self, id: &str) -> Option<Lease> {
        let st = self.state.lock();
        let e = st.open.get(id)?;
        if e.retired.load(Ordering::SeqCst) {
            return None;
        }
        e.pins.fetch_add(1, Ordering::SeqCst);
        Some(Lease { entry: e.clone() })
    }

    fn gate(&self, id: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.gates.lock().entry(id.to_string()).or_default().clone()
    }

    /// The open project `id`, opened first if need be. The caller has checked the caller's membership.
    pub async fn get(self: &Arc<Self>, id: &str) -> Result<Lease, HostError> {
        if !valid_project_id(id) {
            return Err(HostError::NotFound);
        }
        if let Some(l) = self.pin(id) {
            return Ok(l);
        }
        // A host made around one project (the library path) opens nothing else.
        if self.cfg.server_home.as_os_str().is_empty() {
            return Err(HostError::NotFound);
        }
        // The open runs as its own task: a client that goes away while it is under way (a dropped request future) must
        // not leave a reserved slot behind or a half-made entry, or a member could use up `max_open_projects` with
        // requests they abandon. The task finishes, and the lease it makes is dropped if nobody is waiting for it.
        let me = self.clone();
        let wanted = id.to_string();
        tokio::spawn(async move { me.get_slow(&wanted).await }).await.map_err(|e| HostError::Failed(e.to_string()))?
    }

    /// The slow path of [`ProjectHost::get`]: wait out a close, take the project's gate, read the catalogue, make
    /// room and open. Never cancelled by a caller (see `get`).
    async fn get_slow(self: &Arc<Self>, id: &str) -> Result<Lease, HostError> {
        // A project that is closing (archived, suspended or deleted a moment ago, and maybe back already): wait for
        // the old `Service` to go before looking at the catalogue, so two are never open for one file.
        if !self.wait_closed(id).await {
            return Err(HostError::Busy);
        }
        let gate = self.gate(id);
        let _held = gate.lock().await;
        if let Some(l) = self.pin(id) {
            return Ok(l);
        }
        let acc = self.accounts.clone();
        let wanted = id.to_string();
        let row = tokio::task::spawn_blocking(move || acc.get_project(&wanted))
            .await
            .map_err(|e| HostError::Failed(e.to_string()))?
            .map_err(|e| HostError::Failed(e.to_string()))?;
        let row = row.filter(Project::is_active).ok_or(HostError::NotFound)?;
        self.make_room().await?;
        let result = self.open(&row).await;
        self.state.lock().reserved -= 1;
        let entry = result.map_err(HostError::Failed)?;
        let mut st = self.state.lock();
        entry.pins.fetch_add(1, Ordering::SeqCst);
        st.open.insert(id.to_string(), entry.clone());
        Ok(Lease { entry })
    }

    /// Reserves a slot, closing the least recently used idle project when the cap is reached.
    async fn make_room(self: &Arc<Self>) -> Result<(), HostError> {
        loop {
            let victim = {
                let mut st = self.state.lock();
                if st.open.len() + st.reserved < self.cfg.limits.max_open_projects {
                    st.reserved += 1;
                    return Ok(());
                }
                let mut candidates: Vec<Arc<Entry>> = st
                    .open
                    .values()
                    .filter(|e| !e.fixed && e.pins.load(Ordering::SeqCst) == 0 && !e.resident.load(Ordering::SeqCst))
                    .cloned()
                    .collect();
                candidates.sort_by_key(|e| *e.last_used.lock());
                candidates
            };
            let mut closed = false;
            for v in victim {
                if self.close_if_unneeded(&v, None).await {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err(HostError::Busy);
            }
        }
    }

    /// Closes `e` when nothing needs it (and, with `idle`, it has been unused that long). Skips a project whose gate
    /// is taken (someone is opening or closing it). Returns whether it closed.
    async fn close_if_unneeded(self: &Arc<Self>, e: &Arc<Entry>, idle: Option<Duration>) -> bool {
        let gate = self.gate(&e.id);
        let Ok(_held) = gate.try_lock() else { return false };
        e.resident.store(e.service.resident(), Ordering::SeqCst);
        if e.fixed || e.resident.load(Ordering::SeqCst) || !e.service.busy_work().is_empty() {
            return false;
        }
        if idle.is_some_and(|d| e.last_used.lock().elapsed() < d) {
            return false;
        }
        {
            let mut st = self.state.lock();
            let still = st.open.get(&e.id).is_some_and(|c| Arc::ptr_eq(c, e));
            if !still || e.pins.load(Ordering::SeqCst) != 0 {
                return false;
            }
            st.open.remove(&e.id);
        }
        self.close_entry(e).await;
        true
    }

    async fn close_entry(&self, e: &Arc<Entry>) {
        self.flush_chain_notes(&e.id, &e.service);
        self.note_stats(e);
        let report = e.service.shutdown().await;
        if let Some(err) = &report.checkpoint_error {
            tracing::warn!("project {}: final audit checkpoint not written: {err}", e.id);
        }
    }

    fn note_stats(&self, e: &Entry) {
        let (count, last, size) = e.service.catalogue_stats();
        let activity = (count > 0).then(|| pm_core::now_ms() / 1000);
        let _ = last;
        if let Err(err) = self.accounts.note_project_stats(
            &e.id,
            activity,
            i64::try_from(size).unwrap_or(i64::MAX),
            count,
            e.resident.load(Ordering::SeqCst),
        ) {
            tracing::warn!("project {}: catalogue not updated: {err}", e.id);
        }
    }

    fn project_paths(&self, row: &Project) -> (PathBuf, PathBuf) {
        Lifecycle::project_paths(&self.cfg.server_home, row)
    }

    fn audit_key(&self, row: &Project) -> Result<Arc<dyn pm_service::pm_policy::audit::AuditKey>, String> {
        let key = self.accounts.server_key();
        let bytes = match row.audit_key {
            AuditKeyScheme::Project => key.derive_for(KeyPurpose::AuditChain, &row.id),
            AuditKeyScheme::Server => key.derive(KeyPurpose::AuditChain),
        };
        let k = pm_service::pm_policy::audit::HmacKey::new(&bytes).map_err(|e| e.to_string())?;
        Ok(Arc::new(k))
    }

    /// Opens a project's file as a hosted `Service` and starts its background work. A reserved slot is held.
    async fn open(self: &Arc<Self>, row: &Project) -> Result<Arc<Entry>, String> {
        let (file, home) = self.project_paths(row);
        let me = self.clone();
        let r = row.clone();
        let (path2, home2) = (file.clone(), home.clone());
        let service = tokio::task::spawn_blocking(move || me.open_blocking(&r, &path2, &home2))
            .await
            .map_err(|e| e.to_string())??;
        let service = Arc::new(service);
        let is_default = self.accounts.default_project().ok().flatten().as_deref() == Some(row.id.as_str());
        let proxy = self.cfg.proxy.clone().filter(|_| is_default);
        let opts = BackgroundOptions {
            project: Some(file),
            proxy: proxy.as_ref().map(|p| ProxyOptions {
                listen: p.listen,
                ca_home: home.clone(),
                http2: p.http2,
                required: true,
                open_browser_as: None,
                client_filter: Default::default(),
            }),
            audit_checkpoint_every: self.cfg.checkpoint_every,
            // A server receives captures; it never sends them.
            capture_home: None,
        };
        let running = service.start_background(opts).await.map_err(|e| e.to_string())?;
        let setup = match running.proxy() {
            Some(p) => ProxySetup { proxy: Some(p.addr.to_string()), ca_pem: Some(p.ca_pem) },
            None => ProxySetup::default(),
        };
        let assistant = Arc::new(pm_assistant::Assistant::new(service.clone()).map_err(|e| e.to_string())?);
        if self.started.lock().insert(row.id.clone())
            && let Err(e) = service.audit_system("server_start", serde_json::json!({}))
        {
            tracing::warn!("project {}: server_start not recorded: {e}", row.id);
        }
        let entry = self.entry(&row.id, &row.name, service, assistant, Arc::new(setup), proxy.is_some());
        entry.resident.store(entry.service.resident(), Ordering::SeqCst);
        Ok(Arc::new(entry))
    }

    fn open_blocking(&self, row: &Project, file: &Path, home: &Path) -> Result<Service, String> {
        if row.path_kind == PathKind::External && !file.exists() {
            return Err(format!("the project file {} is missing", file.display()));
        }
        private_dir(home).map_err(|e| format!("creating the project's home: {e}"))?;
        // A project file from an older release is migrated when it opens: a snapshot first (ADR-0023).
        if file.exists() && pm_service::pm_store::needs_migration(file).unwrap_or(false) {
            match self.lifecycle.backup(row, pm_core::now_ms()) {
                Ok(b) => {
                    tracing::info!("project {}: snapshot {} taken before its schema is migrated", row.id, b.display())
                }
                Err(e) => tracing::warn!("project {}: no snapshot before the migration: {e}", row.id),
            }
        }
        let store = Store::open(file).map_err(|e| format!("{e:#}"))?;
        let id = store.get_setting(PROJECT_ID_SETTING).map_err(|e| e.to_string())?.unwrap_or_default();
        if id != row.id {
            return Err("the file's project id is not the one the catalogue has for it".into());
        }
        let text = store
            .get_setting(ROE_SETTING)
            .map_err(|e| e.to_string())?
            .ok_or("the project has no rules of engagement")?;
        let policy = Policy::new(Roe::parse(&text).map_err(|e| e.to_string())?);
        let service = Service::new_hosted(store, policy, self.trust.clone()).map_err(|e| e.to_string())?;
        service.attach_plugin_home(home.to_path_buf());
        service.set_access_control(true);
        // The floor before anything can connect.
        service.set_egress_floor((*self.floor.get()).clone());
        service.set_audit_security(AuditSecurity {
            key: Some(self.audit_key(row)?),
            require_keyed: true,
            signing_key: self.cfg.signing_key.clone(),
            checkpoint_every: Some(100),
        });
        // The server's limits on what a project may use (ADR-0023 section 1): scan tasks, outbound connections, the
        // size of its file; and the check that unattended work still has a member behind it.
        let limits = &self.cfg.limits;
        service.set_scan_limits(Some(limits.max_running_scans), Some(self.scans_total.clone()));
        service.set_connection_cap(Some(self.connections.clone()));
        service.set_run_as_check(Some(self.members.clone() as Arc<dyn RunAsCheck>));
        let quota = u64::try_from(row.max_bytes).ok().filter(|q| *q > 0);
        if let Err(e) = service.set_storage(quota, self.frozen.load(Ordering::SeqCst)) {
            return Err(format!("setting the project's size limit: {e}"));
        }
        self.flush_chain_notes(&row.id, &service);
        Ok(service)
    }

    // ---- the lifecycle (ADR-0023 step 4) -------------------------------------------------------------------------

    /// Writes the notes a transition left in the catalogue into the project's own audit chain (it cannot be written
    /// while the project is closed): at open and at close.
    fn flush_chain_notes(&self, id: &str, service: &Service) {
        let notes = match self.accounts.chain_notes(id) {
            Ok(n) if !n.is_empty() => n,
            _ => return,
        };
        let mut written = 0;
        for n in &notes {
            let detail = serde_json::json!({ "by": n.by, "detail": n.detail, "at": n.at });
            if let Err(e) = service.audit_system(&n.action, detail) {
                tracing::warn!("project {id}: {} not recorded in its chain: {e}", n.action);
                break;
            }
            written += 1;
        }
        if let Err(e) = self.accounts.clear_chain_notes(id, written) {
            tracing::warn!("project {id}: chain notes not cleared: {e}");
        }
    }

    /// Takes a project out of service now: nothing new can pin it, its running scans and attacks are asked to stop,
    /// and it closes once what holds it lets go (a request in flight, an event stream; they are given 15 seconds).
    /// Does nothing for a project that is not open. Returns at once.
    pub fn retire(self: &Arc<Self>, id: &str) {
        if self.mark_retired(id).is_some() {
            let (me, id) = (self.clone(), id.to_string());
            tokio::spawn(async move {
                me.close_project(&id, Duration::from_secs(15)).await;
            });
        }
    }

    fn mark_retired(&self, id: &str) -> Option<Arc<Entry>> {
        let e = self.state.lock().open.get(id).cloned()?;
        e.retired.store(true, Ordering::SeqCst);
        e.service.cancel_running_work();
        Some(e)
    }

    /// Takes a project out of service and waits until it is closed (or `wait` is over for whatever still holds it,
    /// when it is closed all the same). `false`: the project was not open.
    pub async fn close_project(self: &Arc<Self>, id: &str, wait: Duration) -> bool {
        let Some(e) = self.mark_retired(id) else { return false };
        let deadline = Instant::now() + wait;
        while e.pins.load(Ordering::SeqCst) != 0 && Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let gate = self.gate(id);
        let _held = gate.lock().await;
        let removed = {
            let mut st = self.state.lock();
            let still = st.open.get(id).is_some_and(|c| Arc::ptr_eq(c, &e));
            if still {
                st.open.remove(id);
            }
            still
        };
        if removed {
            self.close_entry(&e).await;
        }
        true
    }

    /// Waits (a few seconds) for a retired project to finish closing. `false`: it has not.
    async fn wait_closed(&self, id: &str) -> bool {
        for _ in 0..200 {
            let retiring = self.state.lock().open.get(id).is_some_and(|e| e.retired.load(Ordering::SeqCst));
            if !retiring {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        false
    }

    /// Archives a project (its owner's act; the caller checked the fresh sign-in): the catalogue row first, then the
    /// project is taken out of service. `acting` is a user id or the console.
    pub async fn archive(self: &Arc<Self>, acting: &str, id: &str) -> Result<Project, String> {
        let (acc, a, i) = (self.accounts.clone(), acting.to_string(), id.to_string());
        let row = tokio::task::spawn_blocking(move || acc.archive_project(&a, &i))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        if let Some(e) = self.state.lock().open.get(id) {
            e.service.notify_project("archived", "this project was archived");
        }
        self.retire(id);
        Ok(row)
    }

    /// Suspends a project (a server administrator's act, for incidents).
    pub async fn suspend(self: &Arc<Self>, acting: &str, id: &str, reason: &str) -> Result<Project, String> {
        let (acc, a, i, r) = (self.accounts.clone(), acting.to_string(), id.to_string(), reason.to_string());
        let row = tokio::task::spawn_blocking(move || acc.suspend_project(&a, &i, &r))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        self.retire(id);
        Ok(row)
    }

    /// Starts deleting a project: the row says `deleting` at once (nothing opens it again), the project is taken out
    /// of service, and the rest (a last snapshot, the deletion record, the move into the trash) runs in the
    /// background and is finished at the next start if the process stops first. `confirm_name` is what the owner typed.
    pub async fn delete(
        self: &Arc<Self>,
        acting: &str,
        id: &str,
        confirm_name: Option<&str>,
    ) -> Result<Project, String> {
        let (acc, a, i, c) =
            (self.accounts.clone(), acting.to_string(), id.to_string(), confirm_name.map(str::to_string));
        let row = tokio::task::spawn_blocking(move || acc.begin_delete_project(&a, &i, c.as_deref()))
            .await
            .map_err(|e| e.to_string())?
            .map_err(|e| e.to_string())?;
        self.retire(id);
        let (me, id) = (self.clone(), id.to_string());
        tokio::spawn(async move {
            if let Err(e) = me.finish_delete(&id).await {
                tracing::warn!("project {id}: deleting is not finished (it will be at the next start): {e}");
            }
        });
        Ok(row)
    }

    /// The steps of a deletion after `deleting` was recorded: close the project, then the file work and records of
    /// `Lifecycle::finish_delete`. Safe to call again; only one runs at a time for a project.
    pub async fn finish_delete(self: &Arc<Self>, id: &str) -> Result<(), String> {
        if !self.finishing.lock().insert(id.to_string()) {
            return Ok(());
        }
        self.close_project(id, Duration::from_secs(15)).await;
        let (lc, i) = (self.lifecycle.clone(), id.to_string());
        let done = tokio::task::spawn_blocking(move || lc.finish_delete(&i, pm_core::now_ms()))
            .await
            .map_err(|e| e.to_string())
            .and_then(|r| r);
        self.finishing.lock().remove(id);
        done.map(drop)
    }

    // ---- export, seal and unseal (ADR-0023 step 5) ---------------------------------------------------------------

    /// Takes the one export, seal or unseal a project may have running. `None`: another is running.
    pub fn begin_op(self: &Arc<Self>, id: &str) -> Option<OpGuard> {
        self.ops.lock().insert(id.to_string()).then(|| OpGuard { host: self.clone(), id: id.to_string() })
    }

    /// The directory exports are made in.
    pub fn exports_dir(&self) -> PathBuf {
        self.lifecycle.exports_dir()
    }

    /// The Argon2id cost sealed files are made with.
    pub fn vault_cost(&self) -> pm_vault::Cost {
        self.cfg.vault_cost
    }

    /// Whether the disk holds `bytes` more and still stays above the free-space watermark. Not known counts as yes.
    pub async fn has_room_for(&self, bytes: u64) -> bool {
        let (root, probe) = (self.cfg.server_home.clone(), self.cfg.free_disk.clone());
        let free = tokio::task::spawn_blocking(move || probe(&root)).await.ok().flatten();
        free.is_none_or(|f| f >= bytes.saturating_add(self.cfg.limits.free_disk_watermark))
    }

    /// Seals a project at rest (its owner's act; the caller checked the fresh sign-in and the role): an active project
    /// is archived first (it closes), then its file is replaced by a sealed one that was opened again to prove it
    /// decrypts, the row says `sealed`, and the plaintext and the backups go. A stop part-way is settled at the next
    /// start (`Lifecycle::settle_sealed`). The passphrase lives in this call and the key derivation, nowhere else.
    pub async fn seal(self: &Arc<Self>, acting: &str, id: &str, passphrase: Passphrase) -> Result<Project, SealError> {
        let _op = self.begin_op(id).ok_or(SealError::Busy)?;
        let row = self.row(id).await?;
        match row.state.as_str() {
            "active" => {
                self.archive(acting, id).await.map_err(SealError::Failed)?;
            }
            "archived" => {}
            other => {
                return Err(SealError::State(format!(
                    "the project is {other}: only an active or archived project can be sealed"
                )));
            }
        }
        // Wait until the project is closed, then hold its gate so nothing opens it while its file is replaced.
        self.close_project(id, Duration::from_secs(15)).await;
        let gate = self.gate(id);
        let _held = gate.lock().await;
        if self.state.lock().open.contains_key(id) {
            return Err(SealError::Failed("the project is still open".into()));
        }
        let row = self.row(id).await?;
        let (lc, acc, cost, r) = (self.lifecycle.clone(), self.accounts.clone(), self.cfg.vault_cost, row.clone());
        let made =
            tokio::task::spawn_blocking(move || acc.with_hash_slot(|| lc.seal_file(&r, passphrase.expose(), cost)))
                .await
                .map_err(|e| SealError::Failed(e.to_string()))?;
        match made {
            Err(pm_accounts::AccountError::Throttled { .. }) => return Err(SealError::Throttled),
            Err(e) => return Err(SealError::Failed(e.to_string())),
            Ok(Err(f)) => return Err(f.into()),
            Ok(Ok(_)) => {}
        }
        let (acc, a, i) = (self.accounts.clone(), acting.to_string(), id.to_string());
        let sealed = tokio::task::spawn_blocking(move || acc.seal_project(&a, &i))
            .await
            .map_err(|e| SealError::Failed(e.to_string()))?
            .map_err(|e| SealError::Failed(e.to_string()))?;
        let (lc, r) = (self.lifecycle.clone(), row);
        let _ = tokio::task::spawn_blocking(move || lc.finish_seal(&r)).await;
        Ok(sealed)
    }

    /// Unseals a project (its owner's act): the sealed file is decrypted, checked (it opens, `quick_check`, it is this
    /// project's) and put in place, the row says `archived` (an owner then unarchives it), and the sealed file goes.
    /// Five wrong passphrases in a quarter of an hour stop further tries for a while.
    pub async fn unseal(
        self: &Arc<Self>,
        acting: &str,
        id: &str,
        passphrase: Passphrase,
    ) -> Result<Project, SealError> {
        let _op = self.begin_op(id).ok_or(SealError::Busy)?;
        if self.unseal_blocked(id) {
            return Err(SealError::Throttled);
        }
        let row = self.row(id).await?;
        if row.state != "sealed" {
            return Err(SealError::State(format!(
                "the project is {}: only a sealed project can be unsealed",
                row.state
            )));
        }
        let gate = self.gate(id);
        let _held = gate.lock().await;
        let (lc, acc, r) = (self.lifecycle.clone(), self.accounts.clone(), row.clone());
        let opened =
            tokio::task::spawn_blocking(move || acc.with_hash_slot(|| lc.unseal_file(&r, passphrase.expose())))
                .await
                .map_err(|e| SealError::Failed(e.to_string()))?;
        match opened {
            Err(pm_accounts::AccountError::Throttled { .. }) => return Err(SealError::Throttled),
            Err(e) => return Err(SealError::Failed(e.to_string())),
            Ok(Err(f)) => {
                if f == crate::lifecycle::SealFailure::Wrong {
                    self.note_unseal_failure(id);
                }
                return Err(f.into());
            }
            Ok(Ok(())) => {}
        }
        self.unseal_failures.lock().remove(id);
        let (acc, a, i) = (self.accounts.clone(), acting.to_string(), id.to_string());
        let unsealed = tokio::task::spawn_blocking(move || acc.unseal_project(&a, &i))
            .await
            .map_err(|e| SealError::Failed(e.to_string()))?
            .map_err(|e| SealError::Failed(e.to_string()))?;
        let (lc, r) = (self.lifecycle.clone(), row);
        let _ = tokio::task::spawn_blocking(move || lc.finish_unseal(&r)).await;
        Ok(unsealed)
    }

    async fn row(&self, id: &str) -> Result<Project, SealError> {
        let (acc, wanted) = (self.accounts.clone(), id.to_string());
        tokio::task::spawn_blocking(move || acc.get_project(&wanted))
            .await
            .map_err(|e| SealError::Failed(e.to_string()))?
            .map_err(|e| SealError::Failed(e.to_string()))?
            .ok_or(SealError::NotFound)
    }

    const UNSEAL_TRIES: u32 = 5;
    const UNSEAL_WINDOW: Duration = Duration::from_secs(15 * 60);

    fn unseal_blocked(&self, id: &str) -> bool {
        let mut m = self.unseal_failures.lock();
        match m.get(id) {
            Some((n, since)) if since.elapsed() < Self::UNSEAL_WINDOW => *n >= Self::UNSEAL_TRIES,
            Some(_) => {
                m.remove(id);
                false
            }
            None => false,
        }
    }

    fn note_unseal_failure(&self, id: &str) {
        let mut m = self.unseal_failures.lock();
        let e = m.entry(id.to_string()).or_insert((0, Instant::now()));
        if e.1.elapsed() >= Self::UNSEAL_WINDOW {
            *e = (0, Instant::now());
        }
        e.0 += 1;
    }

    /// Finishes every deletion a stop left half done.
    pub async fn resume_deletions(self: &Arc<Self>) {
        let rows = match self.accounts.deleting_projects() {
            Ok(r) => r,
            Err(e) => {
                tracing::warn!("deleting projects not listed: {e}");
                return;
            }
        };
        for row in rows {
            if let Err(e) = self.finish_delete(&row.id).await {
                tracing::warn!("project {}: deleting is not finished: {e}", row.id);
            }
        }
    }

    /// What a start does before it serves: finish deletions, empty the expired trash, read the disk, apply every
    /// project's size limit (for the ones that are open), take overdue backups. Idempotent.
    pub async fn recover(self: &Arc<Self>) {
        // Files that a stop left half sealed, unsealed or exported (nothing is in progress at start).
        let lc = self.lifecycle.clone();
        let settled = tokio::task::spawn_blocking(move || {
            lc.sweep_exports();
            let mut done = lc.settle_imports();
            done.extend(lc.settle_sealed());
            done
        })
        .await
        .unwrap_or_default();
        for line in settled {
            tracing::info!("seal: {line}");
        }
        self.resume_deletions().await;
        self.maintenance().await;
    }

    fn spawn_maintenance(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let every = self.cfg.maintenance_every;
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        rt.spawn(async move {
            loop {
                tokio::time::sleep(every).await;
                let Some(host) = weak.upgrade() else { return };
                host.maintenance().await;
            }
        });
    }

    /// One maintenance pass: states and sizes of the open projects (a project the catalogue no longer calls active
    /// is taken out of service), the free-disk watermark, overdue daily backups, the expired trash and deletions a
    /// stop left half done.
    pub async fn maintenance(self: &Arc<Self>) {
        self.check_storage().await;
        let (lc, now) = (self.lifecycle.clone(), pm_core::now_ms());
        // A project being sealed or exported is left alone: a backup taken beside a seal would be a plaintext copy.
        let busy: std::collections::HashSet<String> = self.ops.lock().clone();
        let rows: Vec<Project> = self
            .accounts
            .list_projects()
            .unwrap_or_default()
            .into_iter()
            .filter(|p| matches!(p.state.as_str(), "active" | "archived" | "suspended") && !busy.contains(&p.id))
            .collect();
        let _ = tokio::task::spawn_blocking(move || {
            for row in rows {
                match lc.backup_if_due(&row, now) {
                    Ok(Some(b)) => tracing::info!("project {}: backup {}", row.id, b.display()),
                    Ok(None) => {}
                    Err(e) => tracing::warn!("project {}: backup failed: {e}", row.id),
                }
            }
            for id in lc.purge_expired(now.div_euclid(1000)) {
                tracing::info!("project {id}: the trash expired; it and its backups are removed");
            }
        })
        .await;
        self.resume_deletions().await;
    }

    /// The catalogue's state of project `id`, when this host serves it (it is open, or the catalogue has it and this
    /// host opens files). For the routes that work on a project that is not open.
    pub async fn lifecycle_state(&self, id: &str) -> Option<String> {
        if !valid_project_id(id) {
            return None;
        }
        if self.cfg.server_home.as_os_str().is_empty() && !self.state.lock().open.contains_key(id) {
            return None;
        }
        let (acc, wanted) = (self.accounts.clone(), id.to_string());
        let row = tokio::task::spawn_blocking(move || acc.get_project(&wanted)).await.ok()?.ok()??;
        Some(row.state)
    }

    /// Whether the server's disk has less free space than its watermark (no new projects, no growth). Not known (no
    /// way to read it) counts as not low.
    pub async fn disk_low(&self) -> bool {
        let (root, probe) = (self.cfg.server_home.clone(), self.cfg.free_disk.clone());
        let free = tokio::task::spawn_blocking(move || probe(&root)).await.ok().flatten();
        free.is_some_and(|f| f < self.cfg.limits.free_disk_watermark)
    }

    /// Reads the server's free disk space and applies every open project's size limit: a project at its limit cannot
    /// grow (recording and writes stop, reads and deletes work), and below the free-disk watermark no project can.
    /// Writes the 90% and 100% notices once each (security log, the project's chain and its event stream).
    pub async fn check_storage(self: &Arc<Self>) {
        let (root, probe) = (self.cfg.server_home.clone(), self.cfg.free_disk.clone());
        let free = tokio::task::spawn_blocking(move || probe(&root)).await.ok().flatten();
        let low = free.is_some_and(|f| f < self.cfg.limits.free_disk_watermark);
        let changed = self.frozen.swap(low, Ordering::SeqCst) != low;
        let open: Vec<Arc<Entry>> = self.state.lock().open.values().cloned().collect();
        for e in open {
            let row = match self.accounts.get_project(&e.id) {
                Ok(Some(r)) => r,
                _ => continue,
            };
            // The console (another process) can archive, suspend or delete a project this one has open.
            if !row.is_active() {
                self.retire(&e.id);
                continue;
            }
            self.apply_storage(&e, row.max_bytes, low, changed).await;
        }
    }

    async fn apply_storage(self: &Arc<Self>, e: &Arc<Entry>, max_bytes: i64, frozen: bool, disk_changed: bool) {
        let quota = u64::try_from(max_bytes).ok().filter(|q| *q > 0);
        let svc = e.service.clone();
        let state = match tokio::task::spawn_blocking(move || svc.set_storage(quota, frozen)).await {
            Ok(Ok(s)) => s,
            Ok(Err(err)) => {
                tracing::warn!("project {}: size limit not applied: {err}", e.id);
                return;
            }
            Err(_) => return,
        };
        let max = quota.unwrap_or(u64::MAX);
        // "Reached" when a handful of pages is all that is left: SQLite refuses a write at the exact page, but a row
        // that needs a few pages fails before that, and the notice must not wait for the last page to be taken.
        let level = if max.saturating_sub(state.used_bytes) < state.page_size.saturating_mul(8) {
            2
        } else if state.used_bytes.saturating_mul(10) >= max.saturating_mul(9) {
            1
        } else {
            0
        };
        if let Ok(Some(_)) =
            self.accounts.set_quota_level(&e.id, level, state.used_bytes, i64::try_from(max).unwrap_or(i64::MAX))
        {
            let (what, text) = match level {
                0 => ("storage_ok", "this project has room again"),
                1 => ("storage_warning", "this project has used 90% of its storage quota"),
                _ => (
                    "storage_full",
                    "this project has reached its storage quota: recording and writes stop, reads and deletes still work",
                ),
            };
            e.service.notify_project(what, text);
        }
        if disk_changed {
            if frozen {
                e.service.notify_project(
                    "storage_full",
                    "the server's disk is nearly full: recording and writes are stopped until room is made",
                );
            } else {
                e.service.notify_project("storage_ok", "the server has room on its disk again");
            }
        }
        self.note_stats(e);
    }

    /// Opens every project that must be running without a request (`resident` in the catalogue) and, with a proxy
    /// configured, the default project. Errors are logged: one bad project does not stop the server.
    pub async fn open_resident(self: &Arc<Self>) {
        let mut ids: Vec<String> = Vec::new();
        if self.cfg.proxy.is_some()
            && let Ok(Some(d)) = self.accounts.default_project()
        {
            ids.push(d);
        }
        if let Ok(all) = self.accounts.list_projects() {
            ids.extend(all.into_iter().filter(|p| p.resident && p.is_active()).map(|p| p.id));
        }
        ids.dedup();
        for id in ids {
            match self.get(&id).await {
                Ok(_) => {}
                Err(e) => tracing::warn!("project {id} not opened at start: {e:?}"),
            }
        }
    }

    fn spawn_sweeper(self: &Arc<Self>) {
        let weak = Arc::downgrade(self);
        let idle = Duration::from_secs(self.cfg.limits.idle_close_secs);
        let tick = (idle / 4).clamp(Duration::from_millis(50), Duration::from_secs(30));
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        rt.spawn(async move {
            loop {
                tokio::time::sleep(tick).await;
                let Some(host) = weak.upgrade() else { return };
                host.sweep(idle).await;
            }
        });
    }

    /// Closes the projects that nothing has needed for `idle`.
    pub async fn sweep(self: &Arc<Self>, idle: Duration) {
        let list: Vec<Arc<Entry>> = self.state.lock().open.values().cloned().collect();
        for e in list {
            if e.fixed || e.pins.load(Ordering::SeqCst) != 0 || e.last_used.lock().elapsed() < idle {
                continue;
            }
            self.close_if_unneeded(&e, Some(idle)).await;
        }
    }

    /// Closes every open project (the server stops). `stop_note` is written to each chain first.
    pub async fn shutdown(self: &Arc<Self>) -> Vec<(String, pm_service::ShutdownReport)> {
        let list: Vec<Arc<Entry>> = {
            let mut st = self.state.lock();
            st.open.drain().map(|(_, e)| e).collect()
        };
        let mut out = Vec::new();
        for e in list {
            if let Err(err) = e.service.audit_system("server_stop", serde_json::json!({})) {
                tracing::warn!("project {}: server_stop not recorded: {err}", e.id);
            }
            self.note_stats(&e);
            let report = e.service.shutdown().await;
            out.push((e.id.clone(), report));
        }
        out
    }
}

pub(crate) fn private_dir(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut p = dir;
        // The project's own directory and its home, both private.
        for _ in 0..2 {
            std::fs::set_permissions(p, std::fs::Permissions::from_mode(0o700))?;
            match p.parent() {
                Some(up) if up.ends_with("projects") || up.parent().is_none() => break,
                Some(up) => p = up,
                None => break,
            }
        }
    }
    Ok(())
}

pub(crate) fn random_id() -> Result<String, String> {
    let mut b = [0u8; 12];
    ring::rand::SecureRandom::fill(&ring::rand::SystemRandom::new(), &mut b).map_err(|_| "no randomness")?;
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Creates a managed project under `server_home`, with `owner` (a user id) as its first owner: the file with its
/// rules of engagement, the catalogue row and the owner's membership, and a trust record `created` (the server made
/// the file, so it is trusted: F-2). `acting` is the console or a server administrator. Works without a running host
/// (the console) and with one (the next request finds the project in the catalogue).
pub fn create_managed(
    accounts: &Accounts,
    server_home: &Path,
    acting: &str,
    name: &str,
    owner: &str,
    roe_text: &str,
) -> Result<Project, String> {
    create_managed_with(accounts, server_home, acting, name, owner, roe_text, None)
}

/// [`create_managed`] with the project's size limit (`None`: the catalogue's default, 10 GiB).
pub fn create_managed_with(
    accounts: &Accounts,
    server_home: &Path,
    acting: &str,
    name: &str,
    owner: &str,
    roe_text: &str,
    max_bytes: Option<i64>,
) -> Result<Project, String> {
    Roe::parse(roe_text).map_err(|e| format!("the rules of engagement are not valid: {e}"))?;
    let owner_user = accounts.get_user(owner).map_err(|e| e.to_string())?.ok_or("no such user")?;
    let id = random_id()?;
    let dir = server_home.join("projects").join(&id);
    let home = dir.join("home");
    private_dir(&home).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    let file = dir.join("project.pmproj");
    let made = (|| -> Result<String, String> {
        let mut store = Store::open(&file).map_err(|e| format!("{e:#}"))?;
        store.init_setting(PROJECT_ID_SETTING, &id).map_err(|e| e.to_string())?;
        store.set_setting(ROE_SETTING, roe_text).map_err(|e| e.to_string())?;
        pm_service::digest_of(&store).map_err(|e| e.to_string())
    })();
    let digest = match made {
        Ok(d) => d,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e);
        }
    };
    let new = NewProject {
        id: &id,
        name,
        path_kind: PathKind::Managed,
        path: None,
        owner: Some(owner),
        max_bytes,
        audit_key: AuditKeyScheme::Project,
    };
    let project = match accounts.create_project(acting, &new) {
        Ok(p) => p,
        Err(e) => {
            let _ = std::fs::remove_dir_all(&dir);
            return Err(e.to_string());
        }
    };
    let by = pm_service::pm_policy::Actor::parse(&format!("human:{}", owner_user.username))
        .or_else(|_| pm_service::pm_policy::Actor::parse(&format!("human:{}", owner_user.id)))
        .map_or_else(|_| "human:owner".to_string(), |a| a.id());
    accounts
        .set_project_trust(&id, &TrustRow { digest, by, at_ms: pm_core::now_ms(), basis: "created".into() })
        .map_err(|e| e.to_string())?;
    // The first project a server gets is the one the legacy `/api/v1/<route>` form means, until someone sets another.
    accounts.set_default_project_if_unset(acting, &id).map_err(|e| e.to_string())?;
    Ok(project)
}

/// Registers a project file in place under the id it has (`serve --project FILE`): the catalogue row (`external`),
/// the default project when none is set, and the trust record this server's single project had in the install's home
/// (`legacy_home`), copied once. Returns the project.
pub fn register_external(accounts: &Accounts, file: &Path, legacy_home: Option<&Path>) -> Result<Project, String> {
    if !file.exists() {
        return Err(format!("{} does not exist", file.display()));
    }
    let (id, name, has_chain) = {
        let mut store = Store::open(file).map_err(|e| format!("{e:#}"))?;
        if store.get_setting(ROE_SETTING).map_err(|e| e.to_string())?.is_none() {
            return Err(format!(
                "{} has no rules of engagement yet; run `proxymind roe use <file>` on it first (see examples/roe.yaml)",
                file.display()
            ));
        }
        let id = pm_service::ensure_project_id(&mut store).map_err(|e| e.to_string())?;
        let name = store
            .get_setting(ROE_SETTING)
            .ok()
            .flatten()
            .and_then(|t| Roe::parse(&t).ok())
            .and_then(|r| r.engagement.name)
            .filter(|n| !n.trim().is_empty())
            .or_else(|| file.file_stem().map(|s| s.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "project".into());
        let has_chain = store.last_audit().map_err(|e| e.to_string())?.is_some();
        (id, name, has_chain)
    };
    let abs = std::fs::canonicalize(file).unwrap_or_else(|_| file.to_path_buf());
    let new = NewProject {
        id: &id,
        name: &name,
        path_kind: PathKind::External,
        path: Some(&abs.to_string_lossy()),
        owner: None,
        max_bytes: None,
        audit_key: if has_chain { AuditKeyScheme::Server } else { AuditKeyScheme::Project },
    };
    let fresh = accounts.get_project(&id).map_err(|e| e.to_string())?.is_none();
    let project = accounts.register_project(CONSOLE, &new).map_err(|e| e.to_string())?;
    if fresh
        && accounts.project_trust(&id).map_err(|e| e.to_string())?.is_none()
        && let Some(rec) = legacy_home.and_then(|h| pm_service::legacy_trust_record(h, &id))
    {
        accounts
            .set_project_trust(&id, &TrustRow { digest: rec.digest, by: rec.by, at_ms: rec.at_ms, basis: rec.basis })
            .map_err(|e| e.to_string())?;
    }
    accounts.set_default_project_if_unset(CONSOLE, &id).map_err(|e| e.to_string())?;
    Ok(project)
}
