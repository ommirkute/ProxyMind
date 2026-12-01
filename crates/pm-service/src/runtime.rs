//! A project that stays open: what runs beside its [`Service`], and how it stops (ADR-0023 step 0).
//!
//! [`Service::start_background`] starts everything a process that serves a project needs in the background: the scan
//! scheduler, workflow triggers, the integration notifier, the audit checkpoint ticker (server mode), the project
//! and ROE watchers, the interrupted-AI-scan sweep and, when asked, the interception proxy with its recorder,
//! intercept queue, rewrite rules, plugin hooks and extra listeners. It returns a [`Runtime`]: the handle that owns
//! the tasks and the [`CancelToken`] they all watch.
//!
//! [`Service::shutdown`] is the other half: it cancels the token, waits (bounded) for the tasks, stops the proxy
//! and flushes the recorder's queue, signs the final audit checkpoint (when the project has a signing key), stops
//! the full-text indexer thread and closes the read connections. After it, and once the caller drops its `Arc`, the
//! `Service` is freed: nothing in a task, a thread or a static still holds it. A host that opens and closes
//! projects (ADR-0023 step 3) depends on that.

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use parking_lot::Mutex;
use pm_policy::Actor;
use pm_policy::checkpoint::Checkpoint;
use pm_proxy::{Hooks, InterceptQueue, Proxy, Recorder, Rewriter};
use pm_tls::CertAuthority;
use tokio::task::JoinHandle;

use crate::{ProxyInfo, Result, Service, ServiceError};

/// How long [`Service::shutdown`] waits for the background tasks, in all, before it aborts what is left.
pub const TASK_GRACE: Duration = Duration::from_secs(5);
/// How long it waits for the recorder's queue to drain, and then for its writer thread to exit.
const RECORDER_GRACE: Duration = Duration::from_secs(3);

/// A cancellation signal any number of tasks can wait on. Cheap to clone; once cancelled it stays cancelled.
#[derive(Clone, Default)]
pub struct CancelToken(Arc<CancelState>);

#[derive(Default)]
struct CancelState {
    cancelled: AtomicBool,
    wake: tokio::sync::Notify,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    /// Cancels: every current and future [`CancelToken::cancelled`] completes.
    pub fn cancel(&self) {
        self.0.cancelled.store(true, Ordering::SeqCst);
        self.0.wake.notify_waiters();
    }

    pub fn is_cancelled(&self) -> bool {
        self.0.cancelled.load(Ordering::SeqCst)
    }

    /// Completes once [`CancelToken::cancel`] has been called (at once if it already was).
    pub async fn cancelled(&self) {
        loop {
            let notified = self.0.wake.notified();
            tokio::pin!(notified);
            // Registered before the flag is read, so a cancel in between is not missed.
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

/// The interception proxy a process runs beside the project (`proxymind ui`, the desktop app, `serve --proxy`).
#[derive(Debug, Clone)]
pub struct ProxyOptions {
    /// Where it listens (port 0 picks a free one; [`Runtime::proxy`] says which).
    pub listen: SocketAddr,
    /// The folder holding the interception CA (created there when missing).
    pub ca_home: PathBuf,
    /// Offer HTTP/2 to browsers on intercepted TLS connections.
    pub http2: bool,
    /// When the address cannot be bound: true fails [`Service::start_background`], false reports it on stderr and
    /// runs without the proxy (the desktop app's choice).
    pub required: bool,
    /// Open the built-in browser as this person once the proxy is up.
    pub open_browser_as: Option<Actor>,
    /// Which clients may use the proxy (threat model F-4); the default admits all, which only a loopback `listen`
    /// should use.
    pub client_filter: pm_proxy::ClientFilter,
}

/// What [`Service::start_background`] starts besides the always-on tasks.
#[derive(Debug, Clone, Default)]
pub struct BackgroundOptions {
    /// The project file as the caller knows it (for the watchers' own connection and the browser profile folder).
    /// Default: the store's own path.
    pub project: Option<PathBuf>,
    /// Run the interception proxy.
    pub proxy: Option<ProxyOptions>,
    /// Sign an audit checkpoint this often while the log grows (server mode; needs a signing key).
    pub audit_checkpoint_every: Option<Duration>,
    /// Run the capture sync (ADR-0023 step 7) with the configuration in `capture.json` in this folder: new local rows
    /// are pushed to the project server named there, with debounce and backoff. Ignored on a project server. `None`
    /// runs no sync (the Setup page then says it is not available).
    pub capture_home: Option<PathBuf>,
}

/// The proxy that is running.
#[derive(Debug, Clone)]
pub struct ProxyRunning {
    pub addr: SocketAddr,
    pub ca_pem: String,
    pub ca_cert_path: PathBuf,
}

struct Task {
    name: &'static str,
    handle: JoinHandle<()>,
}

struct RecorderParts {
    recorder: Recorder,
    writer: std::thread::JoinHandle<()>,
}

pub(crate) struct RuntimeInner {
    cancel: CancelToken,
    tasks: Mutex<Vec<Task>>,
    recorder: Mutex<Option<RecorderParts>>,
    proxy: Mutex<Option<ProxyRunning>>,
}

impl RuntimeInner {
    fn new() -> Self {
        Self {
            cancel: CancelToken::new(),
            tasks: Mutex::default(),
            recorder: Mutex::default(),
            proxy: Mutex::default(),
        }
    }

    fn push(&self, name: &'static str, handle: JoinHandle<()>) {
        self.tasks.lock().push(Task { name, handle });
    }

    /// Runs `fut` as a task that ends when the token is cancelled (its captured `Arc`s are dropped then).
    fn spawn_until(&self, name: &'static str, fut: impl Future<Output = ()> + Send + 'static) {
        let cancel = self.cancel.clone();
        self.push(
            name,
            tokio::spawn(async move {
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => {}
                    _ = fut => {}
                }
            }),
        );
    }

    /// Cancels and aborts everything (a start that failed half way).
    fn abort_all(&self) {
        self.cancel.cancel();
        for t in self.tasks.lock().drain(..) {
            t.handle.abort();
        }
    }
}

/// The handle on a project's background work. Cloning shares it; dropping it stops nothing (call
/// [`Service::shutdown`]).
#[derive(Clone)]
pub struct Runtime {
    inner: Arc<RuntimeInner>,
}

impl Runtime {
    /// The token every background task watches. Cancelling it ends the tasks without the rest of a shutdown.
    pub fn cancel_token(&self) -> CancelToken {
        self.inner.cancel.clone()
    }

    /// The proxy that runs beside the project, when one was asked for and bound.
    pub fn proxy(&self) -> Option<ProxyRunning> {
        self.inner.proxy.lock().clone()
    }

    /// The names of the tasks that have not ended yet.
    pub fn running_tasks(&self) -> Vec<&'static str> {
        self.inner.tasks.lock().iter().filter(|t| !t.handle.is_finished()).map(|t| t.name).collect()
    }
}

/// What [`Service::shutdown`] did, for the caller to print.
#[derive(Debug, Default)]
pub struct ShutdownReport {
    /// True when this call did nothing because an earlier one had run (or is running).
    pub already_closed: bool,
    /// The signed audit checkpoint written at the stop (only when the project has a signing key and the log had
    /// grown since the last one).
    pub checkpoint: Option<Checkpoint>,
    /// Why that checkpoint could not be written.
    pub checkpoint_error: Option<String>,
    /// Tasks that did not end within [`TASK_GRACE`] and were aborted.
    pub tasks_aborted: Vec<&'static str>,
    /// Whether the recorder's queue was written out before the stop (true when there is no recorder).
    pub recorder_flushed: bool,
    /// The recorder's writer thread still had a client connection holding the proxy open and was left to end on its
    /// own. It holds the shared handle until then.
    pub recorder_detached: bool,
}

/// Runs `f` on the blocking pool and waits.
async fn blocking<T: Send + 'static>(f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(f).await.ok()
}

impl Service {
    /// Starts the background work of a project that stays open and returns its handle. Call it once, from inside a
    /// Tokio runtime; [`Service::shutdown`] undoes it. See the module documentation for what runs.
    ///
    /// Nothing is started if this fails: a port that cannot be bound, a missing CA folder, a trust file that cannot
    /// be read all return before any task runs, or after the ones that started are cancelled.
    pub async fn start_background(self: &Arc<Self>, opts: BackgroundOptions) -> Result<Runtime> {
        if self.closed.load(Ordering::SeqCst) {
            return Err(ServiceError::Invalid("this project is closed".into()));
        }
        let inner = Arc::new(RuntimeInner::new());
        {
            let mut slot = self.runtime.lock();
            if slot.is_some() {
                return Err(ServiceError::Invalid("the background tasks are already started".into()));
            }
            *slot = Some(inner.clone());
        }
        match self.start_tasks(&inner, opts).await {
            Ok(()) => Ok(Runtime { inner }),
            Err(e) => {
                inner.abort_all();
                *self.runtime.lock() = None;
                Err(e)
            }
        }
    }

    async fn start_tasks(self: &Arc<Self>, inner: &Arc<RuntimeInner>, opts: BackgroundOptions) -> Result<()> {
        // Runs interrupted by a process that ended are marked failed before anything new starts.
        self.ai_scan_recover()?;
        let project = opts.project.clone().or_else(|| self.store.read(|s| s.path()));
        let mut watched = false;
        if let Some(px) = &opts.proxy {
            watched = self.start_proxy(inner, px, project.as_deref()).await?;
        }
        if !watched && let Some(project) = &project {
            let gate = self.trust_gate();
            let handle = crate::watch_project(project, None, self.network().clone(), None, gate, inner.cancel.clone())?;
            inner.push("project watcher", handle);
        }
        inner.push("roe watcher", crate::watch_roe(self.clone(), inner.cancel.clone()));
        // Scheduled scans start while the project is open.
        inner.spawn_until("scheduler", self.clone().run_scheduler());
        // Workflows a person switched to "run on new traffic" react to exchanges the proxy records.
        inner.spawn_until("workflow triggers", self.clone().run_workflow_triggers());
        // Slack and webhook notifications a person enabled in this installation, from the event bus.
        inner.spawn_until("integration notifier", self.clone().run_integration_notifier());
        if let Some(every) = opts.audit_checkpoint_every {
            inner.spawn_until("audit checkpoints", self.clone().run_audit_checkpoints(every));
        }
        // A tester's machine replicates its local project to a project server (a server itself never does).
        if let Some(home) = opts.capture_home.clone().filter(|_| !self.hosted()) {
            let _ = self.capture_home.set(home.clone());
            let cancel = inner.cancel.clone();
            inner.spawn_until("capture sync", self.clone().run_capture_sync(home, cancel));
        }
        Ok(())
    }

    /// The proxy half of [`Service::start_background`]. Returns whether the project watcher was started with it.
    async fn start_proxy(
        self: &Arc<Self>,
        inner: &Arc<RuntimeInner>,
        px: &ProxyOptions,
        project: Option<&std::path::Path>,
    ) -> Result<bool> {
        let project = project.ok_or_else(|| ServiceError::Invalid("the proxy needs a project file".into()))?;
        // Bind first: an address that is taken fails before anything is started.
        let l = match tokio::net::TcpListener::bind(px.listen).await {
            Ok(l) => l,
            Err(e) if px.required => {
                return Err(ServiceError::Invalid(format!("binding proxy on {}: {e}", px.listen)));
            }
            Err(e) => {
                eprintln!("proxy not started on {}: {e}", px.listen);
                return Ok(false);
            }
        };
        let addr = l.local_addr().map_err(|e| ServiceError::Invalid(format!("proxy address: {e}")))?;
        let ca = Arc::new(CertAuthority::load_or_create(&px.ca_home)?);
        // The Service for this project is in this process: record through its write connection.
        let (recorder, writer) = Recorder::spawn_shared(self.store_handle());
        *inner.recorder.lock() = Some(RecorderParts { recorder: recorder.clone(), writer });
        self.attach_recorder(&recorder)?;
        let queue = Arc::new(InterceptQueue::new());
        self.attach_intercept(queue.clone());
        let rewriter = Arc::new(Rewriter::new());
        self.attach_rewriter(rewriter.clone())?;
        // Plugin traffic hooks (ADR-0020): the service turns them on and off.
        let plugin_hooks = Arc::new(pm_plugin::hooks::HookEngine::new());
        self.attach_hooks(plugin_hooks.clone());
        let hooks = Hooks {
            rewrite: Some(rewriter.clone()),
            intercept: Some(queue),
            network: Some(self.network().clone()),
            http2: px.http2,
            plugin_hooks: Some(plugin_hooks),
        };
        let p = Proxy::with_hooks(ca.clone(), recorder, false, hooks)?;
        let extra = pm_proxy::Listeners::new(p.clone(), Some(addr));
        self.attach_listeners(extra.clone())?;
        let watcher = crate::watch_project(
            project,
            Some(rewriter),
            self.network().clone(),
            Some(extra),
            self.trust_gate(),
            inner.cancel.clone(),
        )?;
        inner.push("project watcher", watcher);
        pm_proxy::listeners::warn_if_exposed(addr);
        let client_filter = px.client_filter.clone();
        inner.spawn_until("proxy", async move {
            if let Err(e) = p.run_filtered(l, Arc::default(), client_filter).await {
                tracing::warn!("proxy stopped: {e:#}");
            }
        });
        eprintln!("Proxy on http://{addr} (CA: {})", ca.ca_cert_path().display());
        self.attach_proxy_info(ProxyInfo {
            addr: addr.to_string(),
            ca_pem: ca.ca_pem().to_string(),
            profile_dir: project.with_extension("browser"),
        });
        *inner.proxy.lock() =
            Some(ProxyRunning { addr, ca_pem: ca.ca_pem().to_string(), ca_cert_path: ca.ca_cert_path().to_path_buf() });
        if let Some(me) = &px.open_browser_as {
            match self.browser_open(me, Default::default()).await {
                Ok(b) => eprintln!("Browser opened at {} (profile {})", b.url, b.profile),
                Err(e) => eprintln!("Could not open the browser: {e}"),
            }
        }
        Ok(true)
    }

    /// Stops the project's background work and closes what it holds, in this order: cancel the tasks and wait for
    /// them (at most [`TASK_GRACE`], then abort); stop the proxy's listeners and write out the recorder's queue;
    /// sign the final audit checkpoint when the project has a signing key; stop the full-text indexer thread; close
    /// the read connections and fold the WAL into the file.
    ///
    /// It works without [`Service::start_background`] (it then only does the last three steps) and is idempotent:
    /// a second call returns at once with [`ShutdownReport::already_closed`]. The `Service` stays usable (reads go
    /// to the write connection, which closes when the last `Arc` is dropped), but it is meant to be dropped next:
    /// work still running on it (a scan task, an attack, a workflow run) keeps it alive until that ends, and a
    /// client connection of the proxy that is still open keeps the proxy, and so the recorder's thread, alive too.
    pub async fn shutdown(self: &Arc<Self>) -> ShutdownReport {
        let mut report = ShutdownReport::default();
        if self.closed.swap(true, Ordering::SeqCst) {
            report.already_closed = true;
            return report;
        }
        // Nobody is present in a project that is closing.
        self.presence_close();
        let runtime = self.runtime.lock().take();
        if let Some(rt) = &runtime {
            rt.cancel.cancel();
            let tasks: Vec<Task> = std::mem::take(&mut *rt.tasks.lock());
            let deadline = tokio::time::Instant::now() + TASK_GRACE;
            for mut t in tasks {
                if tokio::time::timeout_at(deadline, &mut t.handle).await.is_err() {
                    t.handle.abort();
                    report.tasks_aborted.push(t.name);
                }
            }
        }
        // The listeners hold the proxy, and the proxy holds the recorder's queue.
        if let Some(l) = self.listeners.write().take() {
            l.stop_all();
        }
        report.recorder_flushed = true;
        if let Some(parts) = runtime.as_ref().and_then(|rt| rt.recorder.lock().take()) {
            let RecorderParts { recorder, writer } = parts;
            report.recorder_flushed = blocking(move || {
                let flushed = recorder.flush(RECORDER_GRACE);
                // The last clone this runtime holds goes here; the thread ends when no other holder is left.
                drop(recorder);
                flushed
            })
            .await
            .unwrap_or(false);
            let join = blocking(move || writer.join());
            if tokio::time::timeout(RECORDER_GRACE, join).await.is_err() {
                report.recorder_detached = true;
            }
        }
        // The final checkpoint covers everything written up to the stop.
        match self.audit_checkpoint_if_new() {
            Ok(cp) => report.checkpoint = cp,
            Err(e) => report.checkpoint_error = Some(e.to_string()),
        }
        let indexer = self.indexer.lock().take();
        let store = self.store.clone();
        let _ = blocking(move || {
            if let Some(i) = indexer {
                i.stop();
            }
            store.close();
        })
        .await;
        report
    }
}
