//! The state the listeners and the API share. Callbacks enter through [`Hub::callback`]: the id has been verified (the
//! MAC) by the listener against the key ring, and from here a callback is attributed to the project its `kid` names,
//! limited per source, and handed to the one writer through a bounded queue. A full queue drops and counts.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use anyhow::Result;
use pm_oast::ids::{VerifiedId, find_in_labels};
use pm_oast::rrl::Rrl;
use tokio::sync::{mpsc, oneshot, watch};

use crate::Clock;
use crate::limits::{AuthThrottle, Counters, Limits, SourceLimits};
use crate::store::{Auth, Registry, Store, Stored};

/// What the writer is asked to do. Everything that writes to `oast.db` at run time goes through here.
#[derive(Debug)]
pub enum Command {
    Store(Box<Stored>),
    Ack {
        project: u16,
        through: i64,
        reply: oneshot::Sender<Option<usize>>,
    },
    Purge {
        reply: Option<oneshot::Sender<usize>>,
    },
    Touch {
        token: i64,
    },
    /// Save the counters (for `status`) and the per-project dropped totals.
    Flush {
        reply: Option<oneshot::Sender<()>>,
    },
    /// Save the counters and end the writer.
    Stop,
}

/// What the writer and the hub both touch.
#[derive(Debug)]
pub struct Shared {
    pub clock: Clock,
    pub limits: Limits,
    pub counters: Counters,
    /// Per project, how many callbacks a cap or a full queue kept out (cumulative; the next answer carries it).
    pub dropped: Mutex<HashMap<u16, u64>>,
    pub storage_full: AtomicBool,
    /// Bumped after each stored interaction; long polls wait on it.
    pub changed: watch::Sender<u64>,
}

impl Shared {
    pub fn new(clock: Clock, limits: Limits, dropped: HashMap<u16, u64>) -> Arc<Shared> {
        Arc::new(Shared {
            clock,
            limits,
            counters: Counters::default(),
            dropped: Mutex::new(dropped),
            storage_full: AtomicBool::new(false),
            changed: watch::channel(0).0,
        })
    }

    pub fn note_dropped(&self, kid: u16) {
        let mut d = self.dropped.lock().unwrap_or_else(|e| e.into_inner());
        let e = d.entry(kid).or_insert(0);
        *e = e.saturating_add(1);
    }

    pub fn dropped_for(&self, kid: u16) -> u64 {
        self.dropped.lock().unwrap_or_else(|e| e.into_inner()).get(&kid).copied().unwrap_or(0)
    }
}

/// How a callback ended at the door.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    Queued,
    /// No id, or one that does not verify: counted, not stored.
    Invalid,
    Suspended,
    SourceLimited,
    QueueFull,
}

/// A callback as a listener hands it over.
#[derive(Debug)]
pub struct Callback<'a> {
    pub protocol: &'static str,
    pub remote: SocketAddr,
    /// The id found in the request, verified under the key ring; `None` when there was none.
    pub id: Option<VerifiedId>,
    pub name: String,
    pub detail: String,
    pub raw: &'a [u8],
}

/// What `GET /v1/info` says about the callback side.
#[derive(Debug, Clone, Default)]
pub struct PublicInfo {
    pub zone: Option<String>,
    pub http_url: Option<String>,
    pub dns: bool,
}

pub struct Hub {
    pub shared: Arc<Shared>,
    pub info: PublicInfo,
    registry: RwLock<Arc<Registry>>,
    generation: AtomicI64,
    reader: Mutex<Store>,
    tx: mpsc::Sender<Command>,
    rrl: Mutex<Rrl>,
    sources: Mutex<SourceLimits>,
    auth_throttle: Mutex<AuthThrottle>,
    touched: Mutex<HashMap<i64, i64>>,
}

impl Hub {
    pub fn new(reader: Store, tx: mpsc::Sender<Command>, shared: Arc<Shared>, info: PublicInfo) -> Result<Hub> {
        let registry = reader.registry()?;
        let generation = reader.generation()?;
        let now = shared.clock.now_ms().max(0) as u64;
        Ok(Hub {
            shared,
            info,
            registry: RwLock::new(Arc::new(registry)),
            generation: AtomicI64::new(generation),
            reader: Mutex::new(reader),
            tx,
            rrl: Mutex::new(Rrl::new(now)),
            sources: Mutex::new(SourceLimits::default()),
            auth_throttle: Mutex::new(AuthThrottle::default()),
            touched: Mutex::new(HashMap::new()),
        })
    }

    pub fn now_ms(&self) -> i64 {
        self.shared.clock.now_ms()
    }

    pub fn limits(&self) -> &Limits {
        &self.shared.limits
    }

    pub fn registry(&self) -> Arc<Registry> {
        self.registry.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Re-reads the projects when the console changed anything. Returns whether it did. Blocking (a small query).
    pub fn refresh(&self) -> Result<bool> {
        let store = self.reader.lock().unwrap_or_else(|e| e.into_inner());
        let g = store.generation()?;
        if g == self.generation.load(Ordering::Relaxed) {
            return Ok(false);
        }
        let reg = store.registry()?;
        *self.registry.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(reg);
        self.generation.store(g, Ordering::Relaxed);
        Ok(true)
    }

    /// Runs `f` against the read connection on a blocking thread.
    pub async fn read<T: Send + 'static>(self: &Arc<Self>, f: impl FnOnce(&Store) -> T + Send + 'static) -> T {
        let hub = self.clone();
        tokio::task::spawn_blocking(move || f(&hub.reader.lock().unwrap_or_else(|e| e.into_inner())))
            .await
            .expect("a blocking read task ended")
    }

    /// The first of `labels` that verifies as an id under the current key ring.
    pub fn find_id<'a>(&self, labels: impl IntoIterator<Item = &'a str>) -> Option<VerifiedId> {
        let reg = self.registry();
        find_in_labels(labels.into_iter().take(64), &reg.keys, self.now_ms(), self.shared.limits.window).map(|(_, v)| v)
    }

    /// Whether a DNS answer may be sent to `ip` (response rate limiting).
    pub fn rrl_allow(&self, ip: IpAddr) -> bool {
        let now = self.now_ms().max(0) as u64;
        self.rrl.lock().unwrap_or_else(|e| e.into_inner()).allow(ip, now)
    }

    /// A callback arrives. Never blocks and never allocates without bound.
    pub fn callback(&self, cb: Callback<'_>) -> Outcome {
        let c = &self.shared.counters;
        let Some(id) = cb.id else {
            c.add(&c.invalid);
            return Outcome::Invalid;
        };
        let reg = self.registry();
        let Some(project) = reg.projects.get(&id.kid) else {
            c.add(&c.invalid);
            return Outcome::Invalid;
        };
        if project.suspended {
            c.add(&c.dropped_suspended);
            return Outcome::Suspended;
        }
        let now = self.now_ms();
        let allowed = self.sources.lock().unwrap_or_else(|e| e.into_inner()).allow(
            id.kid,
            cb.remote.ip(),
            now,
            self.shared.limits.per_source_per_min,
        );
        if !allowed {
            c.add(&c.dropped_source_limit);
            self.shared.note_dropped(id.kid);
            return Outcome::SourceLimited;
        }
        let max = self.shared.limits.max_interaction_bytes;
        let stored = Stored {
            kid: id.kid,
            id: id.id,
            protocol: cb.protocol,
            remote: cb.remote,
            name: cb.name,
            detail: cb.detail,
            raw: cb.raw[..cb.raw.len().min(max)].to_vec(),
            when_ms: now,
        };
        match self.tx.try_send(Command::Store(Box::new(stored))) {
            Ok(()) => Outcome::Queued,
            Err(_) => {
                c.add(&c.dropped_queue_full);
                self.shared.note_dropped(id.kid);
                Outcome::QueueFull
            }
        }
    }

    /// Counts one failed API authentication from `ip`; true when that source is over its limit.
    pub fn auth_failed(&self, ip: IpAddr) -> bool {
        let c = &self.shared.counters;
        c.add(&c.api_auth_failures);
        let lim = self.shared.limits.auth_failures_per_min;
        self.auth_throttle.lock().unwrap_or_else(|e| e.into_inner()).failed(ip, self.now_ms(), lim)
    }

    /// Notes that a token was used (at most one write a minute per token).
    pub fn token_used(&self, token: i64) {
        let now = self.now_ms();
        let mut t = self.touched.lock().unwrap_or_else(|e| e.into_inner());
        if t.len() > 4_096 {
            t.retain(|_, at| now - *at < 60_000);
        }
        if t.get(&token).is_some_and(|at| now - *at < 60_000) {
            return;
        }
        if self.tx.try_send(Command::Touch { token }).is_ok() {
            t.insert(token, now);
        }
    }

    /// An authenticated request: the project and the token.
    pub async fn authenticate(self: &Arc<Self>, token: Option<String>) -> Option<Auth> {
        let now = self.now_ms();
        self.read(move |s| s.authenticate(token.as_deref(), now)).await
    }

    pub fn commands(&self) -> &mpsc::Sender<Command> {
        &self.tx
    }

    /// Entries in the per-source table (bounded; for tests).
    pub fn tracked_sources(&self) -> usize {
        self.sources.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn tracked_rrl(&self) -> usize {
        self.rrl.lock().unwrap_or_else(|e| e.into_inner()).tracked()
    }

    pub fn tracked_auth_failures(&self) -> usize {
        self.auth_throttle.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}
