//! The hosted callback server (ADR-0024 step 1): DNS over UDP and TCP, an HTTP callback listener and an authenticated
//! API, over a store of its own (`oast.db`).
//!
//! It depends on `pm-oast` (the sans-I/O parsers, ids and limits), `pm-core` and nothing else of ProxyMind: never
//! `pm-service`, `pm-store` or a project file (`tests/source_scan.rs` keeps it so). Projects and tokens are managed on
//! the host by the console (`proxymind oast-host ...`, which calls [`store::Store`] directly); the network has no
//! admin API.
//!
//! * [`config`]: what a server is made of, and the enrollment string a client is given.
//! * [`limits`]: the caps (retention, per-project, per-source, queue, connections) and the counters.
//! * [`store`]: `oast.db`, append-only migrations, projects, tokens, interactions.
//! * [`hub`]: the state the listeners share: the key ring, the bounded queue to the one writer, the rate limits.
//! * [`listeners`]: DNS (UDP and TCP) and HTTP callbacks. They answer the same whatever the path or Host and never
//!   serve API routes.
//! * [`api`]: the API on a listener of its own, never on a callback port.
//! * [`server`]: starts everything; the writer is one thread that owns every database write.
//!
//! Rules to keep: the MAC of an id is verified before anything is queued or stored; every store call carries the
//! project taken from the token or the id's `kid`; callback bytes are stored as received (capped); a flood costs
//! counters, not memory or disk (bounded queue, bounded tables); time is read through [`Clock`] so tests can move it.

pub mod api;
pub mod config;
pub mod hub;
pub mod limits;
pub mod listeners;
pub mod server;
pub mod store;

use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};

pub use config::{Config, DnsConfig, Enrollment};
pub use hub::Hub;
pub use limits::{Counters, Limits};
pub use server::Server;
pub use store::Store;

/// The API version `GET /v1/info` reports.
pub const API_VERSION: u32 = 1;

/// The server's clock: the system's time plus an offset that tests can move (retention and windows are measured
/// with it, so a test never sleeps through 24 hours). A manual clock does not run by itself at all, so a test that
/// counts per minute cannot be split by a minute boundary.
#[derive(Debug, Clone, Default)]
pub struct Clock {
    skew_ms: Arc<AtomicI64>,
    frozen_at: Option<i64>,
}

impl Clock {
    pub fn system() -> Clock {
        Clock::default()
    }

    /// A clock that starts at `start_ms` and moves only with [`Clock::advance`]. For tests.
    #[doc(hidden)]
    pub fn manual(start_ms: i64) -> Clock {
        Clock { skew_ms: Arc::default(), frozen_at: Some(start_ms) }
    }

    pub fn now_ms(&self) -> i64 {
        self.frozen_at.unwrap_or_else(pm_core::now_ms) + self.skew_ms.load(Ordering::Relaxed)
    }

    /// Moves this clock (and its clones) forward. For tests.
    #[doc(hidden)]
    pub fn advance(&self, ms: i64) {
        self.skew_ms.fetch_add(ms, Ordering::Relaxed);
    }
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

pub(crate) fn hex_decode(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) || !s.is_ascii() {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()
}
