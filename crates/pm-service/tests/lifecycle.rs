//! ADR-0023 step 0: a closeable `Service`. Open, use and close one project many times; on Linux the thread count, the
//! open file descriptors and the resident memory come back to where they started, the indexer and recorder threads
//! are gone after every close, and nothing still holds the `Arc<Service>`.
//!
//! This file holds a single test on purpose: it counts the threads and descriptors of the whole process, so nothing
//! else may run beside it (each file in `tests/` is its own process).
//!
//! Cycles: 500 (the ADR's number) with the process counters checked; a debug build takes about 20 s here. Set
//! `PM_LIFECYCLE_CYCLES` to run fewer while iterating. Measured over 500 cycles: own threads 2 -> 2, descriptors
//! 11 -> 11, resident memory +0.5 to +2.3 MiB (run to run), against a bound of 8 MiB.
//!
//! Threads: the runtime's blocking pool starts a thread on demand and drops it after ten idle seconds, so the total may
//! differ by a few from run to run; every thread that is not one of the runtime's is counted exactly (`threads()` skips
//! `tokio-rt-worker`), and the indexer and recorder threads must be gone after every single close.
//!
//! RSS is noisy (the allocator keeps pages, the first cycles warm caches), so it is compared after a warm-up and only
//! the growth is bounded, generously: a per-cycle leak of 16 KB or more (a kept `Sender`, a connection, a map that only grows)
//! would add up past the bound over 500 cycles, while allocator noise stays well under it.

use std::sync::Arc;
use std::time::Duration;

use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::{NewExchange, Store};
use pm_service::{BackgroundOptions, ProxyOptions, SearchRequest, Service};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const ROE: &str = "version: 1\nscope:\n  include: [\"http://127.0.0.1/\", \"https://shop.test/\"]\n";
const WARMUP: usize = 10;
/// Resident memory may grow this much over the measured cycles (after warm-up).
const RSS_BOUND_KB: i64 = 8 * 1024;

fn cycles() -> usize {
    std::env::var("PM_LIFECYCLE_CYCLES").ok().and_then(|v| v.parse().ok()).unwrap_or(500)
}

/// Threads of this process whose name starts with `prefix` (Linux; 0 elsewhere).
fn threads_named(prefix: &str) -> usize {
    #[cfg(target_os = "linux")]
    {
        let Ok(dir) = std::fs::read_dir("/proc/self/task") else { return 0 };
        dir.filter_map(Result::ok)
            .filter(|t| std::fs::read_to_string(t.path().join("comm")).is_ok_and(|n| n.trim().starts_with(prefix)))
            .count()
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = prefix;
        0
    }
}

#[cfg(target_os = "linux")]
mod proc {
    /// Threads that are not the async runtime's (its workers and blocking-pool threads share one name).
    pub fn threads() -> usize {
        let Ok(dir) = std::fs::read_dir("/proc/self/task") else { return 0 };
        dir.filter_map(Result::ok)
            .filter(|t| {
                !std::fs::read_to_string(t.path().join("comm")).is_ok_and(|n| n.trim().starts_with("tokio-rt-worker"))
            })
            .count()
    }
    /// All threads.
    pub fn all_threads() -> usize {
        std::fs::read_dir("/proc/self/task").map_or(0, Iterator::count)
    }
    pub fn fds() -> usize {
        std::fs::read_dir("/proc/self/fd").map_or(0, Iterator::count)
    }
    /// Resident set size in KiB.
    pub fn rss_kb() -> i64 {
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        status
            .lines()
            .find_map(|l| l.strip_prefix("VmRSS:"))
            .and_then(|v| v.trim().trim_end_matches("kB").trim().parse().ok())
            .unwrap_or(0)
    }
}

async fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut t, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut b = [0u8; 2048];
                let _ = t.read(&mut b).await;
                let _ = t.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            });
        }
    });
    port
}

/// One request through the proxy (recorded by the project's recorder).
async fn get_through(proxy: std::net::SocketAddr, port: u16, path: &str) {
    let mut c = TcpStream::connect(proxy).await.unwrap();
    let req = format!("GET http://127.0.0.1:{port}{path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    c.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_string(&mut out)).await;
    assert!(out.contains("200 OK"), "{out}");
}

fn exchange(i: usize) -> NewExchange {
    NewExchange {
        ts_ms: i as i64,
        duration_ms: Some(1),
        source: "proxy".into(),
        actor_id: "human:local".into(),
        scheme: "https".into(),
        host: "shop.test".into(),
        port: 443,
        method: "GET".into(),
        path: format!("/item/{i}"),
        status: Some(200),
        request: format!("GET /item/{i} HTTP/1.1\r\nHost: shop.test\r\nCookie: session=abcdef0123456789\r\n\r\n")
            .into_bytes(),
        response: Some(b"HTTP/1.1 200 OK\r\n\r\nhello needle".to_vec()),
        ..Default::default()
    }
}

/// One whole life of the project: open, start the background work (with the proxy), use it, shut it down, drop it.
/// Returns how many exchanges the file holds at the end.
async fn one_life(project: &std::path::Path, ca_home: &std::path::Path, upstream: u16, n: usize) -> i64 {
    let store = Store::open(project).unwrap();
    let svc = Arc::new(Service::new(store, Policy::new(Roe::parse(ROE).unwrap())).unwrap());
    let weak = Arc::downgrade(&svc);
    let rt = svc
        .start_background(BackgroundOptions {
            proxy: Some(ProxyOptions {
                listen: "127.0.0.1:0".parse().unwrap(),
                ca_home: ca_home.to_path_buf(),
                http2: false,
                required: true,
                open_browser_as: None,
                client_filter: Default::default(),
            }),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(!rt.running_tasks().is_empty());
    // A thread's name is set by the thread itself once it runs, so give a just-spawned indexer a moment to show up
    // in `/proc` (only Linux names threads there; elsewhere the count is not available).
    #[cfg(target_os = "linux")]
    {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        while threads_named("text-indexer") == 0 && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(threads_named("text-indexer"), 1, "a file project has one indexer thread");
    }

    // Use it: rows through the shared write connection, a traffic row through the proxy and its recorder, a
    // search as an agent (a redactor and a pooled read connection), the audit log.
    let ids = svc.store_handle().write(|s| s.insert_exchanges(&[exchange(n), exchange(n + 1)])).unwrap();
    assert_eq!(ids.len(), 2);
    get_through(rt.proxy().unwrap().addr, upstream, &format!("/c/{n}")).await;
    let agent = Actor::parse("agent:life").unwrap();
    let found =
        svc.history_search_text(&agent, &SearchRequest { query: "needle".into(), ..Default::default() }).unwrap();
    assert!(!found.hits.is_empty());
    svc.audit_system("life", serde_json::json!({ "n": n })).unwrap();
    // The request's row is in the file, or goes in before the stop: `shutdown` writes the recorder's queue out.
    let report = svc.shutdown().await;
    assert!(!report.already_closed);
    assert!(report.recorder_flushed && !report.recorder_detached, "{report:?}");
    assert!(report.tasks_aborted.is_empty(), "{report:?}");
    // Closed: no indexer, no recorder thread, no read connection, and a second shutdown does nothing.
    assert_eq!(threads_named("text-indexer"), 0, "the indexer thread exits at shutdown");
    assert_eq!(threads_named("recorder"), 0, "the recorder's writer thread exits at shutdown");
    assert_eq!(svc.store_handle().open_readers(), 0);
    assert!(svc.shutdown().await.already_closed);
    let count = svc.counters().unwrap().exchanges;
    assert!(rt.running_tasks().is_empty(), "{:?}", rt.running_tasks());
    drop(rt);
    drop(svc);
    assert!(weak.upgrade().is_none(), "something still holds the Service after shutdown");
    count
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn open_use_and_close_one_project_many_times() {
    let dir = std::env::temp_dir().join(format!("pm-lifecycle-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let project = dir.join("p.pmproj");
    let upstream = backend().await;

    // Warm-up: the first lives create the file, the CA, the runtime's own lazily made things.
    let mut expected = 0;
    for i in 0..WARMUP {
        expected = one_life(&project, &dir, upstream, i).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    #[cfg(target_os = "linux")]
    let (threads0, all0, fds0, rss0) = (proc::threads(), proc::all_threads(), proc::fds(), proc::rss_kb());

    let n = cycles();
    let started = std::time::Instant::now();
    for i in 0..n {
        let count = one_life(&project, &dir, upstream, WARMUP + i).await;
        assert!(count > expected, "each life adds rows (it had {expected}, now {count})");
        expected = count;
    }
    let took = started.elapsed();
    tokio::time::sleep(Duration::from_millis(300)).await;

    #[cfg(target_os = "linux")]
    {
        let (threads1, all1, fds1, rss1) = (proc::threads(), proc::all_threads(), proc::fds(), proc::rss_kb());
        eprintln!(
            "lifecycle: {n} cycles in {took:.1?}; own threads {threads0} -> {threads1} (all {all0} -> {all1}), \
             fds {fds0} -> {fds1}, rss {rss0} KiB -> {rss1} KiB ({:+} KiB)",
            rss1 - rss0
        );
        assert!(threads1 <= threads0, "threads: {threads0} before, {threads1} after");
        assert!(all1 <= all0 + 3, "all threads (runtime pool included): {all0} before, {all1} after");
        assert!(fds1 <= fds0, "open file descriptors: {fds0} before, {fds1} after");
        assert!(rss1 - rss0 < RSS_BOUND_KB, "resident memory grew {} KiB over {n} cycles", rss1 - rss0);
    }
    #[cfg(not(target_os = "linux"))]
    eprintln!("lifecycle: {n} cycles in {took:.1?} (thread, descriptor and memory counts are read on Linux only)");
    let _ = std::fs::remove_dir_all(&dir);
}
