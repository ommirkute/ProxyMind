//! Load run of shared work (ADR-0025 step 5): the 1.1 recorder targets with comments and presence running.
//!
//! Ignored by default (it takes a minute). Run it by hand; a release build gives real numbers:
//!
//! ```text
//! PM_LOAD_SECS=20 cargo test --release -p pm-service --test shared_load -- --ignored --nocapture
//! ```
//!
//! `PM_LOAD_EXCHANGES` (default 20 000) sizes the project, `PM_LOAD_SECS` (default 10) is the length of each phase,
//! `PM_LOAD_RECORD_RATE` (default 2000) is the recorder's pace, `PM_LOAD_COMMENTS_PER_MIN` (default 200) the comment rate.
//!
//! Two phases of the paced recorder of `scale.rs` (a real `Recorder::spawn_shared` on the `Service`'s write connection):
//! the first alone, the second with
//! * 200 comments a minute (owners and testers, audited, published, spread over 50 exchanges so no target fills up) and a
//!   viewer who reads the threads and the counts four times a second;
//! * 20 presence streams (five testers with four tabs each): every tab asks for a view change twice a second (the hub
//!   accepts what its limits allow and refuses the rest), wakes every two seconds like the event stream does, and reads
//!   the bus the way `GET /events` does (`event_for` for each published event).
//!
//! The last line is `SHARED_LOAD {json}`. The 1.1 targets are unchanged when the loaded phase keeps `record_per_s` at the
//! pace and `enqueue_wait_ms_max` under 50 ms (the test asserts both).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use futures_util::FutureExt;
use parking_lot::RwLock;
use pm_service::access::{Principal, Role};
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::{NewExchange, Store};
use pm_service::{
    CommentCountsQuery, CommentsQuery, Delivery, Member, MemberDirectory, NewCommentRequest, PresenceObject,
    PresenceUpdate, Service,
};

const ROE: &str = "version: 1\nscope:\n  include: [\"https://shop.test/\"]\n";
const TESTERS: [&str; 5] = ["tess", "tom", "tina", "tara", "tia"];

struct Directory(RwLock<Vec<Member>>);

impl MemberDirectory for Directory {
    fn members(&self, _project: &str) -> Vec<Member> {
        self.0.read().clone()
    }
}

fn env_usize(name: &str, default: usize) -> usize {
    std::env::var(name).ok().and_then(|v| v.parse().ok()).unwrap_or(default)
}

fn actor(id: &str) -> Actor {
    Actor::parse(id).unwrap()
}

fn exchange(i: usize) -> NewExchange {
    let path = format!("/api/orders/{i}");
    NewExchange {
        ts_ms: 1_700_000_000_000 + i as i64,
        duration_ms: Some((i % 900) as i64),
        source: "proxy".into(),
        actor_id: "human:local".into(),
        scheme: "https".into(),
        host: "shop.test".into(),
        port: 443,
        method: "GET".into(),
        path: path.clone(),
        status: Some(200),
        request: format!("GET {path} HTTP/1.1\r\nHost: shop.test\r\n\r\n").into_bytes(),
        response: Some(
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: 40\r\n\r\n{{\"id\":{i},\"email\":\"user{}@shop.test\"}}",
                i % 97
            )
            .into_bytes(),
        ),
        ..Default::default()
    }
}

fn register(svc: &Service, id: &str, role: Role, user: &str) {
    let mut p = Principal::new(actor(id), role);
    p.account_role = Some(role);
    p.user_id = Some(user.into());
    p.project = Some(svc.project_id().unwrap());
    svc.register_principal(&p);
}

fn pct(v: &[f64]) -> (f64, f64) {
    let mut s = v.to_vec();
    s.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let max = s.last().copied().unwrap_or(0.0);
    let p99 = s.get((s.len() * 99 / 100).min(s.len().saturating_sub(1))).copied().unwrap_or(0.0);
    (max, p99)
}

fn round1(x: f64) -> f64 {
    (x * 10.0).round() / 10.0
}

/// What one paced recording phase measured.
struct Recorded {
    records: u64,
    per_s: f64,
    enqueue_max: f64,
    enqueue_p99: f64,
    commit_max: f64,
    commit_p99: f64,
}

/// Records at `rate` a second for `window`, as `scale.rs` does, and measures the enqueue wait and enqueue-to-commit time.
fn paced(recorder: &pm_service::pm_proxy::Recorder, next_i: &mut usize, rate: usize, window: Duration) -> Recorded {
    let base = recorder.written_records();
    let enq = parking_lot::Mutex::new(Vec::<Instant>::new());
    let committed_at = parking_lot::Mutex::new(Vec::<Instant>::new());
    let producing = AtomicBool::new(true);
    let (waits, count, elapsed) = std::thread::scope(|sc| {
        let observer = sc.spawn(|| {
            loop {
                let done = (recorder.written_records() - base) as usize;
                let now = Instant::now();
                let mut c = committed_at.lock();
                while c.len() < done {
                    c.push(now);
                }
                drop(c);
                if !producing.load(Ordering::Acquire) && done >= enq.lock().len() {
                    return;
                }
                std::thread::sleep(Duration::from_micros(200));
            }
        });
        let mut waits = Vec::<f64>::new();
        let start = Instant::now();
        let mut k = 0u64;
        while start.elapsed() < window {
            let due = start + Duration::from_secs_f64(k as f64 / rate.max(1) as f64);
            if let Some(wait) = due.checked_duration_since(Instant::now()) {
                std::thread::sleep(wait);
            }
            let t = Instant::now();
            enq.lock().push(t);
            recorder.record(exchange(*next_i));
            waits.push(t.elapsed().as_secs_f64() * 1000.0);
            *next_i += 1;
            k += 1;
        }
        let elapsed = start.elapsed().as_secs_f64();
        producing.store(false, Ordering::Release);
        observer.join().unwrap();
        (waits, k, elapsed)
    });
    let lat: Vec<f64> = enq
        .lock()
        .iter()
        .zip(committed_at.lock().iter())
        .map(|(e, c)| c.duration_since(*e).as_secs_f64() * 1000.0)
        .collect();
    let (enqueue_max, enqueue_p99) = pct(&waits);
    let (commit_max, commit_p99) = pct(&lat);
    Recorded { records: count, per_s: count as f64 / elapsed, enqueue_max, enqueue_p99, commit_max, commit_p99 }
}

#[derive(Default)]
struct Counters {
    comments: AtomicU64,
    comment_ms_max: AtomicU64,
    reads: AtomicU64,
    presence_ok: AtomicU64,
    presence_refused: AtomicU64,
    events_seen: AtomicU64,
    events_shown: AtomicU64,
}

#[test]
#[ignore]
fn recording_targets_hold_with_comments_and_presence_running() {
    let n = env_usize("PM_LOAD_EXCHANGES", 20_000);
    let secs = env_usize("PM_LOAD_SECS", 10) as u64;
    let rate = env_usize("PM_LOAD_RECORD_RATE", 2000);
    let per_min = env_usize("PM_LOAD_COMMENTS_PER_MIN", 200);
    let window = Duration::from_secs(secs);
    let dir = std::env::temp_dir().join(format!("pm-shared-load-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("load.pmproj");
    let mut s = Store::open(&path).unwrap();
    s.set_text_extractor(pm_service::searchable);
    for i in 0..n {
        s.insert_exchange(&exchange(i)).unwrap();
    }
    drop(s);
    let svc = Service::new(Store::open(&path).unwrap(), Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    svc.set_access_control(true);
    register(&svc, "human:alice", Role::Owner, "u_alice");
    register(&svc, "human:vic", Role::Viewer, "u_vic");
    let mut members = vec![
        Member { user_id: "u_alice".into(), handle: "alice".into(), role: Role::Owner },
        Member { user_id: "u_vic".into(), handle: "vic".into(), role: Role::Viewer },
    ];
    for t in TESTERS {
        register(&svc, &format!("human:{t}"), Role::Tester, &format!("u_{t}"));
        members.push(Member { user_id: format!("u_{t}"), handle: t.into(), role: Role::Tester });
    }
    svc.set_member_directory(Some(Arc::new(Directory(RwLock::new(members)))));

    let (recorder, rec_thread) = pm_service::pm_proxy::Recorder::spawn_shared(svc.store_handle());
    let mut next_i = n;
    let alone = paced(&recorder, &mut next_i, rate, window);

    let stop = AtomicBool::new(false);
    let c = Counters::default();
    let working: Vec<&str> = std::iter::once("alice").chain(TESTERS).collect();
    let interval = Duration::from_secs_f64(60.0 / per_min.max(1) as f64);
    let loaded = std::thread::scope(|sc| {
        // 200 comments a minute: one every 300 ms, from the working roles in turn, on 50 exchanges in turn.
        sc.spawn(|| {
            let start = Instant::now();
            let mut k = 0usize;
            while !stop.load(Ordering::Relaxed) {
                let due = start + interval * k as u32;
                if let Some(w) = due.checked_duration_since(Instant::now()) {
                    std::thread::sleep(w);
                }
                let who = working[k % working.len()];
                let req = NewCommentRequest {
                    kind: "exchange".into(),
                    id: Some(1 + (k % 50) as i64),
                    body: format!("load comment {k}: is this the same session as the one on {}?", k % 7),
                    audience: if k.is_multiple_of(5) { Some("all".into()) } else { None },
                    ..Default::default()
                };
                let t = Instant::now();
                svc.comment_add(&actor(&format!("human:{who}")), &req).unwrap();
                c.comment_ms_max.fetch_max(t.elapsed().as_millis() as u64, Ordering::Relaxed);
                c.comments.fetch_add(1, Ordering::Relaxed);
                k += 1;
            }
        });
        // A viewer reading threads and counts four times a second.
        sc.spawn(|| {
            let vic = actor("human:vic");
            let mut k = 0i64;
            while !stop.load(Ordering::Relaxed) {
                svc.comment_list(
                    &vic,
                    &CommentsQuery { kind: "exchange".into(), id: Some(1 + k % 50), ..Default::default() },
                )
                .unwrap();
                let ids = (1..=50).map(|i| i.to_string()).collect::<Vec<_>>().join(",");
                svc.comment_counts(&vic, &CommentCountsQuery { kind: "exchange".into(), ids }).unwrap();
                c.reads.fetch_add(2, Ordering::Relaxed);
                k += 1;
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        // 20 presence streams: five testers, four tabs each.
        for t in TESTERS {
            for tab in 0..4usize {
                let (svc, c, stop) = (&svc, &c, &stop);
                sc.spawn(move || {
                    let me = actor(&format!("human:{t}"));
                    let guard = svc.presence_open(&me).unwrap().expect("an entry");
                    let mut sub = svc.subscribe();
                    let (mut last_wake, mut last_put, mut k) = (Instant::now(), Instant::now(), 0i64);
                    while !stop.load(Ordering::Relaxed) {
                        // The stream's read of the bus, as `GET /events` does it.
                        while let Some(Some(d)) = sub.recv().now_or_never() {
                            if let Delivery::Event(p) = d {
                                c.events_seen.fetch_add(1, Ordering::Relaxed);
                                if svc.event_for(&me, &p).is_some() {
                                    c.events_shown.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        if last_wake.elapsed() >= Duration::from_secs(2) {
                            assert!(svc.presence_tick(&me, guard.id()));
                            last_wake = Instant::now();
                        }
                        // A view change asked for twice a second: the hub takes what its limits allow.
                        if last_put.elapsed() >= Duration::from_millis(500) {
                            let page = ["history", "findings", "issues", "replay"][(k as usize + tab) % 4];
                            let upd = PresenceUpdate {
                                presence_id: guard.id().to_string(),
                                page: Some(page.into()),
                                object: Some(PresenceObject { kind: "exchange".into(), id: 1 + k % 50 }),
                            };
                            match svc.presence_set(&me, &upd) {
                                Ok(()) => c.presence_ok.fetch_add(1, Ordering::Relaxed),
                                Err(_) => c.presence_refused.fetch_add(1, Ordering::Relaxed),
                            };
                            last_put = Instant::now();
                            k += 1;
                        }
                        std::thread::sleep(Duration::from_millis(10));
                    }
                });
            }
        }
        std::thread::sleep(Duration::from_millis(300));
        let loaded = paced(&recorder, &mut next_i, rate, window);
        stop.store(true, Ordering::Relaxed);
        loaded
    });
    drop(recorder);
    rec_thread.join().unwrap();
    let comments = c.comments.load(Ordering::Relaxed);
    let summary = serde_json::json!({
        "exchanges": n,
        "seconds_per_phase": secs,
        "record_rate": rate,
        "alone": {
            "record_per_s": alone.per_s.round(), "records": alone.records,
            "enqueue_wait_ms_max": round1(alone.enqueue_max), "enqueue_wait_ms_p99": round1(alone.enqueue_p99),
            "commit_ms_max": round1(alone.commit_max), "commit_ms_p99": round1(alone.commit_p99),
        },
        "with_shared_work": {
            "record_per_s": loaded.per_s.round(), "records": loaded.records,
            "enqueue_wait_ms_max": round1(loaded.enqueue_max), "enqueue_wait_ms_p99": round1(loaded.enqueue_p99),
            "commit_ms_max": round1(loaded.commit_max), "commit_ms_p99": round1(loaded.commit_p99),
        },
        "comments_added": comments,
        "comments_per_min": (comments as f64 * 60.0 / (secs as f64 + 0.3)).round(),
        "comment_add_ms_max": c.comment_ms_max.load(Ordering::Relaxed),
        "viewer_reads": c.reads.load(Ordering::Relaxed),
        "presence_streams": TESTERS.len() * 4,
        "presence_updates_accepted": c.presence_ok.load(Ordering::Relaxed),
        "presence_updates_refused_by_limits": c.presence_refused.load(Ordering::Relaxed),
        "events_read_by_streams": c.events_seen.load(Ordering::Relaxed),
        "events_shown_after_filtering": c.events_shown.load(Ordering::Relaxed),
        "presence_entries_left": svc.presence_entries(),
    });
    println!("SHARED_LOAD {summary}");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(loaded.per_s >= rate as f64 * 0.95, "recording fell behind its pace: {:.0}/s", loaded.per_s);
    assert!(loaded.enqueue_max < 50.0, "the proxy waited {:.1} ms to hand an exchange over", loaded.enqueue_max);
}
