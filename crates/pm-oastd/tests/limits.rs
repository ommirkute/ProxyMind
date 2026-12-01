//! Caps, per-source limits, response rate limiting, queue-full drops and connection caps hold under a flood, and the
//! tables that track sources stay bounded. Time is the harness's clock; waits are polls of a condition.

mod common;

use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use common::*;
use pm_oastd::Limits;
use pm_oastd::hub::{Callback, Outcome};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;

async fn send_http(env: &Env, p: &Proj, n: usize) {
    let id = env.id(p);
    for i in 0..n {
        http_get(env.http(), &format!("/{id}/{i}"), "t").await;
    }
}

fn verified(env: &Env, p: &Proj) -> pm_oast::ids::VerifiedId {
    pm_oast::ids::verify(&env.id(p), &env.server.hub.registry().keys, env.now(), pm_oast::ids::Window::DEFAULT).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_stores_at_most_its_share_a_minute_and_the_client_is_told_what_was_lost() {
    let mut env = Env::start_with(Limits { per_source_per_min: 5, ..test_limits() }).await;
    let a = env.project("acme").await;
    send_http(&env, &a, 12).await;
    env.drain().await;
    assert_eq!(env.list(&a).await.len(), 5);
    let c = env.server.counters();
    assert_eq!((c.stored, c.dropped_source_limit), (5, 7));
    let info = env.get(&a, "/v1/info").await.json();
    assert_eq!(info["dropped"], 7, "the answer carries the number of lost callbacks");
    // The next minute the same source may store again.
    env.clock.advance(61_000);
    send_http(&env, &a, 1).await;
    env.drain().await;
    assert_eq!(env.list(&a).await.len(), 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_project_cap_and_the_per_id_cap_hold() {
    let mut env = Env::start_with(Limits { max_interactions: 4, max_per_id: 3, ..test_limits() }).await;
    let a = env.project("acme").await;
    let (id1, id2) = (env.id(&a), env.id(&a));
    for i in 0..6 {
        http_get(env.http(), &format!("/{id1}/{i}"), "t").await;
    }
    env.drain().await;
    assert_eq!(env.list(&a).await.len(), 3, "three distinct interactions per id");
    assert_eq!(env.server.counters().dropped_id_cap, 3);
    for i in 0..5 {
        http_get(env.http(), &format!("/{id2}/{i}"), "t").await;
    }
    env.drain().await;
    assert_eq!(env.list(&a).await.len(), 4, "four in all for the project");
    assert_eq!(env.server.counters().dropped_project_cap, 4);
    assert_eq!(env.get(&a, "/v1/info").await.json()["dropped"], 7);
    // A repeat of the first one is folded, not dropped, even at the cap.
    http_get(env.http(), &format!("/{id1}/0"), "t").await;
    env.drain().await;
    assert_eq!(env.list(&a).await[0]["count"], 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_full_database_keeps_only_counters_and_says_so() {
    let mut env = Env::start_with(Limits { max_db_bytes: 1, ..test_limits() }).await;
    let a = env.project("acme").await;
    send_http(&env, &a, 3).await;
    env.drain().await;
    assert!(env.list(&a).await.is_empty());
    assert_eq!(env.server.counters().dropped_storage_full, 3);
    let info = env.get(&a, "/v1/info").await.json();
    assert_eq!(info["storage_full"], true);
    assert_eq!(info["dropped"], 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_flood_against_a_stuck_writer_drops_and_counts_and_loses_nothing_queued() {
    // Hold the database's write lock from another connection: the writer takes one command and waits, the queue (4)
    // fills, and everything after that is dropped at the door and counted, with no growth.
    let mut env = Env::start_with(Limits { queue_capacity: 4, ..test_limits() }).await;
    let a = env.project("acme").await;
    let id = verified(&env, &a);
    let lock = rusqlite::Connection::open(env.dir.path().join("oast.db")).unwrap();
    lock.execute_batch("BEGIN IMMEDIATE").unwrap();
    const N: usize = 60;
    let (mut queued, mut full) = (0, 0);
    let remote = SocketAddr::from(([127, 0, 0, 1], 4000));
    for i in 0..N {
        let raw = format!("GET /{i} HTTP/1.1\r\n\r\n");
        let out = env.server.hub.callback(Callback {
            protocol: "http",
            remote,
            id: Some(id.clone()),
            name: format!("/{i}"),
            detail: "GET".into(),
            raw: raw.as_bytes(),
        });
        match out {
            Outcome::Queued => queued += 1,
            Outcome::QueueFull => full += 1,
            other => panic!("{other:?}"),
        }
    }
    assert!(queued <= 5, "the writer holds one and the queue four: {queued}");
    assert_eq!(queued + full, N);
    assert_eq!(env.server.counters().dropped_queue_full, full as u64);
    lock.execute_batch("ROLLBACK").unwrap();
    drop(lock);
    env.drain().await;
    assert_eq!(env.list(&a).await.len(), queued, "everything that was queued is stored");
    assert_eq!(env.get(&a, "/v1/info").await.json()["dropped"], full as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_tables_that_track_sources_stay_bounded_under_a_flood_of_distinct_sources() {
    let mut env = Env::start_with(Limits { queue_capacity: 1, ..test_limits() }).await;
    let a = env.project("acme").await;
    let id = verified(&env, &a);
    for i in 0..80_000u32 {
        let ip = IpAddr::from(i.to_be_bytes());
        env.server.hub.callback(Callback {
            protocol: "dns",
            remote: SocketAddr::new(ip, 5353),
            id: Some(id.clone()),
            name: "x".into(),
            detail: "A".into(),
            raw: b"x",
        });
        env.server.hub.rrl_allow(ip);
    }
    assert!(env.server.hub.tracked_sources() <= 65_536, "{}", env.server.hub.tracked_sources());
    assert!(env.server.hub.tracked_rrl() <= pm_oast::rrl::MAX_PREFIXES);
    assert_eq!(env.server.counters().dropped_source_limit, 80_000 - 65_536, "the table is full, the rest are refused");
    // The books balance: every callback was queued or counted as dropped for one reason.
    env.drain().await;
    let c = env.server.counters();
    let all =
        c.stored + c.folded + c.dropped_source_limit + c.dropped_queue_full + c.dropped_id_cap + c.dropped_project_cap;
    assert_eq!(all, 80_000, "{c:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn dns_answers_are_rate_limited_per_prefix() {
    let env = Env::start().await;
    let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let q = pm_tools::dns::query(1, ZONE, 2).unwrap();
    // Batches, each waited for, so a full socket buffer cannot lose queries and spoil the count.
    for batch in 1..=8u64 {
        for _ in 0..100 {
            sock.send_to(&q, env.dns()).await.unwrap();
        }
        eventually("the batch was read", || async { env.server.counters().dns_queries >= batch * 100 }).await;
    }
    let c = env.server.counters();
    assert_eq!(c.dns_queries, 800);
    assert!(c.dns_rrl_dropped > 0, "a prefix answers at most 200 a second: {c:?}");
    // Dropped queries get no answer: count what came back.
    let mut got = 0;
    let mut buf = [0u8; 2048];
    while tokio::time::timeout(Duration::from_millis(300), sock.recv_from(&mut buf)).await.is_ok() {
        got += 1;
    }
    assert!(got > 0 && got <= 800 - c.dns_rrl_dropped, "answers {got}, dropped {}", c.dns_rrl_dropped);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connections_above_the_per_source_cap_are_closed_at_once() {
    let env = Env::start_with(Limits { conns_per_source: 2, ..test_limits() }).await;
    // Two connections that say nothing hold the two places.
    let _c1 = TcpStream::connect(env.http()).await.unwrap();
    let _c2 = TcpStream::connect(env.http()).await.unwrap();
    // The accept loop may not have seen them yet: connect again until one is refused (closed with nothing sent).
    eventually("a third connection is refused", || async {
        let mut c3 = TcpStream::connect(env.http()).await.unwrap();
        let mut b = [0u8; 8];
        matches!(tokio::time::timeout(Duration::from_millis(200), c3.read(&mut b)).await, Ok(Ok(0)) | Ok(Err(_)))
    })
    .await;
    assert!(env.server.counters().conns_refused >= 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_source_that_keeps_failing_to_authenticate_is_throttled_but_a_valid_token_still_works() {
    let mut env = Env::start_with(Limits { auth_failures_per_min: 5, ..test_limits() }).await;
    let a = env.project("acme").await;
    let mut statuses = Vec::new();
    for _ in 0..8 {
        statuses.push(api_token(env.api(), "GET", "/v1/info", "pm3_oast_wrong", None).await.status);
    }
    assert_eq!(statuses, [401, 401, 401, 401, 401, 429, 429, 429]);
    assert_eq!(env.get(&a, "/v1/info").await.status, 200, "the valid token is not locked out");
    // The next minute the source starts again.
    env.clock.advance(61_000);
    assert_eq!(api_token(env.api(), "GET", "/v1/info", "pm3_oast_wrong", None).await.status, 401);
    assert!(env.server.hub.tracked_auth_failures() <= 4_096);
}
