//! Callbacks over DNS (UDP and TCP) and HTTP are stored and polled; what is not a callback is counted and not stored;
//! cursors, acknowledgements and retention; the API and the callback ports stay apart.

mod common;

use common::*;
use serde_json::Value;

fn field<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap_or_else(|| panic!("no {k} in {v}"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn callbacks_on_every_transport_are_stored_and_polled() {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);

    // DNS over UDP, with data after the id (DNS exfiltration), then over TCP.
    let udp = dns_udp(env.dns(), &format!("stolen.{id}.{ZONE}"), TYPE_A).await.expect("an answer");
    assert_eq!(udp.rcode, 0);
    assert_eq!(udp.records[0].value, "127.0.0.1");
    let tcp = dns_tcp(env.dns(), &format!("{id}.{ZONE}"), TYPE_A).await.expect("an answer");
    assert_eq!(tcp.rcode, 0);
    // HTTP: the id as the first path segment, and as a Host label; the answer is the same either way.
    let req = format!("GET /{id}/blind?x=1 HTTP/1.1\r\nHost: target.example\r\nX-Probe: 1\r\n\r\n");
    let h1 = http_raw(env.http(), &req).await;
    let h2 = http_get(env.http(), "/", &format!("{id}.{ZONE}:8080")).await;
    assert_eq!((h1.status, h1.body.as_str()), (200, "ok"));
    assert_eq!(h1.raw, h2.raw, "the same answer whatever the path or Host");
    env.drain().await;

    let rows = env.list(&a).await;
    assert_eq!(rows.len(), 4, "{rows:#?}");
    let seqs: Vec<i64> = rows.iter().map(|r| r["seq"].as_i64().unwrap()).collect();
    assert_eq!(seqs, [1, 2, 3, 4]);
    let protocols: Vec<&str> = rows.iter().map(|r| field(r, "protocol")).collect();
    assert_eq!(protocols, ["dns", "dns-tcp", "http", "http"]);
    assert_eq!(field(&rows[0], "id"), id);
    assert_eq!(field(&rows[0], "name"), format!("stolen.{id}.{ZONE}"), "labels around the id are kept");
    assert_eq!(field(&rows[0], "detail"), "A");
    assert!(field(&rows[0], "remote").starts_with("127.0.0.1:"));
    assert_eq!(field(&rows[2], "text"), req, "the request bytes as received");
    assert_eq!(field(&rows[2], "name"), format!("/{id}/blind?x=1"));
    assert_eq!(field(&rows[2], "detail"), "GET");
    assert!(field(&rows[3], "text").contains(&format!("Host: {id}.{ZONE}:8080")));
    assert!(rows.iter().all(|r| r["count"] == 1));

    let info = env.get(&a, "/v1/info").await.json();
    assert_eq!(info["project"], "acme");
    assert_eq!(info["api"], 1);
    assert_eq!(info["zone"], ZONE);
    assert_eq!(info["latest"], 4);
    assert!(info.get("https_url").is_none(), "no certificate, no https_url");
    assert_eq!(info["http_url"], format!("http://{}", env.http()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn identical_repeats_from_one_source_fold_into_a_count() {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);
    for _ in 0..3 {
        dns_udp(env.dns(), &format!("{id}.{ZONE}"), TYPE_A).await.expect("an answer");
    }
    env.drain().await;
    let rows = env.list(&a).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["count"], 3);
    assert!(rows[0]["last_ms"].as_i64() >= rows[0]["time_ms"].as_i64());
    assert_eq!(env.server.counters().folded, 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_not_a_callback_is_counted_and_not_stored() {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);

    // A flipped character, a junk label, an id under another key, no id at all.
    let mut flipped = id.clone().into_bytes();
    flipped[5] = if flipped[5] == b'a' { b'b' } else { b'a' };
    let flipped = String::from_utf8(flipped).unwrap();
    let foreign = pm_oast::ids::generate(&pm_oast::ids::IdKey::from_bytes(&[9; 32]), a.kid, env.now()).unwrap();
    for name in [&flipped, &foreign, "junk", "www"] {
        let r = dns_udp(env.dns(), &format!("{name}.{ZONE}"), TYPE_A).await.expect("the zone still answers");
        assert_eq!(r.rcode, 0);
    }
    assert_eq!(http_get(env.http(), &format!("/{flipped}"), "x").await.status, 200, "same answer for junk");
    assert_eq!(http_get(env.http(), "/", "scanner.example").await.status, 200);
    // Not callbacks at all: the apex, other types, and a name outside the zone.
    assert_eq!(dns_udp(env.dns(), ZONE, 2).await.unwrap().records[0].kind, "NS");
    assert_eq!(dns_udp(env.dns(), &format!("{id}.other.test"), TYPE_A).await.unwrap().rcode, 5, "REFUSED outside");
    env.drain().await;

    assert!(env.list(&a).await.is_empty(), "nothing stored");
    let c = env.server.counters();
    assert_eq!(c.invalid, 6, "four DNS names and two HTTP requests: {c:?}");
    assert_eq!(c.stored, 0);
    assert_eq!(env.get(&a, "/v1/info").await.json()["latest"], 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_name_that_carries_the_id_in_a_later_label_is_found() {
    // Resolvers that minimise the query name send the full name last; the id may be in any label.
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);
    dns_udp(env.dns(), &format!("a.b.{id}.c.{ZONE}"), TYPE_TXT).await.expect("an answer");
    env.drain().await;
    let rows = env.list(&a).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(field(&rows[0], "detail"), "TXT");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cursors_are_monotonic_and_pages_chain() {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);
    for i in 0..5 {
        http_get(env.http(), &format!("/{id}/{i}"), "t").await;
    }
    env.drain().await;

    let mut since = 0;
    let mut seen = Vec::new();
    loop {
        let r = env.get(&a, &format!("/v1/interactions?since={since}&limit=2")).await;
        assert_eq!(r.status, 200);
        let j = r.json();
        let page = j["interactions"].as_array().unwrap();
        if page.is_empty() {
            assert_eq!(j["next"], since, "an empty page keeps the cursor");
            break;
        }
        for row in page {
            let s = row["seq"].as_i64().unwrap();
            assert!(s > since, "strictly increasing");
            seen.push(s);
        }
        let next = j["next"].as_i64().unwrap();
        assert!(next > since);
        since = next;
    }
    assert_eq!(seen, [1, 2, 3, 4, 5]);
    // A cursor this project never handed out is a 404.
    assert_eq!(env.get(&a, "/v1/interactions?since=6").await.status, 404);
    assert_eq!(env.get(&a, "/v1/interactions?since=abc").await.status, 400);
    assert_eq!(env.get(&a, "/v1/interactions?since=-1").await.status, 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_long_poll_returns_as_soon_as_a_callback_arrives() {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);
    let (api_addr, token) = (env.api(), a.token.clone());
    let poll =
        tokio::spawn(async move { api_token(api_addr, "GET", "/v1/interactions?since=0&wait=20", &token, None).await });
    // Make sure the poll is waiting (it has been accepted and has nothing to return) before the callback comes.
    eventually("the long poll is in", || async { env.server.counters().api_requests >= 1 }).await;
    http_get(env.http(), &format!("/{id}/late"), "t").await;
    let r = tokio::time::timeout(std::time::Duration::from_secs(15), poll).await.expect("it returned in time").unwrap();
    assert_eq!(r.status, 200);
    let j = r.json();
    assert_eq!(j["interactions"].as_array().unwrap().len(), 1);
    assert_eq!(j["interactions"][0]["seq"], 1);

    // Nothing new: a short wait comes back empty with the same cursor.
    let r = env.get(&a, "/v1/interactions?since=1&wait=1").await;
    assert_eq!(r.json()["interactions"].as_array().unwrap().len(), 0);
    assert_eq!(r.json()["next"], 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acknowledged_data_is_purged_after_the_ack_window() {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);
    for i in 0..2 {
        http_get(env.http(), &format!("/{id}/{i}"), "t").await;
    }
    env.drain().await;

    let ack = |through: i64| {
        let (addr, token) = (env.api(), a.token.clone());
        async move { api_token(addr, "POST", "/v1/ack", &token, Some(&format!("{{\"through\":{through}}}"))).await }
    };
    assert_eq!(ack(99).await.status, 404, "not a cursor of this project");
    let r = ack(1).await;
    assert_eq!((r.status, r.json()["acked"].as_i64()), (200, Some(1)));
    assert_eq!(api_token(env.api(), "POST", "/v1/ack", &a.token, Some("{\"through\":\"x\"}")).await.status, 400);
    assert_eq!(api_token(env.api(), "POST", "/v1/ack", &a.token, Some("{\"through\":-1}")).await.status, 400);
    assert_eq!(api_token(env.api(), "POST", "/v1/ack", &a.token, None).await.status, 400);

    // Within the window nothing goes; the acked row is still listed.
    env.clock.advance(23 * 3_600_000);
    assert_eq!(env.server.purge_now().await.unwrap(), 0);
    let rows = env.list(&a).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["acked"], true);
    assert_eq!(rows[1]["acked"], false);
    // After 24 hours the acked one goes and the other stays.
    env.clock.advance(2 * 3_600_000);
    assert_eq!(env.server.purge_now().await.unwrap(), 1);
    let rows = env.list(&a).await;
    assert_eq!(rows.iter().map(|r| r["seq"].as_i64().unwrap()).collect::<Vec<_>>(), [2]);
    // The cursor does not go back: the next interaction is seq 3, not 2.
    http_get(env.http(), &format!("/{id}/again"), "t").await;
    env.drain().await;
    assert_eq!(env.list(&a).await.last().unwrap()["seq"], 3);
    // And retention removes the rest after 14 days.
    env.clock.advance(15 * 86_400_000);
    assert_eq!(env.server.purge_now().await.unwrap(), 2);
    assert!(env.list(&a).await.is_empty());
    assert_eq!(env.get(&a, "/v1/info").await.json()["latest"], 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_keeps_the_head_and_the_first_16_kib_of_the_body_as_received() {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);
    let body = "B".repeat(100_000);
    let head = format!("POST /{id} HTTP/1.1\r\nHost: t\r\nContent-Length: {}\r\n\r\n", body.len());
    let r = http_raw(env.http(), &format!("{head}{body}")).await;
    assert_eq!(r.status, 200);
    env.drain().await;
    let rows = env.list(&a).await;
    let text = field(&rows[0], "text");
    assert!(text.starts_with(&head), "the head is kept exactly");
    assert_eq!(text.len(), head.len() + 16 * 1024, "head plus 16 KiB of body");
    assert!(text.len() <= 64 * 1024);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_is_not_reachable_from_the_callback_port_and_the_other_way() {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let id = env.id(&a);
    // On the callback port an API path is just a callback: the fixed answer, no JSON, whatever the token.
    for path in ["/v1/interactions", "/v1/info", "/healthz", "/v1/ack"] {
        let req =
            format!("GET {path} HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n", a.token);
        let r = http_raw(env.http(), &req).await;
        assert_eq!((r.status, r.body.as_str()), (200, "ok"), "{path}");
        assert!(!r.head.to_ascii_lowercase().contains("application/json"));
    }
    env.drain().await;
    assert_eq!(env.server.counters().invalid, 4, "counted as callbacks without an id");
    assert!(env.list(&a).await.is_empty());
    // A callback sent to the API port stores nothing.
    let r = http_get(env.api(), &format!("/{id}/x"), &format!("{id}.{ZONE}")).await;
    assert_eq!(r.status, 404);
    env.drain().await;
    assert!(env.list(&a).await.is_empty());
    assert_eq!(env.server.counters().stored, 0);
    // The health route answers on the API port only.
    let r = http_get(env.api(), "/healthz", "x").await;
    assert_eq!(r.status, 200);
    assert!(r.body.starts_with("ok "));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_api_refuses_a_non_loopback_bind() {
    let dir = Dir::new();
    let mut cfg = pm_oastd::Config::new(dir.path());
    cfg.api = "0.0.0.0:0".parse().unwrap();
    let err = pm_oastd::Server::start(cfg).await.err().expect("refused");
    assert!(err.to_string().contains("loopback"), "{err}");
}
