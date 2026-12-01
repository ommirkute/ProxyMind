//! The isolation matrix (ADR-0024 F-47, "an isolation test matrix as a gate for each step"): two projects with canary
//! callbacks and a token each. A project's token never sees, moves or learns anything of the other's data; a cursor
//! of the other project is a 404; an unknown token and an unauthenticated caller get the same refusal on every route.
//! The expectations are written out below, so a change that loosens one fails here on purpose. Each later step
//! (SMTP, HTTPS, the client) extends the matrix with its own listener or route.

mod common;

use common::*;
use pm_oast::ids::{IdKey, generate};

const CANARY_A: &str = "canary-A-7f3e91";
const CANARY_B: &str = "canary-B-c04d52";

/// A has two interactions, B has five, so B's cursor values are beyond anything A has.
async fn setup() -> (Env, Proj, Proj) {
    let mut env = Env::start().await;
    let a = env.project("acme").await;
    let b = env.project("beta").await;
    let (ida, idb) = (env.id(&a), env.id(&b));
    for i in 0..2 {
        http_get(env.http(), &format!("/{ida}/{CANARY_A}-{i}"), "t").await;
    }
    dns_udp(env.dns(), &format!("{CANARY_A}.{ida}.{ZONE}"), TYPE_A).await.unwrap();
    for i in 0..4 {
        http_get(env.http(), &format!("/{idb}/{CANARY_B}-{i}"), "t").await;
    }
    dns_tcp(env.dns(), &format!("{CANARY_B}.{idb}.{ZONE}"), TYPE_A).await.unwrap();
    env.drain().await;
    (env, a, b)
}

fn seqs(r: &Resp) -> Vec<i64> {
    r.json()["interactions"].as_array().unwrap().iter().map(|x| x["seq"].as_i64().unwrap()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_lists_only_its_own_projects_interactions() {
    let (env, a, b) = setup().await;
    for (me, other_canary, my_canary, mine) in [(&a, CANARY_B, CANARY_A, 3usize), (&b, CANARY_A, CANARY_B, 5)] {
        for path in
            ["/v1/interactions?since=0", "/v1/interactions?since=0&limit=500", "/v1/interactions?since=0&wait=1"]
        {
            let r = env.get(me, path).await;
            assert_eq!(r.status, 200, "{path}");
            assert!(r.body.contains(my_canary));
            assert!(!r.body.contains(other_canary), "{} sees the other project's canary via {path}", me.name);
            assert_eq!(seqs(&r).len(), mine);
        }
        let info = env.get(me, "/v1/info").await;
        assert_eq!(info.status, 200);
        assert!(!info.body.contains(other_canary));
        assert_eq!(info.json()["project"], me.name.as_str());
        assert_eq!(info.json()["latest"], mine);
    }
    // Both start at seq 1: the numbers are per project.
    assert_eq!(seqs(&env.get(&a, "/v1/interactions?since=0").await), [1, 2, 3]);
    assert_eq!(seqs(&env.get(&b, "/v1/interactions?since=0").await), [1, 2, 3, 4, 5]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_projects_cursor_is_a_404_and_a_guessed_seq_teaches_nothing() {
    let (env, a, b) = setup().await;
    // B's newest cursor (5) at A's token: A has 3, so it is not a cursor A ever had. Same 404 as nothing at all.
    let nothing = env.get(&a, "/v1/nothing").await;
    for since in [4, 5, 6, 100, 9_999_999] {
        let r = env.get(&a, &format!("/v1/interactions?since={since}")).await;
        assert_eq!(r.status, 404, "since={since}");
        assert_eq!(r.body, r#"{"error":"not found"}"#);
        assert!(!r.body.contains(CANARY_B));
        let wait = env.get(&a, &format!("/v1/interactions?since={since}&wait=1")).await;
        assert_eq!((wait.status, &wait.body), (404, &r.body), "a long poll does not wait on a foreign cursor");
    }
    assert_eq!(nothing.body, r#"{"error":"not found"}"#, "an unknown path says the same");
    // A's own newest cursor is fine and empty.
    let r = env.get(&a, "/v1/interactions?since=3").await;
    assert_eq!((r.status, seqs(&r).len()), (200, 0));
    // A's cursor at B's token is valid for B (B has more) and returns B's rows after it, none of A's.
    let r = env.get(&b, "/v1/interactions?since=3").await;
    assert_eq!(r.status, 200);
    assert_eq!(seqs(&r), [4, 5]);
    assert!(!r.body.contains(CANARY_A));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ack_touches_only_its_own_project() {
    let (env, a, b) = setup().await;
    let unacked = |env: &Env, name: &str| {
        env.admin.status().unwrap().projects.into_iter().find(|p| p.project.name == name).unwrap().unacked
    };
    assert_eq!((unacked(&env, "acme"), unacked(&env, "beta")), (3, 5));
    // A acks "through 5" (B's last seq): not A's cursor, 404, and nothing changes anywhere.
    for through in [4, 5, 99] {
        let r = api_token(env.api(), "POST", "/v1/ack", &a.token, Some(&format!("{{\"through\":{through}}}"))).await;
        assert_eq!(r.status, 404, "through={through}");
    }
    env.drain().await;
    assert_eq!((unacked(&env, "acme"), unacked(&env, "beta")), (3, 5));
    // A acks its own: B's rows stay unacknowledged.
    let r = api_token(env.api(), "POST", "/v1/ack", &a.token, Some("{\"through\":3}")).await;
    assert_eq!((r.status, r.json()["acked"].as_i64()), (200, Some(3)));
    assert_eq!((unacked(&env, "acme"), unacked(&env, "beta")), (0, 5));
    let rows = env.list(&b).await;
    assert!(rows.iter().all(|r| r["acked"] == false));
    // Purging acknowledged data later leaves B whole.
    env.clock.advance(25 * 3_600_000);
    assert_eq!(env.server.purge_now().await.unwrap(), 3);
    assert_eq!(env.list(&b).await.len(), 5);
    assert!(env.list(&a).await.is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_id_binds_to_its_project_and_cannot_be_moved() {
    let (env, a, b) = setup().await;
    // B's kid with A's key, and A's kid with B's key: the MAC fails, nothing is stored under either project.
    let now = env.now();
    let cross = [generate(&a.key, b.kid, now).unwrap(), generate(&b.key, a.kid, now).unwrap()];
    for id in &cross {
        http_get(env.http(), &format!("/{id}/{CANARY_A}"), "t").await;
        dns_udp(env.dns(), &format!("{id}.{ZONE}"), TYPE_A).await.unwrap();
    }
    // A made-up kid.
    let stray = generate(&IdKey::from_bytes(&[1; 32]), 4_000, now).unwrap();
    http_get(env.http(), &format!("/{stray}"), "t").await;
    env.drain().await;
    assert_eq!((env.list(&a).await.len(), env.list(&b).await.len()), (3, 5));
    assert_eq!(env.server.counters().invalid, 5);
    // A's own id is stored under A and never B, whichever port or label carries it.
    let ida = env.id(&a);
    http_get(env.http(), &format!("/{ida}/more"), &format!("{}.{ZONE}", env.id(&b))).await;
    env.drain().await;
    assert_eq!((env.list(&a).await.len(), env.list(&b).await.len()), (4, 5), "the first verifying label wins (path)");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_revoked_expired_and_missing_tokens_get_nothing_on_every_route() {
    let (mut env, a, _b) = setup().await;
    // Route, and what a valid token gets (the expectation). Without a valid token every one of them is a 401.
    let routes: [(&str, &str, Option<&str>, u16); 6] = [
        ("GET", "/v1/info", None, 200),
        ("GET", "/v1/interactions", None, 200),
        ("GET", "/v1/interactions?since=0&wait=0", None, 200),
        ("POST", "/v1/ack", Some("{\"through\":0}"), 200),
        ("GET", "/v1/ids", None, 404),
        ("DELETE", "/v1/interactions", None, 405),
    ];
    let unknown = format!("pm3_oast_{}", "ab".repeat(32));
    let revoked = env.admin.token_create("acme", "revoked", None, env.now()).unwrap();
    env.admin.token_revoke(revoked.id, env.now()).unwrap();
    let short = env.admin.token_create("acme", "short", Some(1), env.now()).unwrap();
    env.clock.advance(2 * 86_400_000); // the one-day token has expired
    let removed = {
        let b2 = env.project("gone").await;
        env.admin.project_remove("gone").unwrap();
        b2.token
    };
    let tokens = [
        ("unknown", unknown),
        ("revoked", revoked.secret),
        ("expired", short.secret),
        ("of a removed project", removed),
    ];
    for (method, path, body, ok) in routes {
        let valid = api_token(env.api(), method, path, &a.token, body).await;
        assert_eq!(valid.status, ok, "{method} {path} with a valid token");
        let none = api(env.api(), method, path, None, body).await;
        assert_eq!(none.status, 401, "{method} {path} unauthenticated");
        for (what, t) in &tokens {
            let r = api_token(env.api(), method, path, t, body).await;
            assert_eq!(r.raw, none.raw, "{method} {path}: a token that is {what} must answer like no token");
        }
        assert!(!none.body.contains(CANARY_A) && !none.body.contains(CANARY_B));
    }
    // The valid token still works after all that, and a second token of the same project is independent.
    assert_eq!(env.get(&a, "/v1/info").await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_route_takes_a_project_from_the_request() {
    let (env, a, b) = setup().await;
    let plain = env.get(&a, "/v1/interactions?since=0").await;
    for extra in ["&project=beta", "&kid=2", "&project=acme&project=beta"] {
        let r = env.get(&a, &format!("/v1/interactions?since=0{extra}")).await;
        assert_eq!(r.body, plain.body, "{extra}");
    }
    let r = api(env.api(), "GET", "/v1/interactions?since=0", Some(&format!("Bearer {}", a.token)), None).await;
    assert_eq!(r.body, plain.body);
    // A header that names the other project changes nothing either (sent raw).
    let req = format!(
        "GET /v1/interactions?since=0 HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nX-Project: {}\r\nConnection: close\r\n\r\n",
        a.token, b.name
    );
    assert_eq!(http_raw(env.api(), &req).await.body, plain.body);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removing_suspending_and_revoking_affect_only_that_project() {
    let (mut env, a, b) = setup().await;
    // Suspend A: it can still read, nothing new is stored for it, B is unaffected.
    env.admin.project_set_suspended("acme", true).unwrap();
    env.server.refresh().await.unwrap();
    let ida = env.id(&a);
    let idb = env.id(&b);
    http_get(env.http(), &format!("/{ida}/while-suspended"), "t").await;
    http_get(env.http(), &format!("/{idb}/b-continues"), "t").await;
    env.drain().await;
    assert_eq!(env.list(&a).await.len(), 3);
    assert_eq!(env.list(&b).await.len(), 6);
    assert_eq!(env.get(&a, "/v1/info").await.json()["suspended"], true);
    assert_eq!(env.get(&b, "/v1/info").await.json()["suspended"], false);
    // Revoke one of A's tokens: it stops at once, B's token is untouched.
    env.admin.token_revoke(a.token_id, env.now()).unwrap();
    assert_eq!(env.get(&a, "/v1/info").await.status, 401);
    assert_eq!(env.get(&b, "/v1/info").await.status, 200);
    // Remove B: its token is dead, its ids are junk, A's data is intact.
    env.admin.project_remove("beta").unwrap();
    env.server.refresh().await.unwrap();
    assert_eq!(env.get(&b, "/v1/interactions?since=0").await.status, 401);
    let before = env.server.counters().invalid;
    http_get(env.http(), &format!("/{idb}/after-removal"), "t").await;
    assert_eq!(env.server.counters().invalid, before + 1);
    let status = env.admin.status().unwrap();
    assert_eq!(status.projects.len(), 1);
    assert_eq!(status.projects[0].live, 3);
}
