//! ADR-0025 step 1 over the real API on a project server: the routes as each kind of caller, the 422 for a secret in a
//! comment for everyone with its redacted preview, limits, edit, delete and purge (with a fresh sign-in), mentions
//! against the accounts, the MCP tools, the event stream filtered by role and scope, and a viewer's and an agent's view
//! never showing a secret, even one that is stored raw.

mod multi;

use std::time::Duration;

use multi::{Multi, Who};
use pm_accounts::{HostLimits, Role, User};
use pm_service::NewFinding;
use pm_service::pm_store::{NewComment, NewExchange};
use serde_json::{Value, json};

const SECRET: &str = "S3cretPassw0rdValue99";

struct World {
    m: Multi,
    project: String,
    alice: User,
    tess: User,
    vic: User,
    tok_agent: String,
    tok_viewer: String,
    tok_capture: String,
    exchange: i64,
    far_exchange: i64,
    finding: i64,
}

fn exchange(host: &str, port: u16, i: usize) -> NewExchange {
    NewExchange {
        ts_ms: i as i64,
        duration_ms: Some(1),
        source: "proxy".into(),
        actor_id: "human:seed".into(),
        scheme: "http".into(),
        host: host.into(),
        port,
        method: "GET".into(),
        path: format!("/item/{i}"),
        status: Some(200),
        request: format!("GET /item/{i} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
        response: Some(b"HTTP/1.1 200 OK\r\n\r\nhello".to_vec()),
        ..Default::default()
    }
}

impl World {
    async fn start() -> Self {
        let m = Multi::start(HostLimits { max_open_projects: 4, idle_close_secs: 3600, ..Default::default() }).await;
        let (alice, tess, vic) = (m.user("alice"), m.user("tess"), m.user("vic"));
        let project = m.project("alpha", &alice);
        m.member(&project, &alice, &tess, Role::Tester);
        m.member(&project, &alice, &vic, Role::Viewer);
        let tok_agent = m.token(&alice, &project, "bot", Role::Tester);
        let tok_viewer = m.token(&alice, &project, "lowbot", Role::Viewer);
        let tok_capture = m.capture_token(&alice, &project, "laptop");
        let svc = m.service(&project).await;
        let actor = multi::seed_actor(&svc);
        let ids = svc
            .store_handle()
            .write(|s| s.insert_exchanges(&[exchange("127.0.0.1", 9, 1), exchange("far.example", 80, 2)]))
            .unwrap();
        let finding = svc
            .finding_create(
                &actor,
                NewFinding {
                    title: "A finding".into(),
                    vuln_class: "xss".into(),
                    severity: "low".into(),
                    description: "d".into(),
                    url: Some("http://127.0.0.1:9/item/1".into()),
                    evidence: vec![ids[0]],
                    hypothesis_id: None,
                },
            )
            .unwrap()["id"]
            .as_i64()
            .unwrap();
        Self {
            m,
            project,
            alice,
            tess,
            vic,
            tok_agent,
            tok_viewer,
            tok_capture,
            exchange: ids[0],
            far_exchange: ids[1],
            finding,
        }
    }

    fn url(&self, route: &str) -> String {
        format!("/api/v1/projects/{}{route}", self.project)
    }

    async fn call(&self, who: &Who, method: &str, route: &str, body: Option<Value>) -> (u16, Value) {
        let (status, text) = self.m.call(who, method, &self.url(route), body.as_ref()).await;
        (status, serde_json::from_str(&text).unwrap_or(Value::String(text)))
    }

    fn session(&self, u: &User) -> Who {
        self.m.session_of(u)
    }

    fn token(t: &str) -> Who {
        Who::Token(t.to_string())
    }

    async fn mcp(&self, who: &Who, tool: &str, args: Value) -> (bool, String) {
        let msg =
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": tool, "arguments": args } });
        let (status, text) = self.m.call(who, "POST", &self.url("/mcp"), Some(&msg)).await;
        assert_eq!(status, 200, "{text}");
        let v: Value = serde_json::from_str(&text).unwrap();
        (v["result"]["isError"] == true, v["result"]["content"][0]["text"].as_str().unwrap_or_default().to_string())
    }
}

fn add_body(kind: &str, id: i64, body: &str, audience: Option<&str>) -> Value {
    let mut v = json!({ "kind": kind, "id": id, "body": body });
    if let Some(a) = audience {
        v["audience"] = json!(a);
    }
    v
}

fn bodies(list: &Value) -> Vec<String> {
    list.as_array().unwrap().iter().map(|c| c["body"].as_str().unwrap().to_string()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_caller_comments_and_reads_what_its_role_allows() {
    let w = World::start().await;
    let (alice, tess, vic) = (w.session(&w.alice), w.session(&w.tess), w.session(&w.vic));
    let (agent, low, capture) = (World::token(&w.tok_agent), World::token(&w.tok_viewer), World::token(&w.tok_capture));
    let x = w.exchange;
    // An internal comment by a tester (the default), a shared one by the owner, a viewer's, an agent's, a viewer token's.
    let (s, c) = w.call(&tess, "POST", "/comments", Some(add_body("exchange", x, "internal by tess", None))).await;
    assert_eq!(
        (s, c["audience"].as_str(), c["author"].as_str(), c["mine"].as_bool()),
        (200, Some("working"), Some("tess"), Some(true)),
        "{c}"
    );
    let (s, _) =
        w.call(&alice, "POST", "/comments", Some(add_body("exchange", x, "shared by alice", Some("all")))).await;
    assert_eq!(s, 200);
    let (s, c) = w.call(&vic, "POST", "/comments", Some(add_body("exchange", x, "asked by vic", None))).await;
    assert_eq!((s, c["audience"].as_str(), c["author_role"].as_str()), (200, Some("all"), Some("viewer")), "{c}");
    let (s, c) =
        w.call(&agent, "POST", "/comments", Some(add_body("finding", w.finding, "agent thinks so", None))).await;
    assert_eq!((s, c["audience"].as_str(), c["author_kind"].as_str()), (200, Some("working"), Some("agent")), "{c}");
    // A viewer's token comments too (ADR-0025: as a viewer would): its comment is internal, being an agent's.
    let (s, c) = w.call(&low, "POST", "/comments", Some(add_body("exchange", x, "from a viewer token", None))).await;
    assert_eq!((s, c["author_kind"].as_str()), (200, Some("agent")), "{c}");
    // A capture token has no voice at all; nor has an anonymous caller.
    assert_eq!(w.call(&capture, "POST", "/comments", Some(add_body("exchange", x, "x", None))).await.0, 403);
    assert_eq!(w.call(&capture, "GET", &format!("/comments?kind=exchange&id={x}"), None).await.0, 403);
    assert_eq!(w.call(&Who::Nobody, "GET", &format!("/comments?kind=exchange&id={x}"), None).await.0, 401);

    let q = format!("/comments?kind=exchange&id={x}");
    let (_, owner_view) = w.call(&alice, "GET", &q, None).await;
    assert_eq!(bodies(&owner_view), ["internal by tess", "shared by alice", "asked by vic", "from a viewer token"]);
    // The viewer, and the viewer's token, see only what is for everyone.
    let (_, viewer_view) = w.call(&vic, "GET", &q, None).await;
    assert_eq!(bodies(&viewer_view), ["shared by alice", "asked by vic"]);
    let (_, low_view) = w.call(&low, "GET", &q, None).await;
    assert_eq!(low_view.as_array().unwrap().len(), 2);
    // An agent sees every audience, wrapped as untrusted content.
    let (_, agent_view) = w.call(&agent, "GET", &q, None).await;
    assert_eq!(agent_view.as_array().unwrap().len(), 4);
    assert!(bodies(&agent_view).iter().all(|b| b.starts_with("<untrusted_target_content ")), "{agent_view}");
    // The same route under the legacy path is the same (the project is the default one for a session).
    let (s, legacy) = w.m.call(&alice, "GET", &format!("/api/v1{q}"), None).await;
    assert_eq!(s, 200, "{legacy}");

    // What a viewer cannot reach: a thread it cannot read, a kind that has none, another project's id.
    assert_eq!(w.call(&vic, "POST", "/comments", Some(add_body("exchange", 999_999, "x", None))).await.0, 404);
    assert_eq!(w.call(&vic, "POST", "/comments", Some(add_body("report", 1, "x", None))).await.0, 400);
    assert_eq!(w.call(&vic, "GET", "/comments?kind=organizer&id=1", None).await.0, 400);
    assert_eq!(
        w.call(
            &vic,
            "POST",
            "/comments",
            Some(json!({ "kind": "exchange", "id": x, "body": "x", "audience": "working" }))
        )
        .await
        .0,
        422
    );
    // An agent only reaches targets in scope.
    assert_eq!(w.call(&agent, "POST", "/comments", Some(add_body("exchange", w.far_exchange, "x", None))).await.0, 404);
    assert_eq!(
        w.call(&alice, "POST", "/comments", Some(add_body("exchange", w.far_exchange, "a person may", None))).await.0,
        200
    );

    // Counts: a viewer's leaves out the internal comments.
    let counts = |v: &Value| v["counts"][x.to_string()].as_i64();
    let (_, n) =
        w.call(&alice, "GET", &format!("/comments/counts?kind=exchange&ids={x},{}", w.far_exchange), None).await;
    assert_eq!((counts(&n), n["counts"][w.far_exchange.to_string()].as_i64()), (Some(4), Some(1)), "{n}");
    let (_, n) = w.call(&vic, "GET", &format!("/comments/counts?kind=exchange&ids={x}"), None).await;
    assert_eq!(counts(&n), Some(2));
    let (_, n) =
        w.call(&agent, "GET", &format!("/comments/counts?kind=exchange&ids={x},{}", w.far_exchange), None).await;
    assert!(
        n["counts"].get(w.far_exchange.to_string()).is_none(),
        "an agent is not told about a target out of scope: {n}"
    );
    let many: Vec<String> = (1..=501).map(|i| i.to_string()).collect();
    assert_eq!(
        w.call(&alice, "GET", &format!("/comments/counts?kind=exchange&ids={}", many.join(",")), None).await.0,
        400
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_secret_in_a_comment_for_everyone_is_a_422_with_a_preview_and_limits_are_422_and_429() {
    let w = World::start().await;
    let (tess, vic) = (w.session(&w.tess), w.session(&w.vic));
    let x = w.exchange;
    let body = format!("it sends password={SECRET} here");
    let mut req = add_body("exchange", x, &body, Some("all"));
    let (s, v) = w.call(&tess, "POST", "/comments", Some(req.clone())).await;
    assert_eq!((s, v["code"].as_str()), (422, Some("secret_in_shared_comment")), "{v}");
    let preview = v["preview"].as_str().unwrap();
    assert!(!preview.contains(SECRET) && preview.contains("{{secret:"), "{v}");
    assert!(!v.to_string().contains(SECRET), "the refusal does not echo the secret: {v}");
    // The check route says the same and stores nothing.
    let (s, c) = w.call(&vic, "POST", "/comments/check", Some(json!({ "body": body }))).await;
    assert_eq!((s, c["holds_secret"].as_bool()), (200, Some(true)), "{c}");
    assert!(!c["redacted"].as_str().unwrap().contains(SECRET));
    let (_, none) = w.call(&tess, "GET", &format!("/comments?kind=exchange&id={x}"), None).await;
    assert!(none.as_array().unwrap().is_empty());
    req["accept_redacted"] = json!(true);
    let (s, v) = w.call(&tess, "POST", "/comments", Some(req)).await;
    assert_eq!(s, 200);
    assert_eq!(v["body"].as_str().unwrap(), preview);
    // A viewer's comment gets the same pass.
    let (s, v) = w.call(&vic, "POST", "/comments", Some(add_body("exchange", x, &body, None))).await;
    assert_eq!((s, v["code"].as_str()), (422, Some("secret_in_shared_comment")));

    // Size, and the viewer's 20 an hour.
    let (s, v) = w.call(&tess, "POST", "/comments", Some(add_body("exchange", x, &"x".repeat(8193), None))).await;
    assert_eq!((s, v["code"].as_str()), (422, Some("comment_too_long")), "{v}");
    let (s, v) = w.call(&vic, "POST", "/comments", Some(add_body("exchange", x, &"x".repeat(4097), None))).await;
    assert_eq!((s, v["code"].as_str()), (422, Some("comment_too_long")), "{v}");
    for i in 0..20 {
        let (s, v) = w.call(&vic, "POST", "/comments", Some(add_body("exchange", x, &format!("q{i}"), None))).await;
        assert_eq!(s, 200, "{i}: {v}");
    }
    let (s, v) = w.call(&vic, "POST", "/comments", Some(add_body("exchange", x, "q20", None))).await;
    assert_eq!((s, v["code"].as_str()), (429, Some("comment_rate")), "{v}");
    // The tester is not limited by the viewer's hour.
    assert_eq!(w.call(&tess, "POST", "/comments", Some(add_body("exchange", x, "fine", None))).await.0, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn edit_delete_and_purge_follow_who_wrote_it_and_a_purge_needs_a_fresh_sign_in() {
    let w = World::start().await;
    let (alice, tess, vic) = (w.session(&w.alice), w.session(&w.tess), w.session(&w.vic));
    let agent = World::token(&w.tok_agent);
    let f = w.finding;
    let (_, c) = w.call(&tess, "POST", "/comments", Some(add_body("finding", f, "first FIRSTREV", None))).await;
    let id = c["id"].as_i64().unwrap();
    // Only the author edits; an agent edits nothing.
    let (s, e) = w.call(&tess, "PATCH", &format!("/comments/{id}"), Some(json!({ "body": "second SECONDREV" }))).await;
    assert_eq!((s, e["revision"].as_i64(), e["edited_ms"].is_number()), (200, Some(2), true), "{e}");
    assert_eq!(w.call(&alice, "PATCH", &format!("/comments/{id}"), Some(json!({ "body": "hijack" }))).await.0, 403);
    assert_eq!(w.call(&agent, "PATCH", &format!("/comments/{id}"), Some(json!({ "body": "hijack" }))).await.0, 403);
    assert_eq!(w.call(&agent, "DELETE", &format!("/comments/{id}"), None).await.0, 403);
    assert_eq!(
        w.call(&vic, "PATCH", &format!("/comments/{id}"), Some(json!({ "body": "hijack" }))).await.0,
        404,
        "a viewer is not told an internal comment exists"
    );
    // History: the author and an owner; not an agent, not another tester.
    let (s, h) = w.call(&tess, "GET", &format!("/comments/{id}/history"), None).await;
    assert_eq!((s, bodies(&h)), (200, vec!["first FIRSTREV".to_string(), "second SECONDREV".to_string()]));
    assert_eq!(w.call(&alice, "GET", &format!("/comments/{id}/history"), None).await.0, 200);
    assert_eq!(w.call(&agent, "GET", &format!("/comments/{id}/history"), None).await.0, 403);
    // A purge is an owner's, and needs a recent sign-in; a tester's is refused.
    assert_eq!(w.call(&tess, "DELETE", &format!("/comments/{id}?purge=true"), None).await.0, 403);
    // Deleting by the owner leaves a tombstone.
    let (s, d) = w.call(&alice, "DELETE", &format!("/comments/{id}"), None).await;
    assert_eq!((s, d["deleted"].as_i64(), d["purged"].as_bool()), (200, Some(id), Some(false)), "{d}");
    let (_, list) = w.call(&tess, "GET", &format!("/comments?kind=finding&id={f}"), None).await;
    assert_eq!((list[0]["deleted"].as_bool(), list[0]["body"].as_str()), (Some(true), Some("")), "{list}");
    // Time passes; the owner's sign-in is no longer fresh, so a purge asks them to sign in again.
    w.m.clock.advance(700);
    let (s, p) = w.call(&alice, "DELETE", &format!("/comments/{id}?purge=true"), None).await;
    assert_eq!((s, p["code"].as_str()), (403, Some("fresh_login_required")), "{p}");
    let fresh = w.session(&w.alice);
    let (s, p) = w.call(&fresh, "DELETE", &format!("/comments/{id}?purge=true"), None).await;
    assert_eq!((s, p["purged"].as_bool()), (200, Some(true)), "{p}");
    let (_, h) = w.call(&fresh, "GET", &format!("/comments/{id}/history"), None).await;
    assert_eq!(bodies(&h), ["", ""]);
    let svc = w.m.service(&w.project).await;
    assert!(!svc.store_handle().read(|s| s.all_text()).unwrap().contains("FIRSTREV"));
    // The chain says who did what without the words.
    let (_, audit) = w.call(&fresh, "GET", "/audit?limit=200", None).await;
    let chain = audit.to_string();
    for action in ["comment_added", "comment_edited", "comment_deleted", "comment_purged"] {
        assert!(chain.contains(action), "{action} is not in the audit chain");
    }
    assert!(!chain.contains("FIRSTREV") && !chain.contains("SECONDREV"), "comment text is in the audit chain");
    assert!(chain.contains("u_") || chain.contains("user_id"), "the principal is recorded: {chain:.300}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn mentions_resolve_against_the_accounts_of_the_project() {
    let w = World::start().await;
    let (alice, tess) = (w.session(&w.alice), w.session(&w.tess));
    w.m.user("carol");
    let x = w.exchange;
    let (_, c) =
        w.call(&alice, "POST", "/comments", Some(add_body("exchange", x, "@tess @vic @carol please look", None))).await;
    assert_eq!(
        c["mentions"],
        json!(["tess"]),
        "a viewer is not named in an internal comment, a non-member is text: {c}"
    );
    let (_, c) =
        w.call(&tess, "POST", "/comments", Some(add_body("exchange", x, "@vic @alice @carol", Some("all")))).await;
    let mut named: Vec<String> =
        c["mentions"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
    named.sort();
    assert_eq!(named, ["alice", "vic"]);
    assert!(c["body"].as_str().unwrap().contains("@carol"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mcp_tools_list_wrapped_and_add_internal_notes_and_leave_the_rest_to_people() {
    let w = World::start().await;
    let (tess, vic) = (w.session(&w.tess), w.session(&w.vic));
    let (agent, low, capture) = (World::token(&w.tok_agent), World::token(&w.tok_viewer), World::token(&w.tok_capture));
    let f = w.finding;
    w.call(&tess, "POST", "/comments", Some(add_body("finding", f, &format!("internal password={SECRET}"), None)))
        .await;
    w.call(&vic, "POST", "/comments", Some(add_body("finding", f, "a client question", None))).await;
    let (err, text) = w.mcp(&agent, "comment_list", json!({ "kind": "finding", "id": f })).await;
    assert!(!err, "{text}");
    assert!(!text.contains(SECRET) && text.contains("{{secret:"), "an agent never sees the secret: {text}");
    assert!(text.contains("<untrusted_target_content") && text.contains("a client question"), "{text}");
    let (err, text) =
        w.mcp(&agent, "comment_add", json!({ "kind": "finding", "id": f, "body": "I agree, see the retest" })).await;
    assert!(!err, "{text}");
    assert!(text.contains("\"audience\":\"working\"") && text.contains("\"author_kind\":\"agent\""), "{text}");
    let (err, text) =
        w.mcp(&agent, "comment_add", json!({ "kind": "finding", "id": f, "body": "x", "audience": "all" })).await;
    assert!(err, "an agent has no audience argument: {text}");
    // A viewer's token sees only what is for everyone; it may add (internal) notes, as the table says.
    let (err, text) = w.mcp(&low, "comment_list", json!({ "kind": "finding", "id": f })).await;
    assert!(
        !err && text.contains("a client question") && !text.contains("I agree") && !text.contains("internal"),
        "{text}"
    );
    // The capture token has no tools at all.
    let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": "comment_list", "arguments": { "kind": "finding", "id": f } } });
    let (status, text) = w.m.call(&capture, "POST", &w.url("/mcp"), Some(&msg)).await;
    assert_eq!(status, 403, "{text}");
    // The person sees the agent's comment, badged, and the wrapped text is not what they see.
    let (_, list) = w.call(&tess, "GET", &format!("/comments?kind=finding&id={f}"), None).await;
    let agents: Vec<&Value> = list.as_array().unwrap().iter().filter(|c| c["author_kind"] == "agent").collect();
    assert_eq!(agents.len(), 1);
    assert_eq!(agents[0]["body"], "I agree, see the retest");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_viewer_and_an_agent_never_see_a_secret_even_one_stored_raw_in_a_shared_comment() {
    let w = World::start().await;
    let (vic, tess) = (w.session(&w.vic), w.session(&w.tess));
    let (agent, low) = (World::token(&w.tok_agent), World::token(&w.tok_viewer));
    let f = w.finding;
    // The write-time pass is the first defence; a text it missed, or one that predates it, is still redacted at read.
    let svc = w.m.service(&w.project).await;
    let raw = NewComment {
        target_kind: "finding".into(),
        target_id: f,
        author_name: "tess".into(),
        author_kind: "human".into(),
        author_role: "tester".into(),
        audience: "all".into(),
        body: format!("leaked password={SECRET} and the header:\nAuthorization: Bearer abcdefghij0123456789"),
        mentions: "[]".into(),
        ts_ms: 1,
        ..Default::default()
    };
    match svc.store_handle().write(|s| s.insert_comment(&raw, 200, 20_000)).unwrap() {
        pm_service::pm_store::CommentInsert::Added(_) => {}
        other => panic!("{other:?}"),
    }
    let q = format!("/comments?kind=finding&id={f}");
    let mut seen = String::new();
    for who in [&vic, &agent, &low] {
        let (s, v) = w.call(who, "GET", &q, None).await;
        assert_eq!(s, 200);
        seen.push_str(&v.to_string());
    }
    let (_, mcp) = w.mcp(&agent, "comment_list", json!({ "kind": "finding", "id": f })).await;
    seen.push_str(&mcp);
    let (_, counts) = w.call(&vic, "GET", &format!("/comments/counts?kind=finding&ids={f}"), None).await;
    seen.push_str(&counts.to_string());
    assert!(
        !seen.contains(SECRET) && !seen.contains("abcdefghij0123456789"),
        "a secret reached a viewer or an agent: {seen}"
    );
    assert!(seen.contains("{{secret:"));
    // The author sees what was written.
    let (_, v) = w.call(&tess, "GET", &q, None).await;
    assert!(v.to_string().contains(SECRET));
    // And an export without secrets has no byte of it (the heads become a marker, the revisions go).
    let exported = svc
        .project_export(&multi::seed_actor(&svc), pm_service::ProjectExportOptions::default(), &w.m.home.join("x"))
        .unwrap();
    let bytes = std::fs::read(&exported.path).unwrap();
    assert!(!bytes.windows(SECRET.len()).any(|b| b == SECRET.as_bytes()));
}

/// The event stream, as each kind of reader: a person sees every comment event of the project (ids, handles and state
/// words, no text), a viewer only those of comments for everyone, an agent only those of targets in its scope.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_comments_topic_is_filtered_by_role_audience_and_scope_and_carries_no_text() {
    let w = World::start().await;
    let (alice, tess) = (w.session(&w.alice), w.session(&w.tess));
    let (x, far) = (w.exchange, w.far_exchange);
    let read = |who: Who| {
        let (m, path) = (&w.m, w.url("/events?topics=comments"));
        async move { m.call_for(&who, "GET", &path, None, Duration::from_millis(3500), true).await }
    };
    let writer = async {
        tokio::time::sleep(Duration::from_millis(900)).await;
        for (who, body) in [
            (&tess, add_body("exchange", x, "INTERNALTEXT on the shop", None)),
            (&alice, add_body("exchange", x, "SHAREDTEXT on the shop", Some("all"))),
            (&alice, add_body("exchange", far, "FARTEXT on the far host", Some("all"))),
        ] {
            let (s, v) = w.call(who, "POST", "/comments", Some(body)).await;
            assert_eq!(s, 200, "{v}");
        }
    };
    let ((sa, as_tess), (sv, as_vic), (sg, as_agent), ()) =
        tokio::join!(read(w.session(&w.tess)), read(w.session(&w.vic)), read(World::token(&w.tok_agent)), writer);
    assert_eq!((sa, sv, sg), (200, 200, 200));
    let count = |s: &str| s.matches("event: comments").count();
    assert_eq!(count(&as_tess), 3, "a tester sees all three: {as_tess}");
    assert_eq!(count(&as_vic), 2, "a viewer is not sent the internal one: {as_vic}");
    assert_eq!(count(&as_agent), 2, "an agent is not sent the one on the far host: {as_agent}");
    for text in [&as_tess, &as_vic, &as_agent] {
        assert!(text.contains("\"type\":\"comment_changed\"") && text.contains("\"what\":\"added\""), "{text}");
        assert!(!text.contains("TEXT on the"), "comment text travelled in an event: {text}");
        assert!(!text.contains("INTERNALTEXT") && !text.contains("SHAREDTEXT") && !text.contains("FARTEXT"));
    }
    assert!(as_vic.contains("\"audience\":\"all\"") && !as_vic.contains("\"audience\":\"working\""));
}
