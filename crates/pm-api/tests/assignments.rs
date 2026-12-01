//! ADR-0025 step 2 over the real API on a project server: the routes as each kind of caller (owners and testers assign
//! and read; a viewer, an agent token, a viewer token, a capture token and an anonymous caller cannot), `422` for an
//! assignee who is not an owner or tester, no MCP tool for any of it, the release when the account manager demotes,
//! removes or disables someone, and the event stream filtered by role.

mod multi;

use std::time::Duration;

use multi::{Multi, Who};
use pm_accounts::{HostLimits, Role, User};
use pm_service::NewFinding;
use pm_service::pm_store::NewExchange;
use serde_json::{Value, json};

struct World {
    m: Multi,
    project: String,
    alice: User,
    tess: User,
    tom: User,
    vic: User,
    tok_agent: String,
    tok_viewer: String,
    tok_capture: String,
    finding: i64,
    organizer: i64,
}

fn exchange(i: usize) -> NewExchange {
    NewExchange {
        ts_ms: i as i64,
        duration_ms: Some(1),
        source: "proxy".into(),
        actor_id: "human:seed".into(),
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: 9,
        method: "GET".into(),
        path: format!("/item/{i}"),
        status: Some(200),
        request: format!("GET /item/{i} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").into_bytes(),
        response: Some(b"HTTP/1.1 200 OK\r\n\r\nhello".to_vec()),
        ..Default::default()
    }
}

impl World {
    async fn start() -> Self {
        let m = Multi::start(HostLimits { max_open_projects: 4, idle_close_secs: 3600, ..Default::default() }).await;
        let (alice, tess, tom, vic) = (m.user("alice"), m.user("tess"), m.user("tom"), m.user("vic"));
        let project = m.project("alpha", &alice);
        m.member(&project, &alice, &tess, Role::Tester);
        m.member(&project, &alice, &tom, Role::Tester);
        m.member(&project, &alice, &vic, Role::Viewer);
        let tok_agent = m.token(&alice, &project, "bot", Role::Tester);
        let tok_viewer = m.token(&alice, &project, "lowbot", Role::Viewer);
        let tok_capture = m.capture_token(&alice, &project, "laptop");
        let svc = m.service(&project).await;
        let actor = multi::seed_actor(&svc);
        let ids = svc.store_handle().write(|s| s.insert_exchanges(&[exchange(1)])).unwrap();
        let finding = svc
            .finding_create(
                &actor,
                NewFinding {
                    title: "FINDINGTITLE".into(),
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
        let organizer = svc.organizer_add(&actor, ids[0], "ORGANIZERNOTE").unwrap().id;
        Self { m, project, alice, tess, tom, vic, tok_agent, tok_viewer, tok_capture, finding, organizer }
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

    async fn assign(&self, who: &Who, kind: &str, id: i64, body: Value) -> (u16, Value) {
        self.call(who, "PUT", &format!("/assignments/{kind}/{id}"), Some(body)).await
    }
}

fn handles(list: &Value) -> Vec<String> {
    list.as_array().unwrap().iter().map(|m| m["handle"].as_str().unwrap().to_string()).collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn owners_and_testers_assign_and_read_and_nobody_else_can() {
    let w = World::start().await;
    let (alice, tess, vic) = (w.session(&w.alice), w.session(&w.tess), w.session(&w.vic));
    let (agent, low, capture) = (World::token(&w.tok_agent), World::token(&w.tok_viewer), World::token(&w.tok_capture));
    let f = w.finding;

    // An owner assigns a tester, a tester takes the Organizer item, both are 200 and say who holds what.
    let (s, v) = w.assign(&alice, "finding", f, json!({ "assignee": "tess" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(
        (v["assignee"].as_str(), v["state"].as_str(), v["assigned_by"].as_str(), v["mine"].as_bool()),
        (Some("tess"), Some("open"), Some("alice"), Some(false))
    );
    let (s, v) = w.assign(&tess, "organizer", w.organizer, json!({ "assignee": "tess", "state": "in_progress" })).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!((v["state"].as_str(), v["mine"].as_bool()), (Some("in_progress"), Some(true)));
    // A tester moves another's item, and the owner takes it over.
    let (s, v) = w.assign(&w.session(&w.tom), "finding", f, json!({ "state": "review" })).await;
    assert_eq!((s, v["assignee"].as_str(), v["state"].as_str()), (200, Some("tess"), Some("review")));
    let (_, v) = w.assign(&alice, "finding", f, json!({ "assignee": "alice" })).await;
    assert_eq!(
        (v["assignee"].as_str(), v["state"].as_str(), v["mine"].as_bool()),
        (Some("alice"), Some("open"), Some(true))
    );

    // "Mine" and the roster.
    let (s, mine) = w.call(&tess, "GET", "/assignments?assignee=me&state=open,in_progress", None).await;
    assert_eq!(s, 200);
    let mine = mine.as_array().unwrap();
    assert_eq!(mine.len(), 1);
    assert_eq!(
        (mine[0]["target_kind"].as_str(), mine[0]["target_id"].as_i64()),
        (Some("organizer"), Some(w.organizer))
    );
    let (s, members) = w.call(&tess, "GET", "/assignments/members", None).await;
    assert_eq!(s, 200);
    assert_eq!(handles(&members), ["alice", "tess", "tom"], "owners and testers, not the viewer");
    assert!(members.as_array().unwrap().iter().any(|m| m["handle"] == "tess" && m["you"] == true));

    // Whoever is not an owner or tester is refused every route, and the refusal says nothing about the work.
    for (name, who, want) in [
        ("viewer", &vic, 403),
        ("agent token", &agent, 403),
        ("viewer token", &low, 403),
        ("capture token", &capture, 403),
        ("anonymous", &Who::Nobody, 401),
    ] {
        for (method, route, body) in [
            ("GET", "/assignments".to_string(), None),
            ("GET", "/assignments?assignee=me".to_string(), None),
            ("GET", "/assignments/members".to_string(), None),
            ("PUT", format!("/assignments/finding/{f}"), Some(json!({ "assignee": "tess" }))),
            ("PUT", format!("/assignments/finding/{f}"), Some(json!({ "state": "done" }))),
            ("PUT", format!("/assignments/finding/{f}"), Some(json!({ "unassign": true }))),
        ] {
            let (s, v) = w.call(who, method, &route, body).await;
            assert_eq!(s, want, "{name}: {method} {route}: {v}");
            let text = v.to_string();
            assert!(
                !text.contains("alice") && !text.contains("tess") && !text.contains("FINDINGTITLE"),
                "{name}: {text}"
            );
        }
    }
    // Nothing changed.
    let (_, all) = w.call(&alice, "GET", "/assignments", None).await;
    let held: Vec<(&str, &str)> = all
        .as_array()
        .unwrap()
        .iter()
        .map(|a| (a["assignee"].as_str().unwrap(), a["state"].as_str().unwrap()))
        .collect();
    assert_eq!(held.len(), 2);
    assert!(held.contains(&("alice", "open")) && held.contains(&("tess", "in_progress")), "{held:?}");
    // The list holds ids, handles and states, not one word of the finding or the Organizer item.
    for word in ["FINDINGTITLE", "ORGANIZERNOTE"] {
        assert!(!all.to_string().contains(word));
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_owner_or_tester_who_is_a_member_can_be_assigned_and_a_refusal_is_the_same_for_all() {
    let w = World::start().await;
    let alice = w.session(&w.alice);
    let mut bodies = std::collections::BTreeSet::new();
    // A viewer, an agent token's name, a viewer token's name, a stranger, and an account id.
    for who in ["vic", "bot", "lowbot", "carol", &w.tess.id, "root"] {
        let (s, v) = w.assign(&alice, "finding", w.finding, json!({ "assignee": who })).await;
        assert_eq!(s, 422, "{who}: {v}");
        assert_eq!(v["code"], "assignee_not_assignable", "{v}");
        bodies.insert(v.to_string());
    }
    assert_eq!(bodies.len(), 1, "the answer does not tell which of those it was: {bodies:?}");
    // The other refusals keep their own codes.
    let (s, v) = w.assign(&alice, "finding", w.finding, json!({ "state": "done" })).await;
    assert_eq!((s, v["code"].as_str()), (422, Some("not_assigned")), "{v}");
    let (s, _) = w.assign(&alice, "finding", 99_999, json!({ "assignee": "tess" })).await;
    assert_eq!(s, 404);
    for kind in ["exchange", "issue", "scan_task"] {
        let (s, _) = w.assign(&alice, kind, 1, json!({ "assignee": "tess" })).await;
        assert_eq!(s, 400, "{kind}");
    }
    let (s, _) = w.assign(&alice, "finding", w.finding, json!({})).await;
    assert_eq!(s, 400);
    let (s, _) = w.assign(&alice, "finding", w.finding, json!({ "assignee": "tess", "extra": 1 })).await;
    assert_eq!(s, 422, "unknown fields are refused by the body reader");
    let (_, all) = w.call(&alice, "GET", "/assignments", None).await;
    assert_eq!(all.as_array().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_mcp_tool_assigns_reads_or_moves_anything() {
    let w = World::start().await;
    let agent = World::token(&w.tok_agent);
    let call = |tool: &'static str, args: Value| {
        let (m, who, url) = (&w.m, &agent, w.url("/mcp"));
        async move {
            let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": tool, "arguments": args } });
            let (s, text) = m.call(who, "POST", &url, Some(&msg)).await;
            assert_eq!(s, 200, "{text}");
            serde_json::from_str::<Value>(&text).unwrap()
        }
    };
    let msg = json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" });
    let (_, text) = w.m.call(&agent, "POST", &w.url("/mcp"), Some(&msg)).await;
    let tools: Value = serde_json::from_str(&text).unwrap();
    let names: Vec<&str> =
        tools["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert!(!names.iter().any(|n| n.contains("assign")), "an assignment tool exists: {names:?}");
    for tool in ["assignment_set", "assignments_list", "assignment_list", "assign"] {
        let v = call(tool, json!({ "kind": "finding", "id": w.finding, "assignee": "tess" })).await;
        assert!(v["error"].is_object() || v["result"]["isError"] == true, "{tool}: {v}");
    }
    let held = w.call(&w.session(&w.alice), "GET", "/assignments", None).await.1;
    assert_eq!(held.as_array().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_demotion_a_removal_and_a_disabled_account_release_the_work_they_held() {
    let w = World::start().await;
    let (alice, tess, tom, admin) = (w.session(&w.alice), w.session(&w.tess), w.session(&w.tom), w.session(&w.m.admin));
    let svc = w.m.service(&w.project).await;
    let mut sub = svc.subscribe();
    let f = w.finding;
    let seed = || async {
        w.assign(&alice, "finding", f, json!({ "assignee": "tess" })).await;
        w.assign(&alice, "organizer", w.organizer, json!({ "assignee": "tess", "state": "review" })).await;
    };
    let unassigned = || async {
        let (_, v) = w.call(&alice, "GET", "/assignments?assignee=none", None).await;
        v.as_array().unwrap().iter().filter(|a| a["state"] == "open").count()
    };

    // Demoted to viewer by the owner's route.
    seed().await;
    let (s, v) =
        w.call(&alice, "PUT", &format!("/auth/members/{}", w.tess.id), Some(json!({ "role": "viewer" }))).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(unassigned().await, 2, "both items were released");
    // A demotion ends their sessions; a new sign-in is a viewer's, who reads no assignments.
    let (s, _) = w.call(&tess, "GET", "/assignments", None).await;
    assert_eq!(s, 401);
    let (s, _) = w.call(&w.session(&w.tess), "GET", "/assignments", None).await;
    assert_eq!(s, 403, "the demoted person can no longer read them");
    // One event each reached the bus.
    let mut released = 0;
    while let Some(Some(d)) = futures_util::FutureExt::now_or_never(sub.recv()) {
        if let pm_service::Delivery::Event(p) = d
            && matches!(&p.event, pm_service::Event::AssignmentChanged { assignee: None, state, .. } if state == "open")
        {
            released += 1;
        }
    }
    assert_eq!(released, 2);
    let records = svc.store_handle().read(|s| s.audit_records()).unwrap();
    let rel: Vec<_> = records.iter().filter(|r| r.action == "assignment_released").collect();
    assert_eq!(rel.len(), 2);
    assert!(
        rel.iter().all(|r| r.user_id.as_deref() == Some(w.alice.id.as_str())),
        "the record names the owner who demoted: {rel:?}"
    );

    // Removed.
    w.call(&alice, "PUT", &format!("/auth/members/{}", w.tess.id), Some(json!({ "role": "tester" }))).await;
    w.assign(&alice, "finding", f, json!({ "assignee": "tom" })).await;
    let (s, v) = w.call(&alice, "DELETE", &format!("/auth/members/{}", w.tom.id), None).await;
    assert_eq!(s, 200, "{v}");
    assert_eq!(unassigned().await, 2);
    let (s, _) = w.call(&tom, "GET", "/assignments", None).await;
    assert_ne!(s, 200);

    // Disabled by a server administrator.
    w.assign(&alice, "finding", f, json!({ "assignee": "tess" })).await;
    let (s, text) = w.m.call(&admin, "POST", &format!("/api/v1/auth/users/{}/disable", w.tess.id), None).await;
    assert_eq!(s, 200, "{text}");
    assert_eq!(unassigned().await, 2, "a disabled account holds nothing");
    svc.audit_verify().unwrap();
}

/// The event stream, as each kind of reader: owners and testers see every assignment event (ids, handles and states, no
/// text), viewers and agents none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_assignments_topic_reaches_owners_and_testers_only_and_carries_no_text() {
    let w = World::start().await;
    let alice = w.session(&w.alice);
    let read = |who: Who| {
        let (m, path) = (&w.m, w.url("/events?topics=assignments"));
        async move { m.call_for(&who, "GET", &path, None, Duration::from_millis(3500), true).await }
    };
    let f = w.finding;
    let writer = async {
        tokio::time::sleep(Duration::from_millis(900)).await;
        for body in [json!({ "assignee": "tess" }), json!({ "state": "in_progress" }), json!({ "unassign": true })] {
            let (s, v) = w.assign(&alice, "finding", f, body).await;
            assert_eq!(s, 200, "{v}");
        }
    };
    let ((s1, as_alice), (s2, as_tess), (s3, as_vic), (s4, as_agent), (s5, as_low), ()) = tokio::join!(
        read(w.session(&w.alice)),
        read(w.session(&w.tess)),
        read(w.session(&w.vic)),
        read(World::token(&w.tok_agent)),
        read(World::token(&w.tok_viewer)),
        writer
    );
    let count = |s: &str| s.matches("event: assignments").count();
    assert_eq!((s1, s2), (200, 200));
    assert_eq!(count(&as_alice), 3, "{as_alice}");
    assert_eq!(count(&as_tess), 3, "{as_tess}");
    for (name, status, text) in [("viewer", s3, &as_vic), ("agent token", s4, &as_agent), ("viewer token", s5, &as_low)]
    {
        assert_eq!(count(text), 0, "{name} was sent an assignment event ({status}): {text}");
        assert!(!text.contains("assignment_changed") && !text.contains("tess"), "{name}: {text}");
    }
    for text in [&as_alice, &as_tess] {
        assert!(text.contains("\"type\":\"assignment_changed\"") && text.contains("\"assignee\":\"tess\""), "{text}");
        assert!(text.contains("\"assignee\":null"), "the unassign shows as null: {text}");
        assert!(!text.contains("FINDINGTITLE") && !text.contains("ORGANIZERNOTE"), "text travelled in an event");
    }
}
