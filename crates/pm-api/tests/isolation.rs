//! ADR-0023 step 3: **the isolation matrix.** Two projects, A and B, each with canary data (a finding title, an exchange
//! host, a note, a model snapshot, an audit entry), and six callers: alice (owner of A, viewer of B), bob (owner of B),
//! carol (a member of nothing), an agent token for A, a **capture token** for B (ADR-0023 step 7: it may upload captured
//! traffic to B and nothing else), and an anonymous caller. Every operation of the contract table and every MCP tool is driven as each caller against A, B and
//! a project that does not exist, over a real socket, and each answer is compared with the committed expectation:
//!
//! * the expectation of a member is its role's column of `docs/access-matrix.md` (alice at A is an owner, at B a viewer;
//!   bob at B an owner; token A acts as an agent with the ceiling tester; token B, a capture token, may reach
//!   `POST /capture` and `GET /capture/cursor` and every other route and tool is denied);
//! * anyone who is not a member of the project addressed (and every caller at a project that does not exist) gets the
//!   one `404 project_not_found`, whose body is the same for all of them and the same as for a nonexistent project's;
//! * the anonymous caller gets `401` everywhere.
//!
//! For every allowed answer, the other project's canaries are absent. With concurrent writes to both projects, an event
//! stream on A never carries an event of B. One person with two roles gets each on its own project, concurrently.
//!
//! Size: 6 callers x 3 projects x (every project operation of the contract table + every MCP tool), about 5,700
//! requests, and the event stream. Nothing here reaches a real target: every project's scope is a closed port.

// The matrix indexes callers and targets by number: the names (`CALLERS`, `TARGETS`) are for the messages.
#![allow(clippy::needless_range_loop)]

mod multi;

use std::collections::HashMap;
use std::path::PathBuf;
use std::time::Duration;

use multi::{Multi, Who, events_in, seed_actor, uniform_404};
use pm_accounts::{HostLimits, Role, User};
use pm_service::NewFinding;
use pm_service::pm_store::NewExchange;
use serde_json::{Value, json};

struct Canary {
    host: String,
    finding: String,
    note: String,
    snapshot: String,
    audit: String,
    /// The text of a comment on the project's exchange, for everyone (ADR-0025).
    comment: String,
    /// The handle of the tester the project's finding and Organizer item are assigned to (ADR-0025).
    assignee: String,
}

impl Canary {
    fn of(tag: &str) -> Self {
        Self {
            host: format!("canary-{tag}.example"),
            finding: format!("Canary finding {tag}"),
            note: format!("canary note {tag}"),
            snapshot: format!("canary snapshot {tag}"),
            audit: format!("canary-audit-{tag}"),
            comment: format!("canary comment {tag}"),
            assignee: format!("canary-assignee-{tag}"),
        }
    }

    fn all(&self) -> [&str; 7] {
        [&self.host, &self.finding, &self.note, &self.snapshot, &self.audit, &self.comment, &self.assignee]
    }
}

struct World {
    m: Multi,
    alice: User,
    bob: User,
    carol: User,
    a: String,
    b: String,
    tok_a: String,
    /// A capture token for B.
    tok_b: String,
    /// An agent token for B, for the checks that need a token that reads (the legacy form, the project list).
    tok_b_agent: String,
    canary_a: Canary,
    canary_b: Canary,
}

const NOWHERE: &str = "000000000000000000000000";

fn exchange(host: &str, i: usize) -> NewExchange {
    NewExchange {
        ts_ms: i as i64,
        duration_ms: Some(1),
        source: "proxy".into(),
        actor_id: "human:seed".into(),
        scheme: "https".into(),
        host: host.into(),
        port: 443,
        method: "GET".into(),
        path: format!("/item/{i}"),
        status: Some(200),
        request: format!("GET /item/{i} HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes(),
        response: Some(b"HTTP/1.1 200 OK\r\n\r\nhello".to_vec()),
        ..Default::default()
    }
}

async fn seed(m: &Multi, id: &str, c: &Canary) {
    let svc = m.service(id).await;
    let actor = seed_actor(&svc);
    let ids = svc.store_handle().write(|s| s.insert_exchanges(&[exchange(&c.host, 1)])).unwrap();
    svc.finding_create(
        &actor,
        NewFinding {
            title: c.finding.clone(),
            vuln_class: "xss".into(),
            severity: "low".into(),
            description: "canary".into(),
            url: Some(format!("https://{}/item/1", c.host)),
            evidence: ids.clone(),
            hypothesis_id: None,
        },
    )
    .unwrap();
    svc.organizer_add(&actor, ids[0], &c.note).unwrap();
    // A comment for everyone (a viewer reads it) on the exchange, and an internal one on the finding that no viewer may.
    let new = |kind: &str, id: i64, audience: &str| pm_service::NewCommentRequest {
        kind: kind.into(),
        id: Some(id),
        body: c.comment.clone(),
        audience: Some(audience.into()),
        ..Default::default()
    };
    svc.comment_add(&actor, &new("exchange", ids[0], "all")).unwrap();
    svc.comment_add(&actor, &new("finding", 1, "working")).unwrap();
    // The finding and the Organizer item are held by the project's own tester (a member whose handle is the canary).
    for kind in ["finding", "organizer"] {
        let to = pm_service::AssignmentSet { assignee: Some(c.assignee.clone()), ..Default::default() };
        svc.assignment_set(&actor, kind, 1, &to).unwrap();
    }
    svc.model_snapshot_save(&actor, &c.snapshot).unwrap();
    svc.audit_system(&c.audit, json!({ "canary": true })).unwrap();
}

impl World {
    async fn start() -> Self {
        let m = Multi::start(HostLimits { max_open_projects: 8, idle_close_secs: 3600, ..Default::default() }).await;
        let (alice, bob, carol) = (m.user("alice"), m.user("bob"), m.user("carol"));
        let (a, b) = (m.project("alpha", &alice), m.project("beta", &bob));
        m.member(&b, &bob, &alice, Role::Viewer);
        // Each project's tester, who holds its work: a name that exists in one project only.
        let (canary_a, canary_b) = (Canary::of("a"), Canary::of("b"));
        let (tester_a, tester_b) = (m.user(&canary_a.assignee), m.user(&canary_b.assignee));
        m.member(&a, &alice, &tester_a, Role::Tester);
        m.member(&b, &bob, &tester_b, Role::Tester);
        let tok_a = m.token(&alice, &a, "iso-a", Role::Tester);
        let tok_b = m.capture_token(&bob, &b, "iso-b");
        let tok_b_agent = m.token(&bob, &b, "iso-b-agent", Role::Tester);
        seed(&m, &a, &canary_a).await;
        seed(&m, &b, &canary_b).await;
        Self { m, alice, bob, carol, a, b, tok_a, tok_b, tok_b_agent, canary_a, canary_b }
    }

    /// Caller `i` of [`CALLERS`], with a fresh session where it is a person.
    fn who(&self, i: usize) -> Who {
        match i {
            0 => self.m.session_of(&self.alice),
            1 => self.m.session_of(&self.bob),
            2 => self.m.session_of(&self.carol),
            3 => Who::Token(self.tok_a.clone()),
            4 => Who::Token(self.tok_b.clone()),
            // Not a column of the matrix: an agent token for B, for the checks that need one that may read.
            6 => Who::Token(self.tok_b_agent.clone()),
            _ => Who::Nobody,
        }
    }

    fn target(&self, t: usize) -> &str {
        [self.a.as_str(), self.b.as_str(), NOWHERE][t]
    }

    /// The other project's canaries, which must not appear in an answer about target `t`.
    fn foreign(&self, t: usize) -> Vec<&str> {
        match t {
            0 => self.canary_b.all().to_vec(),
            1 => self.canary_a.all().to_vec(),
            _ => self.canary_a.all().into_iter().chain(self.canary_b.all()).collect(),
        }
    }
}

const CALLERS: [&str; 7] = ["alice", "bob", "carol", "token A", "capture token B", "anonymous", "agent token B"];

/// The two routes a capture token may use, as the table names them.
const CAPTURE_ROUTES: [&str; 2] = ["POST /capture", "GET /capture/cursor"];
const TARGETS: [&str; 3] = ["A", "B", "nowhere"];

/// What the committed table says caller `c` may do at target `t`, from its column of `docs/access-matrix.md`
/// (`None`: the caller is not a member, so the answer is the uniform 404; `Some(false)` is a denial).
fn expected(row: &[bool; 6], key: &str, c: usize, t: usize) -> Expect {
    match (c, t) {
        (5, _) => Expect::Deny,
        (2, _) | (_, 2) => Expect::NotFound,
        // alice: owner of A, viewer of B
        (0, 0) => from(row[0]),
        (0, 1) => from(row[2]),
        // bob: owner of B, nothing at A
        (1, 1) => from(row[0]),
        (1, 0) => Expect::NotFound,
        // token A: an agent with the ceiling tester, on its own project only
        (3, 0) => from(row[3]),
        // token B: a capture token, which reaches the upload and its cursor on its own project and nothing else
        (4, 1) => from(CAPTURE_ROUTES.contains(&key)),
        _ => Expect::NotFound,
    }
}

fn from(allowed: bool) -> Expect {
    if allowed { Expect::Allow } else { Expect::Deny }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Expect {
    Allow,
    Deny,
    NotFound,
}

/// The committed access table: `(REST rows, MCP rows)`, each `name -> [owner, tester, viewer, agent, viewer token, anon]`.
fn committed() -> (HashMap<String, [bool; 6]>, HashMap<String, [bool; 6]>) {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../docs/access-matrix.md");
    let text = std::fs::read_to_string(path).unwrap().replace("\r\n", "\n");
    let (mut rest, mut tools) = (HashMap::new(), HashMap::new());
    let mut section = "";
    for line in text.lines() {
        if let Some(h) = line.strip_prefix("## ") {
            section = if h.starts_with("REST") {
                "rest"
            } else if h.starts_with("MCP") {
                "tools"
            } else {
                ""
            };
            continue;
        }
        if section.is_empty() || !line.starts_with("| `") {
            continue;
        }
        let cells: Vec<&str> = line.trim_matches('|').split('|').map(str::trim).collect();
        let name = cells[0].trim_matches('`').to_string();
        let mut row = [false; 6];
        for (i, slot) in row.iter_mut().enumerate() {
            *slot = cells[i + 1] == "allow";
        }
        if section == "rest" {
            rest.insert(name, row)
        } else {
            tools.insert(name, row)
        };
    }
    (rest, tools)
}

/// A concrete path for a route template: ids that name nothing, so no real object is touched.
fn concrete(path: &str, id_is_string: bool) -> String {
    path.split('/')
        .map(|seg| match seg {
            "{id}" if id_is_string => "x".to_string(),
            "{id}" => "999999".to_string(),
            "{action}" => "cancel".into(),
            "{decision}" => "approve".into(),
            "{kind}" => "request".into(),
            "{addr}" => "192.0.2.1".into(),
            "{user_id}" => "u_00000000000000000000000000000000".into(),
            s if s.starts_with('{') => "x".to_string(),
            s => s.to_string(),
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// The body each operation is driven with (empty input, except where the handler reads the body before it asks about
/// the role, and the host-local acts a project server refuses to everyone).
fn body_of(method: &str, template: &str) -> Option<Value> {
    match (method, template) {
        ("PUT", "/api/v1/proxy/listeners") => Some(json!({ "listeners": [] })),
        ("POST", "/api/v1/collaborator/listener" | "/api/v1/collaborator/smtp") => {
            Some(json!({ "listen": "127.0.0.1:0" }))
        }
        ("PUT", "/api/v1/plugins/{name}") => Some(json!({ "enabled": true })),
        ("PUT", "/api/v1/plugins/{name}/hooks/{kind}") => Some(json!({ "action": "enable" })),
        ("PUT", "/api/v1/update") => Some(json!({ "enabled": false })),
        ("POST", "/api/v1/tokens") => Some(json!({ "kind": "agent", "name": "iso-made" })),
        // The lifecycle (ADR-0023 step 4): bodies that parse and are then refused, so the role decides and nothing is
        // made, renamed, archived or deleted (the same as the access matrix test uses).
        ("POST", "/api/v1/projects") => Some(json!({ "name": "iso", "roe": "not: [valid" })),
        ("PATCH", "/api/v1/project") => Some(json!({ "name": "" })),
        ("POST", "/api/v1/project/archive") => Some(json!({ "confirm": false })),
        // Whole-file export, seal and unseal (ADR-0023 step 5): bodies that parse and are then refused (a passphrase
        // that is too short, no confirmation), so the role decides and nothing is exported, sealed or opened.
        ("POST", "/api/v1/project/export") => Some(json!({ "passphrase": "short" })),
        ("POST", "/api/v1/project/seal") => Some(json!({ "passphrase": "short", "confirm": false })),
        ("POST", "/api/v1/project/unseal") => Some(json!({ "passphrase": "short" })),
        ("DELETE", "/api/v1/project") => Some(json!({ "confirm_name": "" })),
        ("PUT", "/api/v1/admin/projects/{id}/quota") => Some(json!({ "max_bytes": 1 })),
        ("GET" | "DELETE", _) => None,
        _ => Some(json!({})),
    }
}

/// How an answer reads: a denial, the uniform 404, or allowed (the route was reached, whatever it then said).
fn classify(status: u16, body: &str) -> Expect {
    match status {
        401 | 403 => Expect::Deny,
        404 if uniform_404(body) => Expect::NotFound,
        0 => panic!("no answer"),
        _ => Expect::Allow,
    }
}

fn prefixed(project: &str, legacy: &str) -> String {
    format!("/api/v1/projects/{project}{}", legacy.strip_prefix("/api/v1").unwrap())
}

/// One cell: the class of the answer, and a check that nothing of the other project is in it.
async fn cell(w: &World, c: usize, t: usize, method: &str, path: &str, body: Option<&Value>) -> (Expect, String) {
    let (status, text) = w.m.call(&w.who(c), method, path, body).await;
    let class = classify(status, &text);
    for canary in w.foreign(t) {
        assert!(
            !text.contains(canary),
            "{method} {path} as {} leaked {canary:?} of the other project: {text}",
            CALLERS[c]
        );
    }
    (class, text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_operation_as_every_caller_against_every_project_matches_the_committed_table() {
    let w = World::start().await;
    let (rest, tools) = committed();
    assert!(rest.len() > 230 && tools.len() > 80, "the committed table is read: {} / {}", rest.len(), tools.len());
    let mut cells = 0;
    let mut operations = 0;
    for op in pm_api::contracts::operations() {
        if op.scope != pm_api::Scope::Project {
            continue;
        }
        let method = op.method.to_ascii_uppercase();
        let key = format!("{method} {}", op.path.trim_start_matches("/api/v1"));
        let row = rest.get(&key).unwrap_or_else(|| panic!("{key} is not in docs/access-matrix.md"));
        let path = concrete(&op.path, op.id_is_string);
        let body = body_of(&method, &op.path);
        operations += 1;
        for t in 0..3 {
            let to = prefixed(w.target(t), &path);
            let mut nowhere_body: Option<String> = None;
            for c in 0..6 {
                let (class, text) = cell(&w, c, t, &method, &to, body.as_ref()).await;
                let want = expected(row, &key, c, t);
                assert_eq!(class, want, "{method} {to} as {} at {}: {text}", CALLERS[c], TARGETS[t]);
                cells += 1;
                // The 404 is one answer: byte for byte the same for everyone who gets it, wherever they got it.
                if class == Expect::NotFound {
                    assert_eq!(nowhere_body.get_or_insert_with(|| text.clone()), &text, "{method} {to}");
                }
            }
        }
    }
    for tool in pm_mcp::tool_definitions() {
        let name = tool["name"].as_str().unwrap().to_string();
        let row = tools.get(&name).unwrap_or_else(|| panic!("tool {name} is not in docs/access-matrix.md"));
        let msg =
            json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": { "name": name, "arguments": {} } });
        for t in 0..3 {
            let to = prefixed(w.target(t), "/api/v1/mcp");
            for c in 0..6 {
                let (status, text) = w.m.call(&w.who(c), "POST", &to, Some(&msg)).await;
                let class = match status {
                    200 => {
                        let v: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{name}: {e}: {text}"));
                        let said = v["result"]["content"][0]["text"].as_str().unwrap_or_default();
                        if v["result"]["isError"] == true && said.starts_with("access denied:") {
                            Expect::Deny
                        } else {
                            Expect::Allow
                        }
                    }
                    other => classify(other, &text),
                };
                assert_eq!(
                    class,
                    expected(row, "MCP", c, t),
                    "tool {name} as {} at {}: {status} {text}",
                    CALLERS[c],
                    TARGETS[t]
                );
                for canary in w.foreign(t) {
                    assert!(!text.contains(canary), "tool {name} as {} leaked {canary:?}", CALLERS[c]);
                }
                cells += 1;
            }
        }
    }
    eprintln!(
        "isolation matrix: {operations} REST operations + {} MCP tools, 6 callers x 3 projects = {cells} answers",
        pm_mcp::tool_definitions().len()
    );
    assert!(cells > 5000, "{cells}");
}

/// Reads that must show a project's own canaries to its members, and nothing of the other project's: the positive
/// control for the canary checks above (an empty answer would pass them for the wrong reason).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_reads_their_own_canaries_and_never_the_others() {
    let w = World::start().await;
    let reads = [
        "/exchanges",
        "/findings",
        "/organizer",
        "/model/snapshots",
        "/audit?limit=50",
        "/comments?kind=exchange&id=1",
        "/comments?kind=finding&id=1",
        "/comments/counts?kind=exchange&ids=1,2",
    ];
    // Assignments (ADR-0025) are for owners and testers: the owner of each project reads its own, and nobody who is not
    // an owner or tester of the project (alice is a viewer of B, an agent token, a capture token) reads any.
    for (c, t, own) in [(0, 0, &w.canary_a), (1, 1, &w.canary_b)] {
        for r in ["/assignments", "/assignments?assignee=me", "/assignments/members"] {
            let (status, text) =
                w.m.call(&w.who(c), "GET", &format!("/api/v1/projects/{}{r}", w.target(t)), None).await;
            assert_eq!(status, 200, "{r} as {} at {}: {text}", CALLERS[c], TARGETS[t]);
            let foreign = if t == 0 { &w.canary_b } else { &w.canary_a };
            assert!(!text.contains(&foreign.assignee), "{r} at {} shows the other project's tester", TARGETS[t]);
            if r != "/assignments?assignee=me" {
                assert!(text.contains(&own.assignee), "{r} at {} does not show its own tester: {text}", TARGETS[t]);
            }
        }
    }
    for (c, t) in [(0, 1), (3, 0), (4, 1), (6, 1)] {
        for r in ["/assignments", "/assignments/members"] {
            let (status, text) =
                w.m.call(&w.who(c), "GET", &format!("/api/v1/projects/{}{r}", w.target(t)), None).await;
            assert_eq!(status, 403, "{r} as {} at {}: {text}", CALLERS[c], TARGETS[t]);
            assert!(!text.contains("canary-assignee"), "{r}: a refusal names a tester: {text}");
        }
    }
    // Presence (ADR-0025) is for owners and testers too: each project's owner reads their own (and no other project's
    // people), and a viewer, an agent token and a capture token read none.
    for (c, t) in [(0, 0), (1, 1)] {
        let (status, text) =
            w.m.call(&w.who(c), "GET", &format!("/api/v1/projects/{}/presence", w.target(t)), None).await;
        assert_eq!(status, 200, "/presence as {} at {}: {text}", CALLERS[c], TARGETS[t]);
        assert!(!text.contains("canary-assignee"), "/presence at {} names a tester: {text}", TARGETS[t]);
    }
    for (c, t) in [(0, 1), (3, 0), (4, 1), (6, 1)] {
        let (status, text) =
            w.m.call(&w.who(c), "GET", &format!("/api/v1/projects/{}/presence", w.target(t)), None).await;
        assert_eq!(status, 403, "/presence as {} at {}: {text}", CALLERS[c], TARGETS[t]);
    }
    // (caller, target, whose canaries must show)
    for (c, t, own) in
        [(0, 0, &w.canary_a), (0, 1, &w.canary_b), (1, 1, &w.canary_b), (3, 0, &w.canary_a), (6, 1, &w.canary_b)]
    {
        let other = if std::ptr::eq(own, &w.canary_a) { &w.canary_b } else { &w.canary_a };
        let mut seen = String::new();
        for r in reads {
            // A viewer does not read the audit log (alice at B).
            if r.starts_with("/audit") && (c, t) == (0, 1) {
                continue;
            }
            // An agent reads comments only on targets in scope, and the canary exchanges are not (the matrix's MCP rows
            // and `tests/comments.rs` cover agents).
            if c >= 3 && r.starts_with("/comments") {
                continue;
            }
            let (status, text) =
                w.m.call(&w.who(c), "GET", &format!("/api/v1/projects/{}{r}", w.target(t)), None).await;
            assert_eq!(status, 200, "{r} as {} at {}: {text}", CALLERS[c], TARGETS[t]);
            for canary in other.all() {
                assert!(!text.contains(canary), "{r} as {} at {} shows {canary}", CALLERS[c], TARGETS[t]);
            }
            seen.push_str(&text);
        }
        for canary in own.all() {
            if canary == own.audit && (c, t) == (0, 1) {
                continue;
            }
            if canary == own.comment && c >= 3 {
                continue;
            }
            // The holder of the work is read through the assignment routes, checked above.
            if canary == own.assignee {
                continue;
            }
            assert!(seen.contains(canary), "{} at {} does not see {canary}", CALLERS[c], TARGETS[t]);
        }
        // A search for the other project's host finds nothing here, and for this one's finds it.
        let q = |host: &str| json!({ "query": host });
        let (_, miss) =
            w.m.call(&w.who(c), "POST", &format!("/api/v1/projects/{}/search", w.target(t)), Some(&q(&other.host)))
                .await;
        let (_, hit) =
            w.m.call(&w.who(c), "POST", &format!("/api/v1/projects/{}/search", w.target(t)), Some(&q(&own.host))).await;
        assert!(miss.contains("\"hits\":[]"), "{miss}");
        assert!(hit.contains(&own.host), "{hit}");
    }
}

/// Alice is an owner in A and a viewer in B. Her one session, used for both projects at once and interleaved, gets
/// each role on its own project every time: the principal registry is per `Service`, and the one guard computes the role
/// of the project it resolved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_account_with_two_roles_gets_each_on_its_own_project_concurrently() {
    let w = World::start().await;
    let who = w.m.session_of(&w.alice);
    let Who::Session(cookie) = &who else { unreachable!() };
    let mut jobs = Vec::new();
    for i in 0..60 {
        let t = i % 2;
        let (m, cookie) = (&w.m, cookie.clone());
        let project = w.target(t).to_string();
        jobs.push(async move {
            let who = Who::Session(cookie);
            // Members of the project: an owner may, a viewer may not.
            let (status, _) = m.call(&who, "GET", &format!("/api/v1/projects/{project}/auth/members"), None).await;
            (t, status)
        });
    }
    for (t, status) in futures_util::future::join_all(jobs).await {
        assert_eq!(status, if t == 0 { 200 } else { 403 }, "{} at {}", CALLERS[0], TARGETS[t]);
    }
}

/// With writes going to both projects at once, an event stream on A carries A's events and never B's, and the reverse.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_on_one_project_never_carries_an_event_of_the_other() {
    let w = World::start().await;
    let (svc_a, svc_b) = (w.m.service(&w.a).await, w.m.service(&w.b).await);
    // Comments are written by one person per project, so that an event names its project by its author (ADR-0025).
    let author = |svc: &pm_service::Service, name: &str| {
        let a = pm_service::pm_policy::Actor::parse(&format!("human:{name}")).unwrap();
        svc.register_principal(&pm_service::access::Principal::new(a.clone(), pm_service::access::Role::Owner));
        a
    };
    let (by_a, by_b) = (author(&svc_a, "author-a"), author(&svc_b, "author-b"));
    // One person per project is present (ADR-0025: a stream carries its own project's presence and no other's); each
    // project has two working members, so presence is on.
    let person = |svc: &pm_service::Service, name: &str, user: &str| {
        let a = pm_service::pm_policy::Actor::parse(&format!("human:{name}")).unwrap();
        let mut p = pm_service::access::Principal::new(a.clone(), pm_service::access::Role::Tester);
        p.user_id = Some(user.into());
        svc.register_principal(&p);
        a
    };
    let (here_a, here_b) = (person(&svc_a, "presence-a", "u_presence_a"), person(&svc_b, "presence-b", "u_presence_b"));
    let (seat_a, seat_b) =
        (svc_a.presence_open(&here_a).unwrap().expect("on"), svc_b.presence_open(&here_b).unwrap().expect("on"));
    let writer = tokio::spawn(async move {
        for i in 0..40usize {
            let (ra, rb) = (exchange("stream-a.example", 100 + i), exchange("stream-b.example", 100 + i));
            let _ = svc_a.store_handle().write(|s| s.insert_exchanges(&[ra]));
            let _ = svc_b.store_handle().write(|s| s.insert_exchanges(&[rb]));
            if i % 20 == 0 {
                // Each person moves to another page (and their streams wake), on their own project only. At least
                // 1.2 s apart (20 rounds of 60 ms or more): presence allows two updates a second for a tab.
                let page = ["history", "findings"][(i / 20) % 2];
                let to = |id: &str| pm_service::PresenceUpdate {
                    presence_id: id.into(),
                    page: Some(page.into()),
                    object: None,
                };
                svc_a.presence_set(&here_a, &to(seat_a.id())).unwrap();
                svc_b.presence_set(&here_b, &to(seat_b.id())).unwrap();
                svc_a.presence_tick(&here_a, seat_a.id());
                svc_b.presence_tick(&here_b, seat_b.id());
            }
            if i % 8 == 0 {
                // Work changes hands on both projects (ADR-0025): each event names its project's own tester.
                let step = ["in_progress", "review", "done", "open"][(i / 8) % 4];
                let moved = pm_service::AssignmentSet { state: Some(step.into()), ..Default::default() };
                svc_a.assignment_set(&by_a, "finding", 1, &moved).unwrap();
                svc_b.assignment_set(&by_b, "finding", 1, &moved).unwrap();
                let new = |text: &str| pm_service::NewCommentRequest {
                    kind: "exchange".into(),
                    id: Some(1),
                    body: text.into(),
                    audience: Some("all".into()),
                    ..Default::default()
                };
                svc_a.comment_add(&by_a, &new("stream canary a")).unwrap();
                svc_b.comment_add(&by_b, &new("stream canary b")).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(60)).await;
        }
    });
    let read = |c: usize, project: String| {
        let (m, who) = (&w.m, w.who(c));
        async move {
            m.call_for(
                &who,
                "GET",
                &format!("/api/v1/projects/{project}/events?topics=all"),
                None,
                Duration::from_millis(3500),
                true,
            )
            .await
        }
    };
    let ((sa, on_a), (sb, on_b), (sc, tok_a)) =
        tokio::join!(read(0, w.a.clone()), read(1, w.b.clone()), read(3, w.a.clone()));
    writer.await.unwrap();
    assert_eq!((sa, sb, sc), (200, 200, 200));
    assert!(on_a.contains("stream-a.example"), "the stream on A carries A's events: {on_a:.300}");
    assert!(!on_a.contains("stream-b.example") && !on_a.contains(&w.canary_b.host), "A's stream carries an event of B");
    assert!(on_b.contains("stream-b.example"), "the stream on B carries B's events");
    assert!(!on_b.contains("stream-a.example") && !on_b.contains(&w.canary_a.host), "B's stream carries an event of A");
    // Comment events (ADR-0025) follow the same line, and carry no text.
    assert!(
        on_a.contains("event: comments") && on_a.contains("author-a"),
        "A's stream carries A's comments: {on_a:.300}"
    );
    assert!(on_b.contains("event: comments") && on_b.contains("author-b"), "B's stream carries B's comments");
    assert!(!on_a.contains("author-b") && !on_b.contains("author-a"), "a comment event crossed projects");
    assert!(!on_a.contains("stream canary") && !on_b.contains("stream canary"), "comment text travelled in an event");
    // Assignment events (ADR-0025) follow the same line: ids, the holder's handle and a state, no text.
    assert!(
        on_a.contains("event: assignments") && on_a.contains(&w.canary_a.assignee),
        "A's stream carries A's assignments: {on_a:.300}"
    );
    assert!(on_b.contains("event: assignments") && on_b.contains(&w.canary_b.assignee));
    assert!(
        !on_a.contains(&w.canary_b.assignee) && !on_b.contains(&w.canary_a.assignee),
        "an assignment event crossed projects"
    );
    assert!(!tok_a.contains("event: assignments"), "an agent was sent an assignment event");
    // Presence events follow the same line: each stream carries its own project's person and never the other's.
    assert!(
        on_a.contains("event: presence") && on_a.contains("presence-a"),
        "A's stream carries A's presence: {on_a:.300}"
    );
    assert!(on_b.contains("event: presence") && on_b.contains("presence-b"), "B's stream carries B's presence");
    assert!(!on_a.contains("presence-b") && !on_b.contains("presence-a"), "a presence event crossed projects");
    assert!(!tok_a.contains("event: presence") && !tok_a.contains("event: hello"), "an agent was sent presence");
    // Each stream's own presence id is of its own project: B does not know A's.
    let a_id = events_in(&on_a, "hello")[0]["presence_id"].as_str().expect("an id on A").to_string();
    let (status, _) =
        w.m.call(
            &w.who(1),
            "PUT",
            &format!("/api/v1/projects/{}/presence", w.b),
            Some(&json!({ "presence_id": a_id, "page": "history" })),
        )
        .await;
    assert_eq!(status, 404, "A's presence id means something at B");
    // An agent's stream shows it less, but never anything of the other project.
    assert!(!tok_a.contains("stream-b.example") && !tok_a.contains(&w.canary_b.host) && !tok_a.contains("author-b"));
    // A stream of a project the caller is not in is the uniform 404, and so is a token's at another project.
    for (c, t) in [(1, 0), (2, 1), (3, 1), (4, 0)] {
        let (status, body) =
            w.m.call(&w.who(c), "GET", &format!("/api/v1/projects/{}/events", w.target(t)), None).await;
        assert!(status == 404 && uniform_404(&body), "{} at {}: {status} {body}", CALLERS[c], TARGETS[t]);
    }
}

/// The legacy `/api/v1/<route>` form means the default project for a session and the token's own project for a token:
/// never "the one project you happen to be in".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_legacy_form_means_the_default_project_or_the_tokens_own() {
    let w = World::start().await;
    // The first project made (A) is the default. Alice is a member of both and gets A, not B.
    let (_, body) = w.m.call(&w.who(0), "GET", "/api/v1/exchanges", None).await;
    assert!(body.contains(&w.canary_a.host) && !body.contains(&w.canary_b.host), "{body}");
    // Bob is not a member of the default project: 403, as before, whatever he is in elsewhere.
    let (status, body) = w.m.call(&w.who(1), "GET", "/api/v1/exchanges", None).await;
    assert_eq!(status, 403, "{body}");
    assert!(body.contains("not_a_member"));
    // A token's legacy path is its own project, which is B for B's tokens although the default is A.
    let (_, body) = w.m.call(&w.who(6), "GET", "/api/v1/exchanges", None).await;
    assert!(body.contains(&w.canary_b.host) && !body.contains(&w.canary_a.host), "{body}");
    // The list shows each person their projects, with the default marked, and never anything else.
    let list = |body: &str| -> Vec<(String, String, bool)> {
        let mut v: Vec<(String, String, bool)> = serde_json::from_str::<Value>(body)
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .map(|p| {
                (
                    p["id"].as_str().unwrap().to_string(),
                    p["role"].as_str().unwrap().to_string(),
                    p["default"].as_bool().unwrap(),
                )
            })
            .collect();
        v.sort();
        v
    };
    let sorted = |mut v: Vec<(String, String, bool)>| {
        v.sort();
        v
    };
    let (_, alice) = w.m.call(&w.who(0), "GET", "/api/v1/projects", None).await;
    assert_eq!(
        list(&alice),
        sorted(vec![(w.a.clone(), "owner".to_string(), true), (w.b.clone(), "viewer".to_string(), false)])
    );
    let (_, bob) = w.m.call(&w.who(1), "GET", "/api/v1/projects", None).await;
    assert_eq!(list(&bob), [(w.b.clone(), "owner".to_string(), false)]);
    let (_, carol) = w.m.call(&w.who(2), "GET", "/api/v1/projects", None).await;
    assert_eq!(list(&carol), []);
    let (_, tok) = w.m.call(&w.who(6), "GET", "/api/v1/projects", None).await;
    assert_eq!(list(&tok), [(w.b.clone(), "tester".to_string(), false)]);
    // A capture token is not told which projects exist, not even its own.
    let (status, _) = w.m.call(&w.who(4), "GET", "/api/v1/projects", None).await;
    assert_eq!(status, 403);
    // A server administrator who is a member of nothing sees no project of their own.
    let admin = w.m.session_of(&w.m.admin);
    let (_, none) = w.m.call(&admin, "GET", "/api/v1/projects", None).await;
    assert_eq!(list(&none), []);
}

/// ADR-0023 step 4: the administrator's view (`/admin/projects`) and the member lists are metadata. Neither carries a
/// canary (a finding title, an exchange host, a note, a snapshot, an audit entry) of any project, and an administrator
/// who is not a member still cannot open either project.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_administrators_view_and_the_lists_carry_no_project_content() {
    let w = World::start().await;
    let admin = w.m.session_of(&w.m.admin);
    let (status, body) = w.m.call(&admin, "GET", "/api/v1/admin/projects", None).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains(&w.a) && body.contains(&w.b), "{body}");
    let lists = [
        body,
        w.m.call(&w.who(0), "GET", "/api/v1/projects", None).await.1,
        w.m.call(&w.who(1), "GET", "/api/v1/projects", None).await.1,
    ];
    for text in lists {
        for canary in w.canary_a.all().into_iter().chain(w.canary_b.all()) {
            assert!(!text.contains(canary), "a project list or the administrator's view shows {canary}: {text}");
        }
    }
    for p in [&w.a, &w.b] {
        let (status, body) = w.m.call(&admin, "GET", &prefixed(p, "/api/v1/exchanges"), None).await;
        assert!(status == 404 && uniform_404(&body), "{status} {body}");
    }
}
