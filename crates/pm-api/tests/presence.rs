//! ADR-0025 step 3 over the real API on a project server: a person is present while their event stream is open (and gone
//! when it closes), two tabs are one row, a view is a page from a fixed list and never a URL or a title, viewers, agents and
//! tokens neither appear nor see, the person's opt-out and the owner's switch, the limits, and demotion. Waits are on
//! conditions (poll until the state is what the test expects, within a generous deadline), never on a fixed sleep.

mod multi;

use std::time::Duration;

use multi::{Multi, Sse, Who, events_in};
use pm_accounts::{HostLimits, Role, User};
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
}

const WAIT: Duration = Duration::from_secs(20);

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
        Self { m, project, alice, tess, tom, vic, tok_agent, tok_viewer, tok_capture }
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

    /// An event stream with the presence topic, read until its `hello` has come.
    async fn stream(&self, who: &Who, topics: &str) -> Sse {
        let mut s = self.m.open_stream(who, &self.url(&format!("/events?topics={topics}"))).await;
        assert!(s.read_until(has_hello, WAIT).await, "no hello: {}", s.text());
        s
    }

    /// Polls `GET /presence` as `who` until `done` holds of its rows.
    async fn until_rows(&self, who: &Who, what: &str, done: impl Fn(&[Value]) -> bool) -> Vec<Value> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let (s, v) = self.call(who, "GET", "/presence", None).await;
            assert_eq!(s, 200, "{v}");
            let rows = v["rows"].as_array().cloned().unwrap_or_default();
            if done(&rows) {
                return rows;
            }
            assert!(tokio::time::Instant::now() < deadline, "never: {what}; rows now {rows:?}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    async fn put(&self, who: &Who, id: &str, page: Option<&str>, object: Option<Value>) -> (u16, Value) {
        let mut body = json!({ "presence_id": id, "page": page });
        if let Some(o) = object {
            body["object"] = o;
        }
        self.call(who, "PUT", "/presence", Some(body)).await
    }
}

fn names(rows: &[Value]) -> Vec<String> {
    rows.iter().map(|r| r["name"].as_str().unwrap().to_string()).collect()
}

fn pages(row: &Value) -> Vec<String> {
    row["views"].as_array().unwrap().iter().map(|v| v["page"].as_str().unwrap().to_string()).collect()
}

fn row_of<'a>(rows: &'a [Value], name: &str) -> Option<&'a Value> {
    rows.iter().find(|r| r["name"] == name)
}

// ---- presence follows the stream ------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_is_present_while_their_stream_is_open_and_gone_when_it_closes() {
    let w = World::start().await;
    let (alice, tess) = (w.session(&w.alice), w.session(&w.tess));
    // Alice watches the stream of presence events too.
    let mut watching = w.stream(&alice, "presence").await;
    assert!(watching.presence_id().is_some(), "alice is present too");

    let tab = w.stream(&tess, "presence").await;
    let id = tab.presence_id().expect("a presence id for an owner or tester");
    let (s, v) = w.put(&tess, &id, Some("findings"), Some(json!({ "kind": "finding", "id": 1 }))).await;
    assert_eq!(s, 200, "{v}");
    let rows = w.until_rows(&alice, "tess shows", |r| row_of(r, "tess").is_some()).await;
    let row = row_of(&rows, "tess").unwrap();
    assert_eq!(pages(row), ["findings"]);
    assert_eq!(row["views"][0]["object"], json!({ "kind": "finding", "id": 1 }));
    assert_eq!((row["you"].as_bool(), row["user"].as_str()), (Some(false), Some(w.tess.id.as_str())));
    // Alice's own stream was told, with a page word and an id and nothing else.
    assert!(watching.read_until(|t| !tess_events(t).is_empty(), WAIT).await, "no presence event: {}", watching.text());
    let ev = &tess_events(&watching.text())[0];
    assert_eq!(ev["type"], "presence_changed");
    assert_eq!((ev["user"].as_str(), ev["name"].as_str()), (Some(w.tess.id.as_str()), Some("tess")));
    assert_eq!(ev["views"], json!([{ "page": "findings", "object": { "kind": "finding", "id": 1 } }]));

    // The tab closes: the person leaves, and the stream is told (an empty `views`).
    drop(tab);
    w.until_rows(&alice, "tess left", |r| row_of(r, "tess").is_none()).await;
    assert!(
        watching.read_until(|t| tess_events(t).iter().any(|e| e["views"] == json!([])), WAIT).await,
        "no `left` event: {}",
        watching.text()
    );
}

/// The presence events about tess in the text of a stream.
fn tess_events(text: &str) -> Vec<Value> {
    events_in(text, "presence").into_iter().filter(|e| e["name"] == "tess").collect()
}

fn has_hello(text: &str) -> bool {
    !events_in(text, "hello").is_empty()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_tabs_of_one_person_are_one_row_and_one_remains_when_one_closes() {
    let w = World::start().await;
    let (alice, tess) = (w.session(&w.alice), w.session(&w.tess));
    let (one, two) = (w.stream(&tess, "presence").await, w.stream(&tess, "presence").await);
    let (a, b) = (one.presence_id().unwrap(), two.presence_id().unwrap());
    assert_ne!(a, b, "one presence id per tab");
    assert_eq!(w.put(&tess, &a, Some("findings"), Some(json!({ "kind": "finding", "id": 12 }))).await.0, 200);
    assert_eq!(w.put(&tess, &b, Some("history"), Some(json!({ "kind": "exchange", "id": 455 }))).await.0, 200);
    let rows = w.until_rows(&alice, "both tabs show", |r| row_of(r, "tess").is_some_and(|t| pages(t).len() == 2)).await;
    assert_eq!(names(&rows).iter().filter(|n| *n == "tess").count(), 1, "one row per person");
    assert_eq!(pages(row_of(&rows, "tess").unwrap()), ["findings", "history"]);

    drop(one);
    let rows = w.until_rows(&alice, "one tab left", |r| row_of(r, "tess").is_some_and(|t| pages(t).len() == 1)).await;
    assert_eq!(pages(row_of(&rows, "tess").unwrap()), ["history"], "still present through the other tab");
    drop(two);
    w.until_rows(&alice, "now gone", |r| row_of(r, "tess").is_none()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hidden_tab_shows_nothing_and_a_person_owns_only_their_own_presence_ids() {
    let w = World::start().await;
    let (alice, tess, tom) = (w.session(&w.alice), w.session(&w.tess), w.session(&w.tom));
    let tab = w.stream(&tess, "presence").await;
    let id = tab.presence_id().unwrap();
    w.put(&tess, &id, Some("history"), None).await;
    w.until_rows(&alice, "shown", |r| row_of(r, "tess").is_some()).await;
    // "Away": the page is null.
    assert_eq!(w.put(&tess, &id, None, None).await.0, 200);
    w.until_rows(&alice, "hidden", |r| row_of(r, "tess").is_none()).await;
    // Tom cannot move tess's tab, and cannot tell it exists: the same 404 as an id that is not there.
    let (s, mine) = w.put(&tom, &id, Some("replay"), None).await;
    let (s2, nothing) = w.put(&tom, "pr_000000000000000000000000", Some("replay"), None).await;
    assert_eq!((s, s2), (404, 404), "{mine} {nothing}");
    assert_eq!(mine, nothing);
}

// ---- what a view may say ----------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_outside_the_list_a_url_or_an_unknown_field_is_refused() {
    let w = World::start().await;
    let (alice, tess) = (w.session(&w.alice), w.session(&w.tess));
    let tab = w.stream(&tess, "presence").await;
    let id = tab.presence_id().unwrap();
    let url = "https://shop.test/admin?token=SECRETVALUE";
    let long = "x".repeat(20_000);
    for bad in [url, "/findings/12", "Findings", "account", long.as_str()] {
        let (s, v) = w.put(&tess, &id, Some(bad), None).await;
        assert_eq!((s, v["code"].as_str()), (422, Some("presence_page")), "{bad:.40}");
        assert!(!v.to_string().contains("SECRETVALUE"), "the refusal echoes the text: {v}");
    }
    let (s, v) = w.put(&tess, &id, Some("history"), Some(json!({ "kind": "url", "id": 1 }))).await;
    assert_eq!((s, v["code"].as_str()), (422, Some("presence_object")));
    let (s, _) = w.put(&tess, &id, Some("history"), Some(json!({ "kind": "exchange", "id": 0 }))).await;
    assert_eq!(s, 422);
    // A key the request does not have (a URL, a title, a path, a search) is refused as a whole.
    for extra in ["url", "title", "path", "host", "query", "search"] {
        let body = json!({ "presence_id": id, "page": "history", extra: url });
        let (s, _) = w.call(&tess, "PUT", "/presence", Some(body)).await;
        assert_eq!(s, 422, "{extra}");
    }
    let nested =
        json!({ "presence_id": id, "page": "history", "object": { "kind": "exchange", "id": 1, "title": "t" } });
    assert_eq!(w.call(&tess, "PUT", "/presence", Some(nested)).await.0, 422);
    // Nothing of that got in.
    let (_, v) = w.call(&alice, "GET", "/presence", None).await;
    assert!(v["rows"].as_array().unwrap().is_empty(), "{v}");
    assert!(!w.m.call(&alice, "GET", &w.url("/presence"), None).await.1.contains("SECRETVALUE"));
    // A good one still works.
    assert_eq!(w.put(&tess, &id, Some("issues"), None).await.0, 200);
}

// ---- who ----------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn viewers_agents_and_tokens_neither_appear_nor_see_anything() {
    let w = World::start().await;
    let (alice, tess, vic) = (w.session(&w.alice), w.session(&w.tess), w.session(&w.vic));
    let (agent, low, capture) =
        (Who::Token(w.tok_agent.clone()), Who::Token(w.tok_viewer.clone()), Who::Token(w.tok_capture.clone()));
    let tab = w.stream(&tess, "presence").await;
    w.put(&tess, &tab.presence_id().unwrap(), Some("findings"), None).await;
    w.until_rows(&alice, "shown", |r| row_of(r, "tess").is_some()).await;

    // The routes: 403 for each, for a viewer, an agent token, a viewer token and a capture token; 401 for nobody.
    for (name, who) in [("viewer", &vic), ("agent", &agent), ("viewer token", &low), ("capture token", &capture)] {
        for (method, body) in [("GET", None), ("PUT", Some(json!({ "presence_id": "pr_x", "page": "history" })))] {
            let (s, v) = w.call(who, method, "/presence", body).await;
            assert_eq!(s, 403, "{name} {method}: {v}");
            assert!(!v.to_string().contains("tess"), "{name}: a refusal names a person: {v}");
        }
        let (s, _) = w.call(who, "PUT", "/presence/settings", Some(json!({ "enabled": false }))).await;
        assert_eq!(s, 403, "{name} switches");
    }
    assert_eq!(w.call(&Who::Nobody, "GET", "/presence", None).await.0, 401);
    // A tester may not use the owner's switch.
    assert_eq!(w.call(&tess, "PUT", "/presence/settings", Some(json!({ "enabled": false }))).await.0, 403);

    // The topic: refused by name, absent from `all`, and a viewer's own stream never gets `hello` or a presence event.
    for (name, who) in [("viewer", &vic), ("agent", &agent), ("viewer token", &low)] {
        let (s, body) = w.m.call(who, "GET", &w.url("/events?topics=presence"), None).await;
        assert_eq!(s, 403, "{name}: {body}");
        let mut all = w.m.open_stream(who, &w.url("/events?topics=all")).await;
        let _ = all.read_until(|_| false, Duration::from_millis(1500)).await;
        let text = all.text();
        assert!(
            !text.contains("event: hello") && !text.contains("event: presence"),
            "{name} was sent presence: {text}"
        );
        assert!(!text.contains("presence_changed") && !text.contains("\"tess\""), "{name}: {text}");
    }
    // The rows of the owner never include a viewer or an agent, whatever they did.
    let (_, rows) = w.call(&alice, "GET", "/presence", None).await;
    assert_eq!(names(rows["rows"].as_array().unwrap()), ["tess"]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_demotion_to_viewer_takes_the_person_out_of_presence() {
    let w = World::start().await;
    let (alice, tess) = (w.session(&w.alice), w.session(&w.tess));
    let tab = w.stream(&tess, "presence").await;
    w.put(&tess, &tab.presence_id().unwrap(), Some("findings"), None).await;
    w.until_rows(&alice, "shown", |r| row_of(r, "tess").is_some()).await;
    let (s, v) =
        w.call(&alice, "PUT", &format!("/auth/members/{}", w.tess.id), Some(json!({ "role": "viewer" }))).await;
    assert_eq!(s, 200, "{v}");
    w.until_rows(&alice, "demoted", |r| row_of(r, "tess").is_none()).await;
    // And their new session, a viewer's, may not use it.
    assert_eq!(w.call(&w.session(&w.tess), "GET", "/presence", None).await.0, 403);
}

// ---- opt-out ----------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn opting_out_hides_a_person_at_once_and_makes_no_entry_for_new_streams() {
    let w = World::start().await;
    let (alice, tess) = (w.session(&w.alice), w.session(&w.tess));
    let mut watching = w.stream(&alice, "presence").await;
    let tab = w.stream(&tess, "presence").await;
    w.put(&tess, &tab.presence_id().unwrap(), Some("findings"), None).await;
    w.until_rows(&alice, "shown", |r| row_of(r, "tess").is_some()).await;

    // The preference is an account route, a session's only.
    let (s, v) = w.m.call(&tess, "PUT", "/api/v1/auth/preferences", Some(&json!({ "presence_share": false }))).await;
    assert_eq!((s, v.contains("\"presence_share\":false")), (200, true), "{v}");
    w.until_rows(&alice, "hidden by the opt-out", |r| row_of(r, "tess").is_none()).await;
    assert!(
        watching.read_until(|t| tess_events(t).iter().any(|e| e["views"] == json!([])), WAIT).await,
        "the opt-out was not announced as leaving: {}",
        watching.text()
    );
    let me = w.m.call(&tess, "GET", "/api/v1/auth/me", None).await.1;
    assert!(me.contains("\"presence_share\":false"), "{me}");
    // A new stream opens, says `null`, and nothing of tess is shown or sent.
    let mut again = w.m.open_stream(&tess, &w.url("/events?topics=presence")).await;
    assert!(again.read_until(has_hello, WAIT).await);
    assert_eq!(again.presence_id(), None, "hello carries null: {}", again.text());
    assert_eq!(again.events("hello")[0], json!({ "presence_id": null }));
    let (s, v) = w.call(&tess, "PUT", "/presence", Some(json!({ "presence_id": "pr_x", "page": "history" }))).await;
    assert_eq!(s, 404, "{v}");
    let (_, rows) = w.call(&alice, "GET", "/presence", None).await;
    assert!(row_of(rows["rows"].as_array().unwrap(), "tess").is_none());
    // The record is in the server's security log, with the account and the word, and nothing else.
    let log = w.m.accounts.security_log(50).unwrap();
    let rec = log.iter().find(|r| r.kind == "presence_pref_set").expect("a security record");
    assert_eq!((rec.detail.as_str(), rec.user_id.as_deref()), ("presence_share=off", Some(w.tess.id.as_str())));

    // Back on: the next stream is shown again.
    let (s, _) = w.m.call(&tess, "PUT", "/api/v1/auth/preferences", Some(&json!({ "presence_share": true }))).await;
    assert_eq!(s, 200);
    let back = w.stream(&tess, "presence").await;
    let id = back.presence_id().expect("an id again");
    assert_eq!(w.put(&tess, &id, Some("replay"), None).await.0, 200);
    w.until_rows(&alice, "shown again", |r| row_of(r, "tess").is_some()).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_preferences_route_is_a_sessions_own_and_refuses_what_it_does_not_know() {
    let w = World::start().await;
    let tess = w.session(&w.tess);
    let agent = Who::Token(w.tok_agent.clone());
    let (s, _) = w.m.call(&agent, "PUT", "/api/v1/auth/preferences", Some(&json!({ "presence_share": false }))).await;
    assert!(s == 401 || s == 403, "a token sets no preference: {s}");
    assert!(w.m.accounts.presence_share(&w.alice.id).unwrap());
    let (s, _) = w.m.call(&tess, "PUT", "/api/v1/auth/preferences", Some(&json!({ "presence_share": "no" }))).await;
    assert_eq!(s, 422);
    let (s, _) = w.m.call(&tess, "PUT", "/api/v1/auth/preferences", Some(&json!({ "theme": "dark" }))).await;
    assert_eq!(s, 422, "an unknown preference");
    let (s, v) = w.m.call(&tess, "PUT", "/api/v1/auth/preferences", Some(&json!({}))).await;
    assert_eq!((s, v.contains("\"presence_share\":true")), (200, true), "an empty change reads the preferences: {v}");
    let (s, _) = w.m.call(&Who::Nobody, "PUT", "/api/v1/auth/preferences", Some(&json!({}))).await;
    assert_eq!(s, 401);
    // A viewer may set their own too: it is theirs, and changes nothing of what they can see.
    let vic = w.session(&w.vic);
    let (s, _) = w.m.call(&vic, "PUT", "/api/v1/auth/preferences", Some(&json!({ "presence_share": false }))).await;
    assert_eq!(s, 200);
}

// ---- the owner's switch -------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_switch_turns_presence_off_for_the_whole_project() {
    let w = World::start().await;
    let (alice, tess, tom) = (w.session(&w.alice), w.session(&w.tess), w.session(&w.tom));
    let (_, v) = w.call(&alice, "GET", "/presence", None).await;
    assert_eq!((v["enabled"].as_bool(), v["set"].clone()), (Some(true), Value::Null), "on by default: {v}");
    let tab = w.stream(&tess, "presence").await;
    w.put(&tess, &tab.presence_id().unwrap(), Some("findings"), None).await;
    let mut tom_tab = w.stream(&tom, "presence").await;
    w.until_rows(&alice, "shown", |r| row_of(r, "tess").is_some()).await;

    let (s, v) = w.call(&alice, "PUT", "/presence/settings", Some(json!({ "enabled": false }))).await;
    assert_eq!((s, v["enabled"].as_bool(), v["set"].as_bool()), (200, Some(false), Some(false)), "{v}");
    let (_, v) = w.call(&tess, "GET", "/presence", None).await;
    assert_eq!((v["enabled"].as_bool(), v["rows"].as_array().map(Vec::len)), (Some(false), Some(0)), "{v}");
    // Everyone shown was told they left, and the old ids are gone.
    assert!(
        tom_tab.read_until(|t| tess_events(t).iter().any(|e| e["views"] == json!([])), WAIT).await,
        "{}",
        tom_tab.text()
    );
    assert_eq!(w.put(&tess, &tab.presence_id().unwrap(), Some("history"), None).await.0, 404);
    // A stream still opens, says `null`, makes no entry.
    let mut off = w.m.open_stream(&tom, &w.url("/events?topics=presence,findings")).await;
    assert!(off.read_until(has_hello, WAIT).await);
    assert_eq!(off.events("hello")[0], json!({ "presence_id": null }));
    assert_eq!(
        w.call(&tom, "PUT", "/presence", Some(json!({ "presence_id": "pr_x", "page": "history" }))).await.0,
        404
    );
    // The switch is in the project's audit chain with the owner (and no presence update ever is).
    let svc = w.m.service(&w.project).await;
    let records = svc.store_handle().read(|s| s.audit_records()).unwrap();
    let set: Vec<_> = records.iter().filter(|r| r.action == "presence_project_set").collect();
    assert_eq!(set.len(), 1);
    assert_eq!(set[0].user_id.as_deref(), Some(w.alice.id.as_str()));
    assert!(records.iter().filter(|r| r.action.contains("presence")).count() == 1);

    // On again: new streams are shown.
    let (s, v) = w.call(&alice, "PUT", "/presence/settings", Some(json!({ "enabled": true }))).await;
    assert_eq!((s, v["enabled"].as_bool()), (200, Some(true)), "{v}");
    let back = w.stream(&tess, "presence").await;
    assert!(back.presence_id().is_some());
    svc.audit_verify().unwrap();
}

// ---- limits -------------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn updates_are_rate_limited_and_a_person_has_eight_streams_at_most() {
    let w = World::start().await;
    let tess = w.session(&w.tess);
    let tab = w.stream(&tess, "presence").await;
    let id = tab.presence_id().unwrap();
    // Two updates a second for a tab: of a quick burst, some are refused with 429 and a code, the first two never.
    let mut answers = Vec::new();
    for page in ["history", "findings", "replay", "issues", "organizer", "scans"] {
        answers.push(w.put(&tess, &id, Some(page), None).await);
    }
    assert_eq!((answers[0].0, answers[1].0), (200, 200), "{answers:?}");
    let refused: Vec<_> = answers.iter().filter(|(s, _)| *s == 429).collect();
    assert!(!refused.is_empty() && refused.iter().all(|(_, v)| v["code"] == "presence_rate"), "{answers:?}");

    // Eight streams for one person; the ninth is a 429 with its own code.
    let mut tabs = vec![tab];
    for _ in 1..8 {
        tabs.push(w.stream(&tess, "presence").await);
    }
    assert!(tabs.iter().all(|t| t.presence_id().is_some()));
    let (s, body) = w.m.call(&tess, "GET", &w.url("/events?topics=presence"), None).await;
    assert_eq!(s, 429, "{body}");
    assert!(body.contains("presence_streams"), "{body}");
    // A ninth tab that only implies presence (`all`, what the web UI opens) keeps its live updates: it is just not shown.
    let mut implied = w.m.open_stream(&tess, &w.url("/events?topics=all")).await;
    assert!(implied.read_until(has_hello, WAIT).await, "{}", implied.text());
    assert_eq!((implied.status(), implied.presence_id()), (200, None));
    drop(implied);
    // Another person is unaffected, and a stream that closes gives its place back.
    let other = w.stream(&w.session(&w.tom), "presence").await;
    assert!(other.presence_id().is_some());
    tabs.pop();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let (s, _) = w.m.call(&tess, "GET", &w.url("/events?topics=presence"), None).await;
        if s == 200 {
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "the place was never given back");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

// ---- the stream itself ----------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_stream_that_asks_for_presence_makes_an_entry_and_the_legacy_stream_is_unchanged() {
    let w = World::start().await;
    let (alice, tess) = (w.session(&w.alice), w.session(&w.tess));
    // No topics (the legacy stream) and other topics make no entry and send no `hello`.
    let mut legacy = w.m.open_stream(&tess, &w.url("/events")).await;
    let mut findings = w.m.open_stream(&tess, &w.url("/events?topics=findings")).await;
    let _ = legacy.read_until(|t| t.contains("event: counters"), WAIT).await;
    let _ = findings.read_until(|_| false, Duration::from_millis(800)).await;
    assert!(!legacy.has_hello() && !findings.has_hello());
    let (_, v) = w.call(&alice, "GET", "/presence", None).await;
    assert!(v["rows"].as_array().unwrap().is_empty());
    // `topics=all` includes presence for an owner or tester: the `hello` comes first.
    let all = w.stream(&tess, "all").await;
    assert!(all.presence_id().is_some());
    assert!(all.text().find("event: hello").unwrap() < all.text().find("event: presence").unwrap_or(usize::MAX));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_presence_routes_work_under_the_project_prefix_and_the_default_form() {
    let w = World::start().await;
    let alice = w.session(&w.alice);
    let (s, v) = w.m.call(&alice, "GET", "/api/v1/presence", None).await;
    assert_eq!(s, 200, "{v}");
    let (s, _) = w.m.call(&alice, "GET", &w.url("/presence"), None).await;
    assert_eq!(s, 200);
}
