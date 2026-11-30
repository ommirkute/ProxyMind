//! ADR-0023 step 3: the project host. Lazy open, LRU close and reopen with state kept, `503 busy` when every slot is in
//! use, idle close and residency, a membership check before anything opens, the per-project home and trust table, an
//! existing single-project server registered in place under its id, and the noisy-neighbour bound (a heavy search in
//! one project does not stall another).

mod multi;

use std::sync::Arc;
use std::time::{Duration, Instant};

use multi::{Multi, PW, ROE, Who, seed_actor, uniform_404};
use pm_accounts::{HostLimits, Role};
use pm_api::HostError;
use pm_service::pm_store::{NewExchange, Store};
use pm_service::{Every, ScanSchedule, ScanTaskRequest};
use serde_json::json;

fn limits(max_open: usize, idle_secs: u64) -> HostLimits {
    HostLimits { max_open_projects: max_open, idle_close_secs: idle_secs, ..Default::default() }
}

fn exchange(host: &str, i: usize, body: &str) -> NewExchange {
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
        response: Some(format!("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n{body}").into_bytes()),
        ..Default::default()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lru_close_and_reopen_keep_state() {
    let m = Multi::start(limits(2, 3600)).await;
    let alice = m.user("alice");
    let (p1, p2, p3) = (m.project("one", &alice), m.project("two", &alice), m.project("three", &alice));
    assert!(m.host.open_ids().is_empty(), "nothing is open until it is asked for");

    // State written in project one: an exchange, a finding, a note.
    {
        let lease = m.host.get(&p1).await.unwrap();
        let svc = lease.service().clone();
        let actor = seed_actor(&svc);
        let ids = svc.store_handle().write(|s| s.insert_exchanges(&[exchange("one.example", 1, "hello")])).unwrap();
        svc.organizer_add(&actor, ids[0], "keep this").unwrap();
        svc.model_snapshot_save(&actor, "before").unwrap();
    }
    let weak = Arc::downgrade(&m.host.get(&p1).await.unwrap().service().clone());
    // Opening two more closes the least recently used idle project, which is p1.
    drop(m.host.get(&p2).await.unwrap());
    drop(m.host.get(&p3).await.unwrap());
    let mut open = m.host.open_ids();
    open.sort();
    let mut want = vec![p2.clone(), p3.clone()];
    want.sort();
    assert_eq!(open, want, "the cap is 2, and p1 was the least recently used");
    assert!(weak.upgrade().is_none(), "a closed project frees its Service");
    // The catalogue cached what it knew when p1 closed.
    let row = m.accounts.get_project(&p1).unwrap().unwrap();
    assert_eq!(row.exchange_count, 1);
    assert!(row.size_bytes > 0, "the file's size is cached");

    // Reopened, it has everything.
    let lease = m.host.get(&p1).await.unwrap();
    let svc = lease.service().clone();
    assert_eq!(svc.counters().unwrap().exchanges, 1);
    let actor = seed_actor(&svc);
    assert_eq!(svc.organizer_list(&actor, None).unwrap().len(), 1);
    assert_eq!(svc.model_snapshot_list().unwrap().len(), 1);
    assert_eq!(m.host.open_ids().len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn busy_when_every_slot_is_in_use() {
    let m = Multi::start(limits(2, 3600)).await;
    let alice = m.user("alice");
    let (p1, p2, p3) = (m.project("one", &alice), m.project("two", &alice), m.project("three", &alice));
    let (l1, l2) = (m.host.get(&p1).await.unwrap(), m.host.get(&p2).await.unwrap());
    assert_eq!(m.host.get(&p3).await.err(), Some(HostError::Busy));
    // Over HTTP: a member gets 503 with a hint to come back, and nothing was closed.
    let who = m.session_of(&alice);
    let (status, body) = m.call(&who, "GET", &format!("/api/v1/projects/{p3}/status"), None).await;
    assert_eq!(status, 503, "{body}");
    assert!(body.contains("\"busy\""), "{body}");
    assert_eq!(m.host.open_ids().len(), 2);
    // A project that is open is served whatever the cap.
    let (status, _) = m.call(&who, "GET", &format!("/api/v1/projects/{p1}/status"), None).await;
    assert_eq!(status, 200);
    // A stream pins too: let go of one lease, hold a stream on the other.
    drop(l1);
    drop(l2);
    let stream = {
        let w = m.session_of(&alice);
        let port = m.port;
        let p = p1.clone();
        let m2 = &m;
        tokio::join!(
            async {
                m2.call_for(
                    &w,
                    "GET",
                    &format!("/api/v1/projects/{p}/events?topics=all"),
                    None,
                    Duration::from_millis(1500),
                    true,
                )
                .await
            },
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                // While the stream is open p1 is pinned: p2 is the one that closes for p3.
                let l3 = m.host.get(&p3).await;
                let _ = port;
                (l3.is_ok(), m.host.open_ids())
            }
        )
    };
    let (opened, open) = stream.1;
    assert!(opened, "a slot was found: the project nobody holds closed");
    assert!(open.contains(&p1) && open.contains(&p3) && !open.contains(&p2), "{open:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn idle_projects_close_and_resident_ones_do_not() {
    let m = Multi::start(limits(8, 3600)).await;
    let alice = m.user("alice");
    let (plain, scheduled, held) =
        (m.project("plain", &alice), m.project("scheduled", &alice), m.project("held", &alice));
    for id in [&plain, &scheduled, &held] {
        drop(m.host.get(id).await.unwrap());
    }
    // An enabled schedule makes a project resident.
    {
        let svc = m.service(&scheduled).await;
        let actor = seed_actor(&svc);
        svc.schedule_save(
            &actor,
            ScanSchedule {
                name: "nightly".into(),
                every: Every::Daily { at: "02:00".into() },
                request: ScanTaskRequest { url: "http://127.0.0.1:9/".into(), ..Default::default() },
                enabled: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert!(svc.resident());
    }
    let lease = m.host.get(&held).await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    m.host.sweep(Duration::from_millis(100)).await;
    let open = m.host.open_ids();
    assert!(!open.contains(&plain), "nothing needed it: it closed");
    assert!(open.contains(&scheduled), "an enabled schedule keeps it open");
    assert!(open.contains(&held), "a lease keeps it open");
    // The catalogue knows, so a restart opens it without a request.
    assert!(m.accounts.get_project(&scheduled).unwrap().is_some());
    drop(lease);
    m.host.sweep(Duration::ZERO).await;
    let open = m.host.open_ids();
    assert!(!open.contains(&held), "once let go it closes");
    assert!(open.contains(&scheduled));
    // Shutting the host down closes what is left, and the catalogue then says the schedule makes it resident.
    let reports = m.host.shutdown().await;
    assert_eq!(reports.len(), 1);
    assert!(m.accounts.get_project(&scheduled).unwrap().unwrap().resident);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_non_member_never_causes_a_project_to_open() {
    let m = Multi::start(limits(4, 3600)).await;
    let (alice, carol) = (m.user("alice"), m.user("carol"));
    let p = m.project("one", &alice);
    let who = m.session_of(&carol);
    for path in
        [format!("/api/v1/projects/{p}/status"), format!("/api/v1/projects/{p}/events"), "/api/v1/status".into()]
    {
        let (status, body) = m.call(&who, "GET", &path, None).await;
        assert!(matches!(status, 403 | 404), "{path}: {status} {body}");
        if path.contains("/projects/") {
            assert!(uniform_404(&body), "{path}: {body}");
        }
    }
    let token_for_nobody = Who::Token("pm3_agent_0000000000000000000000000000000000000000000000000000".into());
    let (status, _) = m.call(&token_for_nobody, "GET", &format!("/api/v1/projects/{p}/status"), None).await;
    assert_eq!(status, 401);
    assert!(m.host.open_ids().is_empty(), "nothing was opened for anyone who may not use it");
    // The owner opens it, and the legacy form needs a default project.
    let who = m.session_of(&alice);
    assert_eq!(m.call(&who, "GET", &format!("/api/v1/projects/{p}/status"), None).await.0, 200);
    assert_eq!(m.host.open_ids(), vec![p.clone()]);
    let (status, body) = m.call(&who, "GET", "/api/v1/status", None).await;
    assert_eq!((status, body.contains("\"project\"")), (200, true), "the first project made is the default: {body}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hosted_project_has_its_own_home_and_its_trust_in_the_server_table() {
    let m = Multi::start(limits(4, 3600)).await;
    let alice = m.user("alice");
    let p = m.project("one", &alice);
    let row = m.accounts.project_trust(&p).unwrap().expect("a project this server made is trusted");
    assert_eq!((row.basis.as_str(), row.by.as_str()), ("created", "human:alice"));
    let svc = m.service(&p).await;
    assert!(!svc.safe_mode(), "created here means trusted");
    assert!(svc.hosted());
    let dir = m.home.join("projects").join(&p);
    assert!(dir.join("project.pmproj").exists());
    assert!(dir.join("home").is_dir(), "the project's own home");
    // A person confirming the digest writes the server's table, not a file.
    svc.trust_confirm(&seed_actor(&svc), &Default::default()).unwrap();
    assert!(!dir.join("home").join("project-trust.json").exists());
    assert!(!m.home.join("project-trust.json").exists());
    assert_eq!(m.accounts.project_trust(&p).unwrap().unwrap().basis, "confirmed");
    // The audit chain of the project is keyed with a key of its own.
    let key = pm_accounts::ServerKey::from_bytes([9; 32]);
    assert_ne!(
        key.derive_for(pm_accounts::KeyPurpose::AuditChain, &p),
        key.derive(pm_accounts::KeyPurpose::AuditChain)
    );
    svc.audit_system("check", json!({})).unwrap();
    assert!(svc.audit_verify().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_that_served_one_project_registers_it_in_place_under_its_id() {
    let m = Multi::start(limits(4, 3600)).await;
    let alice = m.user("alice");
    // The project as `serve --project FILE` used to find it: a file with an id, rules, a record of trust in the
    // install's home folder, and a membership filed under its id.
    let dir = multi::TempDir::new("legacy");
    let (file, install_home) = (dir.0.join("engagement.pmproj"), dir.0.join("install"));
    std::fs::create_dir_all(&install_home).unwrap();
    let id = {
        let svc = pm_service::Service::new(
            Store::open(&file).unwrap(),
            pm_service::pm_policy::Policy::new(pm_service::pm_policy::Roe::parse(ROE).unwrap()),
        )
        .unwrap();
        // The rules are saved in the file, as `roe use` does.
        svc.store_handle().write(|s| s.set_setting(pm_service::ROE_SETTING, ROE)).unwrap();
        svc.attach_trust_home(install_home.clone());
        let id = svc.project_id().unwrap();
        assert!(install_home.join("project-trust.json").exists(), "the old server trusted what it created");
        id
    };
    m.accounts.set_membership(&m.admin.id, &id, &alice.id, Role::Owner).unwrap();

    let p = pm_api::host::register_external(&m.accounts, &file, Some(&install_home)).unwrap();
    assert_eq!(p.id, id, "registered in place under its current id");
    assert_eq!(p.path_kind, pm_accounts::PathKind::External);
    assert_eq!(m.accounts.default_project().unwrap().as_deref(), Some(id.as_str()));
    assert_eq!(m.accounts.members_of_project(&id).unwrap().len(), 1, "the membership survived");
    let trust = m.accounts.project_trust(&id).unwrap().expect("the trust record moved into the table");
    assert_eq!(trust.basis, "created");
    // A second start registers nothing new.
    assert_eq!(pm_api::host::register_external(&m.accounts, &file, Some(&install_home)).unwrap(), p);
    assert_eq!(m.accounts.list_projects().unwrap().len(), 1);
    // It opens as the default project, trusted (no confirmation needed), and a request finds it.
    let svc = m.service(&id).await;
    assert!(!svc.safe_mode());
    let who = m.session_of(&alice);
    assert_eq!(m.call(&who, "GET", "/api/v1/status", None).await.0, 200);
    assert_eq!(m.call(&who, "GET", &format!("/api/v1/projects/{id}/status"), None).await.0, 200);
    let (_, list) = m.call(&who, "GET", "/api/v1/projects", None).await;
    let list: serde_json::Value = serde_json::from_str(&list).unwrap();
    assert_eq!((list[0]["id"].as_str(), list[0]["default"].as_bool()), (Some(id.as_str()), Some(true)));
    // Nothing of the install's home was written to, and the project's home is under the server home.
    assert!(m.home.join("projects").join(&id).join("home").is_dir());
    let _ = PW;
}

/// The noisy-neighbour bound (F-25), stated: while project A runs a search over its whole history (a regular
/// expression over `SEARCH_ROWS` exchanges of about 2 KiB), simple requests to project B keep being answered:
/// **B's `GET /status` has a 95th percentile under 200 ms** (and every answer is a 200). Searches run on the blocking
/// pool, so one project's heavy search holds a blocking thread and not an async worker another project needs.
const SEARCH_ROWS: usize = 12_000;
const BOUND_P95: Duration = Duration::from_millis(200);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_heavy_search_in_one_project_does_not_stall_another() {
    let m = Multi::start(limits(4, 3600)).await;
    let (alice, bob) = (m.user("alice"), m.user("bob"));
    let (a, b) = (m.project("heavy", &alice), m.project("quiet", &bob));
    {
        let svc = m.service(&a).await;
        let filler = "lorem ipsum dolor sit amet ".repeat(80);
        for chunk in (0..SEARCH_ROWS).collect::<Vec<_>>().chunks(500) {
            let rows: Vec<NewExchange> = chunk.iter().map(|i| exchange("heavy.example", *i, &filler)).collect();
            svc.store_handle().write(|s| s.insert_exchanges(&rows)).unwrap();
        }
    }
    let (wa, wb) = (m.session_of(&alice), m.session_of(&bob));
    // B is open and warm before the measurement.
    assert_eq!(m.call(&wb, "GET", &format!("/api/v1/projects/{b}/status"), None).await.0, 200);
    let req =
        json!({ "query": "(dolor|zzzz)[a-z ]{200}zzz$", "regex": true, "max_scan": 50_000, "part": "response_body" });
    let search_path = format!("/api/v1/projects/{a}/search");
    let searches = tokio::spawn({
        let port = m.port;
        async move {
            let started = Instant::now();
            let mut out = Vec::new();
            for _ in 0..2 {
                out.push(raw(port, &wa, "POST", &search_path, Some(&req)).await);
            }
            (started.elapsed(), out)
        }
    });
    let mut times = Vec::new();
    let mut statuses = Vec::new();
    let begun = Instant::now();
    while !searches.is_finished() && begun.elapsed() < Duration::from_secs(120) {
        let t = Instant::now();
        let (status, _) = m.call(&wb, "GET", &format!("/api/v1/projects/{b}/status"), None).await;
        times.push(t.elapsed());
        statuses.push(status);
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (search_took, answers) = searches.await.unwrap();
    for (status, body) in &answers {
        assert_eq!(*status, 200, "{body}");
    }
    assert!(times.len() >= 10, "the search was over before B was measured ({search_took:?}): grow SEARCH_ROWS");
    assert!(statuses.iter().all(|s| *s == 200), "{statuses:?}");
    times.sort();
    let p95 = times[(times.len() * 95 / 100).min(times.len() - 1)];
    eprintln!(
        "isolation bound: A's two searches took {search_took:?} over {SEARCH_ROWS} exchanges; B answered {} requests, p50 {:?}, p95 {p95:?}, max {:?}",
        times.len(),
        times[times.len() / 2],
        times[times.len() - 1]
    );
    assert!(p95 < BOUND_P95, "B's p95 was {p95:?} while A searched (bound {BOUND_P95:?})");
}

async fn raw(port: u16, who: &Who, method: &str, path: &str, body: Option<&serde_json::Value>) -> (u16, String) {
    // `Multi::call` needs the harness; this is the same request from a spawned task.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let Who::Session(s) = who else { unreachable!() };
    let body = body.map(ToString::to_string).unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\nCookie: pm_session={s}\r\nX-ProxyMind: 1\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(120), c.read_to_end(&mut buf)).await;
    let text = String::from_utf8_lossy(&buf).to_string();
    let status = text.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
    (status, text.split_once("\r\n\r\n").map(|(_, b)| b.to_string()).unwrap_or_default())
}

/// F-25 (ADR-0023 step 9): a caller that goes away while its project is being opened must not take a slot with it.
/// The request future of a client that disconnects is dropped by the server; the open used to be part of that future,
/// so a drop between "slot reserved" and "project open" left the reservation behind for good, and a member could use
/// up `max_open_projects` with requests they abandon.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_dropped_while_its_project_opens_leaves_no_slot_behind() {
    let m = Multi::start(limits(1, 3600)).await;
    let alice = m.user("alice");
    let (p1, p2) = (m.project("one", &alice), m.project("two", &alice));
    // Give up on the open at every moment from "just started" to "done": some of these land in the middle of it.
    for ms in (0..=160).step_by(2) {
        let _ = tokio::time::timeout(Duration::from_millis(ms), m.host.get(&p1)).await;
    }
    // Whatever was left half done finishes by itself.
    tokio::time::sleep(Duration::from_millis(500)).await;
    // One slot in all: if a reservation leaked, nothing can close to make room and this is `Busy`.
    let l2 = m.host.get(&p2).await.expect("a slot is free: the one the abandoned opens used was given back");
    assert_eq!(l2.id(), p2);
    drop(l2);
    drop(m.host.get(&p1).await.expect("and back again"));
    assert_eq!(m.host.open_ids().len(), 1);
}

/// F-25: a body that stops arriving is cut after the idle time, and its request slot comes back. Before, a member (or
/// the holder of a stolen capture token) could hold every request slot of a project with requests that announce a body
/// and never send it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_body_that_stalls_gives_its_slot_back() {
    let mut l = limits(4, 3600);
    l.max_inflight_requests = 2;
    let m = Multi::start_with(l, |cfg| cfg.request_body_idle = Duration::from_millis(800)).await;
    let alice = m.user("alice");
    let p = m.project("one", &alice);
    let who = m.session_of(&alice);
    let Who::Session(cookie) = &who else { unreachable!() };
    // Two connections announce a body and send none: both slots are taken.
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut stalled = Vec::new();
    for _ in 0..2 {
        let req = format!(
            "POST /api/v1/projects/{p}/organizer HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nCookie: pm_session={cookie}\r\nX-ProxyMind: 1\r\nOrigin: http://127.0.0.1:{port}\r\nContent-Type: application/json\r\nContent-Length: 100\r\n\r\n{{",
            port = m.port
        );
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", m.port)).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        stalled.push(c);
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    let (status, body) = m.call(&who, "GET", &format!("/api/v1/projects/{p}/status"), None).await;
    assert_eq!(status, 503, "every request slot is held by a stalled upload: {body}");
    assert!(body.contains("busy"), "{body}");
    // The idle time passes: the stalled requests end with an error answer, and the project serves again.
    for c in &mut stalled {
        let mut buf = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut buf)).await;
        let text = String::from_utf8_lossy(&buf);
        assert!(text.starts_with("HTTP/1.1 4"), "a stalled body ends with a client error, not a hang: {text}");
    }
    let (status, body) = m.call(&who, "GET", &format!("/api/v1/projects/{p}/status"), None).await;
    assert_eq!(status, 200, "{body}");
}
