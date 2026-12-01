//! ADR-0023 step 4: the project lifecycle. Create (API), list (memberships only, and the administrator's metadata view),
//! rename, archive and unarchive, suspend, delete with a trash, the state machine finishing at the next start, quotas
//! and the free-disk watermark, daily backups and restore at the console, "the person who vouched must still be a
//! member", and the caps on scan tasks. Real files under a temporary server home, the real router on a real socket.

mod multi;

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use multi::{Multi, ROE, Who, seed_actor, uniform_404};
use pm_accounts::{CONSOLE, HostLimits, Role};
use pm_service::pm_store::Store;
use pm_service::{Delivery, Event, Every, ScanSchedule, ScanTaskRequest};
use serde_json::{Value, json};

fn limits() -> HostLimits {
    HostLimits { max_open_projects: 8, idle_close_secs: 3600, ..Default::default() }
}

async fn start() -> Multi {
    Multi::start_with(limits(), |c| c.maintenance_every = Duration::from_secs(3600)).await
}

fn url(project: &str, rest: &str) -> String {
    format!("/api/v1/projects/{project}{rest}")
}

fn json_of(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("not JSON ({e}): {body}"))
}

/// Polls until `f` is true (15 s at most).
async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..600 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// Some incompressible text of `n` characters, different for each `seed`.
fn noise(seed: u64, n: usize) -> String {
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            char::from(b'a' + ((x >> 24) % 26) as u8)
        })
        .collect()
}

async fn put(m: &Multi, who: &Who, p: &str, k: &str) -> (u16, String) {
    m.call(who, "PUT", &url(p, &format!("/ui/{k}")), Some(&json!({ "v": noise(5, 200_000) }))).await
}

fn state_of(m: &Multi, id: &str) -> Option<String> {
    m.accounts.get_project(id).unwrap().map(|p| p.state)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_list_shows_only_memberships_and_an_administrator_sees_names_and_sizes_never_content() {
    let m = start().await;
    let (alice, bob, carol) = (m.user("alice"), m.user("bob"), m.user("carol"));
    let (a, b) = (m.project("Acme", &alice), m.project("Bravo", &bob));
    m.member(&b, &bob, &alice, Role::Viewer);
    let ids = |body: &str| -> Vec<String> {
        json_of(body).as_array().unwrap().iter().map(|p| p["id"].as_str().unwrap().to_string()).collect()
    };
    let (status, body) = m.call(&m.session_of(&alice), "GET", "/api/v1/projects", None).await;
    assert_eq!(status, 200, "{body}");
    let mut want = vec![a.clone(), b.clone()];
    want.sort();
    let mut got = ids(&body);
    got.sort();
    assert_eq!(got, want, "alice is in two projects");
    let (_, body) = m.call(&m.session_of(&bob), "GET", "/api/v1/projects", None).await;
    assert_eq!(ids(&body), vec![b.clone()]);
    for who in [m.session_of(&carol), m.session_of(&m.admin)] {
        let (_, body) = m.call(&who, "GET", "/api/v1/projects", None).await;
        assert!(ids(&body).is_empty(), "a person who is in no project, an administrator included, lists none: {body}");
    }
    // The administrator's view: metadata only.
    let admin = m.session_of(&m.admin);
    let (status, body) = m.call(&admin, "GET", "/api/v1/admin/projects", None).await;
    assert_eq!(status, 200, "{body}");
    let rows = json_of(&body);
    assert_eq!(rows.as_array().unwrap().len(), 2);
    let acme = rows.as_array().unwrap().iter().find(|r| r["id"] == json!(a)).unwrap();
    assert_eq!(acme["name"], "Acme");
    assert_eq!(acme["owners"], json!(["alice"]));
    assert_eq!(acme["state"], "active");
    let mut keys: Vec<&str> = acme.as_object().unwrap().keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "created_at",
            "default",
            "id",
            "last_activity",
            "last_backup_at",
            "max_bytes",
            "name",
            "owners",
            "quota_level",
            "size_bytes",
            "state"
        ],
        "no counters, no content"
    );
    // Not for a member, and not for a token.
    let (status, body) = m.call(&m.session_of(&alice), "GET", "/api/v1/admin/projects", None).await;
    assert_eq!(status, 403, "{body}");
    assert_eq!(json_of(&body)["code"], "server_admin_required");
    let token = Who::Token(m.token(&alice, &a, "claude", Role::Tester));
    assert_eq!(m.call(&token, "GET", "/api/v1/admin/projects", None).await.0, 403);
    assert_eq!(m.call(&Who::Nobody, "GET", "/api/v1/admin/projects", None).await.0, 401);
    assert_eq!(m.call(&admin, "GET", &url(&a, "/status"), None).await.0, 404, "an administrator is not a member");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_creates_a_project_and_names_its_first_owner() {
    let m = Multi::start_with(HostLimits { max_projects: 2, ..limits() }, |c| {
        c.maintenance_every = Duration::from_secs(3600);
    })
    .await;
    let (alice, carol) = (m.user("alice"), m.user("carol"));
    let admin = m.session_of(&m.admin);
    let body = json!({ "name": "  Engagement 12 ", "owner": "Alice", "roe": ROE });
    let (status, text) = m.call(&admin, "POST", "/api/v1/projects", Some(&body)).await;
    assert_eq!(status, 201, "{text}");
    let made = json_of(&text);
    let id = made["id"].as_str().unwrap().to_string();
    assert_eq!((made["name"].as_str(), made["owners"].clone()), (Some("Engagement 12"), json!(["alice"])));
    assert_eq!(made["max_bytes"], 10i64 * 1024 * 1024 * 1024);
    // Alice owns it and can use it; the administrator, who named her, is not a member.
    let who = m.session_of(&alice);
    assert_eq!(m.call(&who, "GET", &url(&id, "/status"), None).await.0, 200);
    let (_, list) = m.call(&who, "GET", "/api/v1/projects", None).await;
    assert_eq!(json_of(&list)[0]["role"], "owner");
    assert_eq!(m.call(&admin, "GET", &url(&id, "/status"), None).await.0, 404);
    // It is trusted (this server made it) and its own chain says who made it, first.
    let svc = m.service(&id).await;
    assert!(!svc.safe_mode());
    let chain = svc.store_handle().read(|s| s.audit_records()).unwrap();
    let first = chain.first().expect("the chain has a first record");
    assert_eq!(first.action, "project_created", "{chain:?}");
    assert!(first.detail.contains("alice"), "{}", first.detail);
    assert!(m.accounts.security_log(50).unwrap().iter().any(|l| l.kind == "project_created" && l.detail.contains(&id)));
    // Not by anyone else; refusals leave nothing behind.
    for who in [m.session_of(&alice), m.session_of(&carol)] {
        let (status, text) = m.call(&who, "POST", "/api/v1/projects", Some(&body)).await;
        assert_eq!(status, 403, "{text}");
    }
    let before = m.accounts.list_projects().unwrap().len();
    for (bad, want) in [
        (json!({ "name": "x", "roe": "not: [valid" }), 400),
        (json!({ "name": "x", "roe": "version: 1\nscope:\n  include: []\n" }), 400),
        (json!({ "name": "", "roe": ROE }), 400),
        (json!({ "name": "x", "owner": "nobody", "roe": ROE }), 404),
    ] {
        let (status, text) = m.call(&admin, "POST", "/api/v1/projects", Some(&bad)).await;
        assert_eq!(status, want, "{bad}: {text}");
    }
    assert_eq!(m.accounts.list_projects().unwrap().len(), before);
    assert_eq!(std::fs::read_dir(m.home.join("projects")).unwrap().count(), before, "no stray directory");
    // The administrator makes one for themselves by leaving the owner out; the third hits the server's limit.
    let (status, text) = m.call(&admin, "POST", "/api/v1/projects", Some(&json!({ "name": "mine", "roe": ROE }))).await;
    assert_eq!(status, 201, "{text}");
    assert_eq!(json_of(&text)["owners"], json!(["root"]));
    let (status, text) =
        m.call(&admin, "POST", "/api/v1/projects", Some(&json!({ "name": "third", "roe": ROE }))).await;
    assert_eq!((status, json_of(&text)["code"].as_str()), (409, Some("project_limit")), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_owner_renames_archives_and_unarchives_with_a_fresh_sign_in_and_archive_stops_schedules() {
    let m = start().await;
    let (alice, bob, carol) = (m.user("alice"), m.user("bob"), m.user("carol"));
    let p = m.project("Acme", &alice);
    m.member(&p, &alice, &bob, Role::Tester);
    m.member(&p, &alice, &carol, Role::Viewer);
    let token = Who::Token(m.token(&alice, &p, "claude", Role::Tester));
    // A schedule makes the project resident: it must be open, and archive must stop it.
    let svc = m.service(&p).await;
    svc.schedule_save(
        &seed_actor(&svc),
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
    let weak = Arc::downgrade(&svc);
    drop(svc);
    let owner = m.session_of(&alice);

    // Rename: the owner only; the new name shows everywhere.
    for (who, want) in [(m.session_of(&bob), 403), (m.session_of(&carol), 403)] {
        let (status, text) = m.call(&who, "PATCH", &url(&p, "/project"), Some(&json!({ "name": "Nope" }))).await;
        assert_eq!(status, want, "{text}");
    }
    assert_eq!(m.call(&token, "PATCH", &url(&p, "/project"), Some(&json!({ "name": "Nope" }))).await.0, 403);
    let (status, text) = m.call(&owner, "PATCH", &url(&p, "/project"), Some(&json!({ "name": " Acme 2027 " }))).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(json_of(&text)["name"], "Acme 2027");
    assert_eq!(m.accounts.get_project(&p).unwrap().unwrap().name, "Acme 2027");
    // A sign-in that is no longer fresh is asked to sign in again; nothing changed.
    m.clock.advance(3 * 3600);
    let (status, text) = m.call(&owner, "PATCH", &url(&p, "/project"), Some(&json!({ "name": "Stale" }))).await;
    assert_eq!((status, json_of(&text)["code"].as_str()), (403, Some("fresh_login_required")), "{text}");
    let owner = m.session_of(&alice);
    let token = Who::Token(m.token(&alice, &p, "claude2", Role::Tester));

    // Archive: a person who confirms; a token and a tester cannot.
    let body = json!({ "confirm": true });
    assert_eq!(m.call(&m.session_of(&bob), "POST", &url(&p, "/project/archive"), Some(&body)).await.0, 403);
    assert_eq!(m.call(&token, "POST", &url(&p, "/project/archive"), Some(&body)).await.0, 403);
    assert_eq!(m.call(&owner, "POST", &url(&p, "/project/archive"), Some(&json!({ "confirm": false }))).await.0, 400);
    assert_eq!(m.call(&owner, "POST", &url(&p, "/project/archive"), Some(&json!({}))).await.0, 422);
    assert_eq!(state_of(&m, &p).as_deref(), Some("active"));
    let (status, text) = m.call(&owner, "POST", &url(&p, "/project/archive"), Some(&body)).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(json_of(&text)["state"], "archived");
    // At once: nobody opens it, whoever asks, and the answer is the uniform 404.
    let (status, text) = m.call(&owner, "GET", &url(&p, "/status"), None).await;
    assert!(status == 404 && uniform_404(&text), "{status} {text}");
    // A token of a project that is not active is no token at all (`401`, as one that never existed).
    assert_eq!(m.call(&token, "GET", &url(&p, "/status"), None).await.0, 401);
    until("the archived project closes", || m.host.open_ids().is_empty() && weak.upgrade().is_none()).await;
    // It stays listed, with its state, and its schedules do not run (nothing has it open to run them).
    let (_, list) = m.call(&owner, "GET", "/api/v1/projects", None).await;
    assert_eq!(json_of(&list)[0]["state"], "archived");
    m.host.sweep(Duration::ZERO).await;
    assert!(m.host.open_ids().is_empty(), "an archived project is not resident: nothing reopens it");
    let (status, _) = m.call(&owner, "POST", &url(&p, "/project/archive"), Some(&body)).await;
    assert_eq!(status, 404, "an archived project is not served, an archive request included");
    // The chain was told before it closed, and the security log has it.
    assert!(m.accounts.security_log(50).unwrap().iter().any(|l| l.kind == "project_archived" && l.detail.contains(&p)));

    // Unarchive: the owner, on a project that is not open; it comes back with its schedule.
    assert_eq!(m.call(&m.session_of(&bob), "POST", &url(&p, "/project/unarchive"), None).await.0, 403);
    assert_eq!(
        m.call(&token, "POST", &url(&p, "/project/unarchive"), None).await.0,
        401,
        "no token of an archived project"
    );
    let (status, text) = m.call(&owner, "POST", &url(&p, "/project/unarchive"), None).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(json_of(&text)["state"], "active");
    let (status, text) = m.call(&owner, "POST", &url(&p, "/project/unarchive"), None).await;
    assert_eq!(status, 409, "{text}");
    assert_eq!(m.call(&owner, "GET", &url(&p, "/status"), None).await.0, 200);
    assert!(m.host.open_ids().contains(&p), "unarchive opened it, and the resident schedule is running again");
    let svc = m.service(&p).await;
    assert!(svc.resident());
    // The project's own chain has all of it, in order, written when it opened and closed.
    let actions: Vec<String> =
        svc.store_handle().read(|s| s.audit_records()).unwrap().into_iter().map(|r| r.action).collect();
    let pos = |a: &str| actions.iter().position(|x| x == a).unwrap_or_else(|| panic!("{a} not in {actions:?}"));
    assert!(pos("project_renamed") < pos("project_archived") && pos("project_archived") < pos("project_unarchived"));
    // A name that is not the project's, and a project that is not the caller's, do not unarchive anything.
    let other = m.project("Other", &m.user("dan"));
    assert_eq!(m.call(&owner, "POST", &url(&other, "/project/unarchive"), None).await.0, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_suspends_a_project_and_only_an_administrator_lifts_it() {
    let m = start().await;
    let (alice, bob) = (m.user("alice"), m.user("bob"));
    let p = m.project("Acme", &alice);
    m.member(&p, &alice, &bob, Role::Tester);
    let (owner, admin) = (m.session_of(&alice), m.session_of(&m.admin));
    drop(m.service(&p).await);
    assert!(m.host.open_ids().contains(&p));
    assert_eq!(m.call(&owner, "POST", &format!("/api/v1/admin/projects/{p}/suspend"), None).await.0, 403);
    let (status, text) = m
        .call(&admin, "POST", &format!("/api/v1/admin/projects/{p}/suspend"), Some(&json!({ "reason": "incident 12" })))
        .await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(json_of(&text)["state"], "suspended");
    for who in [&owner, &m.session_of(&bob)] {
        let (status, text) = m.call(who, "GET", &url(&p, "/status"), None).await;
        assert!(status == 404 && uniform_404(&text), "{status} {text}");
    }
    until("the suspended project closes", || m.host.open_ids().is_empty()).await;
    // Neither the owner nor the archive route can undo an administrator's suspension.
    let (status, text) = m.call(&owner, "POST", &url(&p, "/project/unarchive"), None).await;
    assert_eq!(status, 404, "{text}");
    let (status, _) = m.call(&owner, "POST", &format!("/api/v1/admin/projects/{p}/unsuspend"), None).await;
    assert_eq!(status, 403);
    // The reason is in the security log and, once it opens again, the project's chain.
    assert!(
        m.accounts.security_log(50).unwrap().iter().any(|l| l.kind == "project_suspended" && l.detail.contains(&p))
    );
    let (status, text) = m.call(&admin, "POST", &format!("/api/v1/admin/projects/{p}/unsuspend"), None).await;
    assert_eq!((status, json_of(&text)["state"].as_str()), (200, Some("active")), "{text}");
    assert_eq!(m.call(&owner, "GET", &url(&p, "/status"), None).await.0, 200);
    let svc = m.service(&p).await;
    let chain = svc.store_handle().read(|s| s.audit_records()).unwrap();
    let note = chain.iter().find(|r| r.action == "project_suspended").expect("the chain says it was suspended");
    assert!(note.detail.contains("incident 12"), "{}", note.detail);
    // Unknown and malformed ids.
    assert_eq!(
        m.call(&admin, "POST", &format!("/api/v1/admin/projects/{}/suspend", "0".repeat(24)), None).await.0,
        404
    );
    assert_eq!(m.call(&admin, "POST", "/api/v1/admin/projects/not-an-id/suspend", None).await.0, 404);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn delete_removes_access_secrets_and_the_directory_and_leaves_the_record_with_the_last_head() {
    let m = start().await;
    let (alice, bob) = (m.user("alice"), m.user("bob"));
    let p = m.project("Acme", &alice);
    m.member(&p, &alice, &bob, Role::Tester);
    let token = m.token(&alice, &p, "claude", Role::Tester);
    let invite = m.accounts.create_invite(&alice.id, Role::Viewer, Some(&p), Duration::from_secs(3600)).unwrap();
    // A secret in the project's home and some audit records.
    let svc = m.service(&p).await;
    std::fs::write(m.home.join("projects").join(&p).join("home").join("model-keys.json"), "{\"secret\":1}").unwrap();
    svc.audit_system("note", json!({ "n": 1 })).unwrap();
    drop(svc);
    let owner = m.session_of(&alice);

    // The wrong name, a tester, a token and a stale sign-in delete nothing.
    let body = json!({ "confirm_name": "Acme" });
    for (who, why) in
        [(Who::Token(token.clone()), "a token"), (m.session_of(&bob), "a tester"), (Who::Nobody, "nobody")]
    {
        let (status, text) = m.call(&who, "DELETE", &url(&p, "/project"), Some(&body)).await;
        assert!(matches!(status, 401 | 403), "{why}: {status} {text}");
    }
    let (status, text) = m.call(&owner, "DELETE", &url(&p, "/project"), Some(&json!({ "confirm_name": "acme" }))).await;
    assert_eq!(status, 409, "{text}");
    assert_eq!(state_of(&m, &p).as_deref(), Some("active"));
    m.clock.advance(3 * 3600);
    let (status, text) = m.call(&owner, "DELETE", &url(&p, "/project"), Some(&body)).await;
    assert_eq!((status, json_of(&text)["code"].as_str()), (403, Some("fresh_login_required")), "{text}");
    let owner = m.session_of(&alice);

    let (status, text) = m.call(&owner, "DELETE", &url(&p, "/project"), Some(&body)).await;
    assert_eq!(status, 202, "{text}");
    assert_eq!(json_of(&text)["state"], "deleting");
    until("the project reaches the trash", || state_of(&m, &p).as_deref() == Some("deleted")).await;
    let row = m.accounts.get_project(&p).unwrap().unwrap();
    let trash = std::path::PathBuf::from(row.trash_dir.clone().expect("a trash directory"));

    // Access is gone: memberships, tokens, trust, the invite, the default project, and every route.
    assert!(m.accounts.members_of_project(&p).unwrap().is_empty());
    assert!(m.accounts.project_trust(&p).unwrap().is_none());
    assert_eq!(m.accounts.default_project().unwrap(), None);
    assert_eq!(m.call(&Who::Token(token), "GET", &url(&p, "/status"), None).await.0, 401);
    assert!(m.accounts.accept_invite(invite.token.expose(), "late", "Late", multi::PW, &Default::default()).is_err());
    let (status, text) = m.call(&owner, "GET", &url(&p, "/status"), None).await;
    assert!(status == 404 && uniform_404(&text), "{status} {text}");
    let (_, list) = m.call(&owner, "GET", "/api/v1/projects", None).await;
    assert_eq!(json_of(&list), json!([]));
    assert!(m.host.open_ids().is_empty());
    // The home and the file are in the trash and nowhere else.
    assert!(!m.home.join("projects").join(&p).exists());
    assert!(trash.join("project.pmproj").exists() && trash.join("home").join("model-keys.json").exists());
    assert!(trash.starts_with(m.home.join("trash")), "{}", trash.display());
    // The deletion record in the server's security log carries the project's last chain head and record count.
    let head = Store::open_read_only(&trash.join("project.pmproj")).unwrap().last_audit().unwrap().unwrap();
    let hex: String = head.hash.iter().map(|b| format!("{b:02x}")).collect();
    let log = m.accounts.security_log(100).unwrap();
    let rec = log.iter().find(|l| l.kind == "project_deleted").expect("a deletion record");
    assert!(rec.detail.contains(&p) && rec.detail.contains(&hex), "{} vs head {hex}", rec.detail);
    assert!(rec.detail.contains(&format!("records={}", head.seq)) && rec.detail.contains("Acme"), "{}", rec.detail);
    assert_eq!(rec.actor, format!("user:{}", alice.id));
    assert!(log.iter().any(|l| l.kind == "project_delete_started") && log.iter().any(|l| l.kind == "project_trashed"));
    assert_eq!(m.accounts.verify_security_log().unwrap(), Ok(m.accounts.security_log(1000).unwrap().len()));
    // A last snapshot was taken, and it stays until the trash expires.
    let backups = m.host.lifecycle().list_backups(&p);
    assert_eq!(backups.len(), 1, "{backups:?}");

    // Before expiry nothing is purged; at expiry the trash and every backup go together, and only the log remains.
    let now = pm_accounts::Clock::now(&*m.clock);
    assert!(m.host.lifecycle().purge_expired(now + 6 * 86_400).is_empty());
    assert!(trash.exists());
    assert_eq!(m.host.lifecycle().purge_expired(now + 8 * 86_400), vec![p.clone()]);
    assert!(!trash.exists() && !m.home.join("backups").join(&p).exists());
    assert!(m.accounts.get_project(&p).unwrap().is_none());
    let log = m.accounts.security_log(100).unwrap();
    assert!(log.iter().any(|l| l.kind == "project_purged") && log.iter().any(|l| l.kind == "project_deleted"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_project_comes_back_from_the_trash_at_the_console_and_a_crash_after_deleting_is_finished() {
    let m = start().await;
    let (alice, bob) = (m.user("alice"), m.user("bob"));
    let p = m.project("Acme", &alice);
    let svc = m.service(&p).await;
    svc.audit_system("note", json!({ "n": 1 })).unwrap();
    drop(svc);
    // The process died right after `deleting` was written: the row says so and the project is still open and intact.
    m.accounts.begin_delete_project(&alice.id, &p, Some("Acme")).unwrap();
    assert_eq!(state_of(&m, &p).as_deref(), Some("deleting"));
    assert!(m.home.join("projects").join(&p).join("project.pmproj").exists());
    // ... and again after the records step but before the move.
    let one = m.project("Bravo", &alice);
    drop(m.service(&one).await);
    m.accounts.begin_delete_project(CONSOLE, &one, None).unwrap();
    m.accounts.finish_delete_records(&one, Some((3, "ab")), 10).unwrap();
    assert!(m.home.join("projects").join(&one).exists());
    // The next start finishes both, and writes the deletion record once.
    m.host.resume_deletions().await;
    for id in [&p, &one] {
        assert_eq!(state_of(&m, id).as_deref(), Some("deleted"), "{id}");
        assert!(!m.home.join("projects").join(id).exists());
        assert!(m.accounts.members_of_project(id).unwrap().is_empty());
    }
    assert!(m.host.open_ids().is_empty(), "the open project was closed first");
    let log = m.accounts.security_log(200).unwrap();
    for id in [&p, &one] {
        assert_eq!(log.iter().filter(|l| l.kind == "project_deleted" && l.detail.contains(id.as_str())).count(), 1);
    }
    m.host.resume_deletions().await;
    assert_eq!(m.accounts.security_log(300).unwrap().iter().filter(|l| l.kind == "project_deleted").count(), 2);

    // Restore from the trash at the console: the directory comes back, with the named owner, in safe mode.
    let lc = m.host.lifecycle();
    assert!(lc.restore_from_trash(&p, "u_nobody").is_err());
    let row = lc.restore_from_trash(&p, &bob.id).unwrap();
    assert_eq!(row.state, "active");
    assert!(m.home.join("projects").join(&p).join("project.pmproj").exists());
    assert!(
        !std::path::Path::new(&m.accounts.get_project(&p).unwrap().unwrap().trash_dir.unwrap_or_default()).exists()
    );
    let members = m.accounts.members_of_project(&p).unwrap();
    assert_eq!((members.len(), members[0].user_id.as_str(), members[0].role), (1, bob.id.as_str(), Role::Owner));
    let (status, text) = m.call(&m.session_of(&bob), "GET", &url(&p, "/status"), None).await;
    assert_eq!(status, 200, "{text}");
    let svc = m.service(&p).await;
    assert!(svc.safe_mode(), "its trust record went with the delete: an owner confirms its settings");
    let actions: Vec<String> =
        svc.store_handle().read(|s| s.audit_records()).unwrap().into_iter().map(|r| r.action).collect();
    assert!(actions.contains(&"project_restored".to_string()), "{actions:?}");
}

/// The bytes a project's database holds now.
fn used(svc: &pm_service::Service) -> u64 {
    svc.storage_used().unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_the_quota_writes_stop_with_a_clear_error_while_reads_and_deletes_work() {
    let m = start().await;
    let (alice, bob) = (m.user("alice"), m.user("bob"));
    let p = m.project("Acme", &alice);
    m.member(&p, &alice, &bob, Role::Viewer);
    let owner = m.session_of(&alice);
    let svc = m.service(&p).await;
    let actor = seed_actor(&svc);
    let mut events = svc.subscribe();
    // A profile to delete later, and a recorded exchange to read.
    svc.scan_profile_save(&actor, pm_service::ScanProfile { name: "mine".into(), ..Default::default() }).unwrap();
    // Some data first, so that 10% of what the project holds is room for several writes.
    for i in 0..8 {
        let (status, text) = m
            .call(&owner, "PUT", &url(&p, &format!("/ui/pad{i}")), Some(&json!({ "v": noise(1000 + i, 300_000) })))
            .await;
        assert_eq!(status, 200, "{text}");
    }
    // The quota: 10% above what the project holds now, so 90% is crossed at once.
    let quota = used(&svc) + used(&svc) / 10;
    m.accounts.set_project_max_bytes(CONSOLE, &p, i64::try_from(quota).unwrap()).unwrap();
    m.host.check_storage().await;
    let row = m.accounts.get_project(&p).unwrap().unwrap();
    assert_eq!(row.quota_level, 1, "at 90% the level says so, once");
    let kinds =
        |m: &Multi| -> Vec<String> { m.accounts.security_log(200).unwrap().into_iter().map(|l| l.kind).collect() };
    assert_eq!(kinds(&m).iter().filter(|k| *k == "project_quota_warning").count(), 1);
    m.host.check_storage().await;
    assert_eq!(kinds(&m).iter().filter(|k| *k == "project_quota_warning").count(), 1, "not again");
    // Writes: UI state, 10 KB each, until the limit says no.
    let mut refused = None;
    for i in 0..400 {
        let (status, text) =
            m.call(&owner, "PUT", &url(&p, &format!("/ui/k{i}")), Some(&json!({ "v": noise(i, 10_000) }))).await;
        if status != 200 {
            refused = Some((status, text));
            break;
        }
    }
    let (status, text) = refused.expect("the quota stops a write");
    assert_eq!(status, 507, "{text}");
    let v = json_of(&text);
    assert_eq!(v["code"], "storage_quota");
    assert!(v["error"].as_str().unwrap().contains("storage quota is reached"), "{text}");
    assert!(used(&svc) <= quota, "the file stays within its quota: {} vs {quota}", used(&svc));
    m.host.check_storage().await;
    assert_eq!(m.accounts.get_project(&p).unwrap().unwrap().quota_level, 2);
    assert!(kinds(&m).contains(&"project_quota_reached".to_string()));
    // Everyone on the project was told, in its event stream.
    let mut notices = Vec::new();
    while let Ok(Some(d)) = tokio::time::timeout(Duration::from_millis(300), events.recv()).await {
        if let Delivery::Event(p) = d
            && let Event::ProjectNotice { what, .. } = p.event
        {
            notices.push(what);
        }
    }
    assert_eq!(notices, ["storage_warning", "storage_full"], "{notices:?}");
    // Reads work, for the viewer too; a delete works.
    let viewer = m.session_of(&bob);
    assert_eq!(m.call(&viewer, "GET", &url(&p, "/exchanges"), None).await.0, 200);
    assert_eq!(m.call(&owner, "GET", &url(&p, "/scan/profiles"), None).await.0, 200);
    let (status, text) = m.call(&owner, "DELETE", &url(&p, "/scan/profiles/mine"), None).await;
    assert_eq!(status, 200, "{text}");
    // The recorder drops what it cannot store, and counts it.
    let (recorder, _writer) = pm_service::pm_proxy::Recorder::spawn_shared(svc.store_handle());
    let sample = |i: usize| pm_service::pm_store::NewExchange {
        ts_ms: i as i64,
        source: "proxy".into(),
        actor_id: "human:seed".into(),
        scheme: "http".into(),
        host: "127.0.0.1".into(),
        port: 9,
        method: "GET".into(),
        path: format!("/{i}"),
        status: Some(200),
        request: noise(i as u64 + 7, 60_000).into_bytes(),
        response: Some(noise(i as u64 + 9, 60_000).into_bytes()),
        ..Default::default()
    };
    for i in 0..30 {
        recorder.record(sample(i));
    }
    assert!(recorder.flush(Duration::from_secs(20)));
    assert!(recorder.dropped_for_storage() > 0, "recording stops at the quota, with a counter");
    // The administrator raises the quota: writes work again, and the level resets.
    let admin = m.session_of(&m.admin);
    let (status, text) = m
        .call(&admin, "PUT", &format!("/api/v1/admin/projects/{p}/quota"), Some(&json!({ "max_bytes": 1u64 << 30 })))
        .await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(json_of(&text)["max_bytes"], 1u64 << 30);
    let (status, text) = m.call(&owner, "PUT", &url(&p, "/ui/after"), Some(&json!({ "v": noise(99, 300_000) }))).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(m.accounts.get_project(&p).unwrap().unwrap().quota_level, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn below_the_free_disk_watermark_no_project_grows_and_none_is_made() {
    static FREE: AtomicU64 = AtomicU64::new(100 << 30);
    FREE.store(100 << 30, Ordering::SeqCst);
    let m = Multi::start_with(limits(), |c| {
        c.maintenance_every = Duration::from_secs(3600);
        c.free_disk = Arc::new(|_| Some(FREE.load(Ordering::SeqCst)));
    })
    .await;
    let (alice, bob) = (m.user("alice"), m.user("bob"));
    let (a, b) = (m.project("A", &alice), m.project("B", &bob));
    let (wa, wb) = (m.session_of(&alice), m.session_of(&bob));
    let admin = m.session_of(&m.admin);
    assert_eq!(put(&m, &wa, &a, "one").await.0, 200);
    assert_eq!(put(&m, &wb, &b, "one").await.0, 200);
    // The disk drops under the 5 GiB watermark: both projects, and any other, stop growing; reads work.
    FREE.store(1 << 30, Ordering::SeqCst);
    m.host.check_storage().await;
    for (who, p) in [(&wa, &a), (&wb, &b)] {
        let (status, text) = put(&m, who, p, "two").await;
        assert_eq!((status, json_of(&text)["code"].as_str()), (507, Some("storage_quota")), "{text}");
        assert_eq!(m.call(who, "GET", &url(p, "/status"), None).await.0, 200);
    }
    let (status, text) = m.call(&admin, "POST", "/api/v1/projects", Some(&json!({ "name": "late", "roe": ROE }))).await;
    assert_eq!((status, json_of(&text)["code"].as_str()), (507, Some("disk_low")), "{text}");
    // A project opened now is frozen from the start.
    let c = m.project("C", &alice);
    let (status, _) = put(&m, &wa, &c, "x").await;
    assert_eq!(status, 507);
    // Room again: everything resumes.
    FREE.store(100 << 30, Ordering::SeqCst);
    m.host.check_storage().await;
    for (who, p) in [(&wa, &a), (&wb, &b), (&wa, &c)] {
        assert_eq!(put(&m, who, p, "three").await.0, 200);
    }
    assert_eq!(m.call(&admin, "POST", "/api/v1/projects", Some(&json!({ "name": "late", "roe": ROE }))).await.0, 201);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn backups_are_daily_kept_by_count_and_restored_at_the_console_only() {
    let m = Multi::start_with(HostLimits { backup_keep: 3, ..limits() }, |c| {
        c.maintenance_every = Duration::from_secs(3600);
    })
    .await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    let owner = m.session_of(&alice);
    let lc = m.host.lifecycle().clone();
    let row = || m.accounts.get_project(&p).unwrap().unwrap();
    let day = 86_400_000i64;
    // The file must be older than the first snapshot's second for "nothing changed" to be provable.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    let t0 = pm_core_now();
    // The first one is due (never backed up); the next, the same day, is not; the next day it is, if something changed.
    let first = lc.backup_if_due(&row(), t0).unwrap().expect("a project with no backup is due");
    assert!(first.starts_with(m.home.join("backups").join(&p)));
    assert!(lc.backup_if_due(&row(), t0 + 1000).unwrap().is_none(), "one a day");
    assert!(lc.backup_if_due(&row(), t0 + 2 * day).unwrap().is_none(), "nothing changed since: no copy");
    let (status, _) = m.call(&owner, "PUT", &url(&p, "/ui/note"), Some(&json!({ "v": "state one" }))).await;
    assert_eq!(status, 200);
    // The file's change time is now; the backup is older, so a day later it is due again.
    let now_ms = t0;
    let second = lc.backup_if_due(&row(), now_ms + 2 * day).unwrap().expect("changed, and a day has passed");
    assert_ne!(first, second);
    assert_eq!(lc.list_backups(&p).len(), 2);
    let mode =
        |f: &std::path::Path| std::os::unix::fs::PermissionsExt::mode(&std::fs::metadata(f).unwrap().permissions());
    assert_eq!(mode(&second) & 0o077, 0, "backups are private");
    assert_eq!(mode(&m.home.join("backups").join(&p)) & 0o077, 0);
    // Only `backup_keep` are kept, the newest.
    for i in 1..=4 {
        lc.backup(&row(), now_ms + 3 * day + i).unwrap();
    }
    let kept = lc.list_backups(&p);
    assert_eq!(kept.len(), 3);
    assert!(!kept.contains(&first) && !kept.contains(&second));
    // The API serves no backup and has no restore route.
    for path in [url(&p, "/backups"), "/api/v1/backups".into(), url(&p, "/project/restore")] {
        let (_, text) = m.call(&owner, "GET", &path, None).await;
        assert!(!text.contains(".pmproj") && !text.contains("backups/"), "{path}: {text}");
    }
    assert!(
        pm_api::contracts::operations().iter().all(|o| !o.path.contains("restore") && !o.path.contains("backup")),
        "no route lists, serves or restores a backup: that is the console's"
    );
    // Restore at the console: state two is written, then the project is restored to the backup of state one.
    let before = lc.backup(&row(), now_ms + 9 * day).unwrap();
    let (status, _) = m.call(&owner, "PUT", &url(&p, "/ui/note"), Some(&json!({ "v": "state two" }))).await;
    assert_eq!(status, 200);
    let err = lc.restore_backup(&p, None, now_ms + 10 * day).unwrap_err();
    assert!(err.contains("suspend it first"), "a project that is in use is not replaced: {err}");
    m.accounts.suspend_project(CONSOLE, &p, "restoring").unwrap();
    m.host.maintenance().await;
    until("the suspended project closes", || m.host.open_ids().is_empty()).await;
    assert!(lc.restore_backup(&p, Some("../../server.db"), now_ms + 10 * day).is_err(), "a name, never a path");
    assert!(lc.restore_backup(&p, Some("20000101T000000000Z.pmproj"), now_ms + 10 * day).is_err());
    let used_backup =
        lc.restore_backup(&p, Some(before.file_name().unwrap().to_str().unwrap()), now_ms + 10 * day).unwrap();
    assert_eq!(used_backup, before);
    // What was replaced is kept among the backups.
    assert!(lc.list_backups(&p).iter().any(|f| f.to_string_lossy().ends_with("-replaced.pmproj")));
    m.accounts.unsuspend_project(CONSOLE, &p).unwrap();
    let (status, text) = m.call(&owner, "GET", &url(&p, "/ui/note"), None).await;
    assert_eq!(status, 200);
    assert_eq!(json_of(&text)["v"], "state one", "{text}");
    let svc = m.service(&p).await;
    let actions: Vec<String> =
        svc.store_handle().read(|s| s.audit_records()).unwrap().into_iter().map(|r| r.action).collect();
    assert!(actions.contains(&"project_restored".to_string()), "{actions:?}");
    assert!(m.accounts.security_log(100).unwrap().iter().any(|l| l.kind == "project_restored"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_maintenance_pass_backs_up_and_closes_what_the_console_archived() {
    let m = start().await;
    let alice = m.user("alice");
    let (p, q) = (m.project("Acme", &alice), m.project("Bravo", &alice));
    drop(m.service(&p).await);
    drop(m.service(&q).await);
    m.host.maintenance().await;
    assert_eq!(m.host.lifecycle().list_backups(&p).len(), 1, "the first pass backs up what has none");
    assert_eq!(m.host.lifecycle().list_backups(&q).len(), 1);
    m.host.maintenance().await;
    assert_eq!(m.host.lifecycle().list_backups(&p).len(), 1, "not again the same day, and nothing changed");
    // The console (another process) archives a project this one has open: the next pass takes it out of service.
    m.accounts.archive_project(CONSOLE, &q).unwrap();
    assert!(m.host.open_ids().contains(&q));
    m.host.maintenance().await;
    until("the archived project closes", || !m.host.open_ids().contains(&q)).await;
    assert!(m.host.open_ids().contains(&p));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn scheduled_work_is_skipped_when_the_person_who_vouched_is_no_longer_a_member() {
    let m = start().await;
    let (alice, bob) = (m.user("alice"), m.user("bob"));
    let p = m.project("Acme", &alice);
    m.member(&p, &alice, &bob, Role::Owner);
    let svc = m.service(&p).await;
    // Alice saves the schedule, so she is the person who vouches for what runs unattended.
    let actor = pm_service::pm_policy::Actor::parse("human:alice").unwrap();
    svc.register_principal(&pm_service::access::Principal::new(actor.clone(), pm_service::access::Role::Owner));
    svc.schedule_save(
        &actor,
        ScanSchedule {
            name: "hourly".into(),
            every: Every::Hourly,
            request: ScanTaskRequest { url: "http://127.0.0.1:9/".into(), crawl: Some(false), ..Default::default() },
            enabled: true,
            ..Default::default()
        },
    )
    .unwrap();
    let svc2 = svc.clone();
    let mut events = svc.subscribe();
    let far = pm_core_now() + 3 * 86_400_000;
    // Alice vouched for the project (it was created with her as owner) and is a member: it runs.
    let started = svc2.schedule_tick(far).unwrap();
    assert_eq!(started.len(), 1, "a member who vouched: it runs: {:?}", svc2.schedule_list().unwrap());
    until("the first run is over", || {
        svc2.scan_task_list(&actor)
            .iter()
            .all(|t| !matches!(format!("{:?}", t.status).as_str(), "Crawling" | "Auditing"))
    })
    .await;
    // She leaves the project (bob still owns it): the next due run is skipped, with a note and an event.
    m.accounts.remove_membership(&bob.id, &p, &alice.id).unwrap();
    let started = svc2.schedule_tick(far + 4 * 3_600_000).unwrap();
    assert!(started.is_empty(), "{started:?}");
    let s = svc2.schedule_list().unwrap().into_iter().next().unwrap();
    let err = s.last_error.expect("the schedule says why it did not run");
    assert!(err.contains("no longer") && err.contains("alice"), "{err}");
    let mut saw = false;
    while let Ok(Some(d)) = tokio::time::timeout(Duration::from_millis(300), events.recv()).await {
        if let Delivery::Event(p) = d
            && let Event::ProjectNotice { what, message } = p.event
        {
            saw |= what == "scheduled_run_skipped" && message.contains("alice");
        }
    }
    assert!(saw, "an event says the run was skipped");
}

fn pm_core_now() -> i64 {
    i64::try_from(std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis()).unwrap()
}

/// A server that accepts connections and never answers, so a scan against it stays running.
async fn silent_server() -> (u16, tokio::task::JoinHandle<()>) {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let h = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            held.push(s);
        }
    });
    (port, h)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_number_of_running_scans_is_capped_for_a_project_and_for_the_server() {
    let (port, _server) = silent_server().await;
    let roe = format!("version: 1\nscope:\n  include: [\"http://127.0.0.1:{port}/\"]\n");
    let m = Multi::start_with(HostLimits { max_running_scans: 1, max_running_scans_total: 2, ..limits() }, |c| {
        c.maintenance_every = Duration::from_secs(3600)
    })
    .await;
    let alice = m.user("alice");
    let (a, b, c) =
        (m.project_with("A", &alice, &roe), m.project_with("B", &alice, &roe), m.project_with("C", &alice, &roe));
    let who = m.session_of(&alice);
    let start = |p: &str| {
        let path = url(p, "/scan/tasks");
        let body = json!({ "url": format!("http://127.0.0.1:{port}/") });
        let (m, who) = (&m, &who);
        async move { m.call(who, "POST", &path, Some(&body)).await }
    };
    let (status, text) = start(&a).await;
    assert_eq!(status, 200, "{text}");
    // A second in the same project: refused, saying which limit.
    let (status, text) = start(&a).await;
    assert_eq!(status, 400, "{text}");
    assert!(text.contains("this project's scan tasks are running already (the limit is 1)"), "{text}");
    // Another project may; a third would be the server's third, and the server allows two.
    assert_eq!(start(&b).await.0, 200);
    let (status, text) = start(&c).await;
    assert_eq!(status, 400, "{text}");
    assert!(text.contains("the server's scan tasks are running already (the limit is 2)"), "{text}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_servers_cap_on_outbound_connections_is_shared_by_every_project() {
    let (port, _server) = silent_server().await;
    let roe = format!("version: 1\nscope:\n  include: [\"http://127.0.0.1:{port}/\"]\n");
    let m = Multi::start_with(HostLimits { max_outbound_connections: 1, ..limits() }, |c| {
        c.maintenance_every = Duration::from_secs(3600);
    })
    .await;
    let alice = m.user("alice");
    let (a, b) = (m.project_with("A", &alice, &roe), m.project_with("B", &alice, &roe));
    let (who_a, who_b) = (m.session_of(&alice), m.session_of(&alice));
    let body = json!({ "url": format!("http://127.0.0.1:{port}/"), "raw": "GET / HTTP/1.1\r\nHost: x\r\n\r\n" });
    let (path_a, path_b) = (url(&a, "/replay"), url(&b, "/replay"));
    // A request in A that is waiting for an answer holds the server's only slot, so a request in B is refused before
    // it dials, with the reason.
    let (_, second) = tokio::join!(
        async { m.call_for(&who_a, "POST", &path_a, Some(&body), Duration::from_secs(4), true).await },
        async {
            tokio::time::sleep(Duration::from_millis(800)).await;
            m.call(&who_b, "POST", &path_b, Some(&body)).await
        }
    );
    assert!(second.1.contains("outbound connections at once is reached"), "{} {}", second.0, second.1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_project_file_from_an_older_release_is_backed_up_before_it_is_migrated() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    let file = m.home.join("projects").join(&p).join("project.pmproj");
    // Make the file look as an older release left it: the newest migration undone (it added a column).
    {
        let conn = rusqlite::Connection::open(&file).unwrap();
        let version: i64 = conn.pragma_query_value(None, "user_version", |r| r.get(0)).unwrap();
        conn.execute_batch("ALTER TABLE identities DROP COLUMN hosts;").unwrap();
        conn.pragma_update(None, "user_version", version - 2).unwrap();
    }
    assert!(pm_service::pm_store::needs_migration(&file).unwrap());
    assert!(m.host.lifecycle().list_backups(&p).is_empty());
    // Opening the project migrates it; the snapshot taken first is the old schema, the project is the new one.
    drop(m.service(&p).await);
    let backups = m.host.lifecycle().list_backups(&p);
    assert_eq!(backups.len(), 1, "{backups:?}");
    assert!(pm_service::pm_store::needs_migration(&backups[0]).unwrap(), "the snapshot is from before the migration");
    assert!(!pm_service::pm_store::needs_migration(&file).unwrap());
}

/// F-36: a server administrator who is not an owner invites only into a project that has no active owner; the answer
/// is a 403 that says why, and the security log holds the invite that was made, never the one that was refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_administrator_invites_only_into_a_project_with_no_active_owner() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    let admin = m.session_of(&m.admin);
    let owner = m.session_of(&alice);
    let invite = |project: &str| json!({ "role": "owner", "project_id": project });
    let logged =
        |m: &Multi| m.accounts.security_log(500).unwrap().iter().filter(|l| l.kind == "invite_created").count();
    let before = logged(&m);

    let (status, text) = m.call(&admin, "POST", "/api/v1/auth/invites", Some(&invite(&p))).await;
    assert_eq!(status, 403, "{text}");
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["code"], "project_has_owner", "{text}");
    assert!(body["error"].as_str().unwrap().contains("no active owner"), "{text}");
    assert_eq!(logged(&m), before, "a refused invite is not recorded as made");

    // The owner is unaffected.
    let (status, text) = m.call(&owner, "POST", "/api/v1/auth/invites", Some(&invite(&p))).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(logged(&m), before + 1);

    // With the only owner disabled the project is ownerless: the administrator may (the recovery case).
    m.accounts.disable_user(&m.admin.id, &alice.id).unwrap();
    let (status, text) = m.call(&admin, "POST", "/api/v1/auth/invites", Some(&invite(&p))).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(logged(&m), before + 2);
}
