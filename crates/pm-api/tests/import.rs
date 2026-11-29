//! ADR-0023 step 6: import of a project file by rebuild (F-24). Real project files under a temporary server home, the real
//! router on a real socket.
//!
//! The step's test: a corpus of hostile files (extra trigger, view, virtual table, wrong schema for the version, page count
//! lie, a blob that decompresses huge, another project's `project_id`, a forged `created_by`, a `0.0.0.0` listener, enabled
//! schedules and triggers, an absurd assistant `base_url`) is rejected or rebuilt inert, never affects another project or
//! the server, and is in safe mode; the imported audit segment verifies. (The byte-level corpus is in
//! `pm-store/tests/import.rs`; here the same files go through the API.)

mod multi;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use multi::{Multi, Raw, Who};
use pm_accounts::{CONSOLE, HostLimits, KeyPurpose, ServerKey};
use pm_service::pm_policy::audit::{AuditKey, HmacKey};
use pm_service::pm_store::{IdentityRow, NewExchange, ScheduleRow, Store};
use pm_service::{AuditVerifyOptions, Workflow};
use serde_json::{Value, json};

const PASS: &str = "Unique-Passphrase-7f3a91c2";
const WRONG: &str = "Another-Passphrase-0b44d1e8";

static LOG: Mutex<Vec<u8>> = Mutex::new(Vec::new());

#[derive(Clone)]
struct Capture;

impl std::io::Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        LOG.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Capture {
    type Writer = Capture;
    fn make_writer(&'a self) -> Capture {
        Capture
    }
}

fn capture_logs() {
    static ONCE: Once = Once::new();
    ONCE.call_once(|| {
        let _ = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::TRACE)
            .with_ansi(false)
            .with_writer(Capture)
            .try_init();
    });
}

fn logged() -> String {
    String::from_utf8_lossy(&LOG.lock().unwrap()).to_string()
}

fn limits() -> HostLimits {
    HostLimits { max_open_projects: 8, idle_close_secs: 3600, ..Default::default() }
}

async fn start_with(l: HostLimits) -> Multi {
    capture_logs();
    Multi::start_with(l, |c| {
        c.maintenance_every = Duration::from_secs(3600);
        c.vault_cost = pm_vault::Cost::insecure_for_tests();
    })
    .await
}

async fn start() -> Multi {
    start_with(limits()).await
}

fn json_of(body: &str) -> Value {
    serde_json::from_str(body).unwrap_or_else(|e| panic!("not JSON ({e}): {body}"))
}

fn code_of(r: &Raw) -> String {
    json_of(&r.text())["code"].as_str().unwrap_or_default().to_string()
}

fn file_of(m: &Multi, id: &str) -> PathBuf {
    m.home.join("projects").join(id).join("project.pmproj")
}

const REQ: &[u8] = b"GET /s HTTP/1.1\r\nHost: seed.example\r\nCookie: sid=RECORDED\r\nX-Bin: \xff\xfe\x00\x80\r\n\r\n";
const RESP: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n\xff\xfe\x00\x01";

fn traffic(host: &str) -> Vec<NewExchange> {
    (0..3)
        .map(|i| NewExchange {
            ts_ms: i,
            source: "proxy".into(),
            actor_id: "human:seed".into(),
            scheme: "https".into(),
            host: host.into(),
            port: 443,
            method: "GET".into(),
            path: format!("/s/{i}"),
            status: Some(200),
            request: REQ.to_vec(),
            response: Some(RESP.to_vec()),
            ..Default::default()
        })
        .collect()
}

/// A project whose file says everything a hostile one would: a listener on every interface, a schedule that is on, a
/// workflow trigger that is on, an integration that is on, an assistant pointed at the metadata service and told to send
/// an environment variable as its key.
fn seed(m: &Multi, id: &str) -> Vec<i64> {
    let mut s = Store::open(&file_of(m, id)).unwrap();
    s.upsert_identity(&IdentityRow {
        name: "bob".into(),
        role: "user".into(),
        data: json!({"name": "bob", "auth": {"cookies": [["session", "x"]], "headers": []}}).to_string(),
        created_by: "human:somebody-else".into(),
        status: "ok".into(),
        updated_ms: 1,
        hosts: Some(vec!["seed.example".into()]),
    })
    .unwrap();
    s.save_schedule(&ScheduleRow {
        id: 0,
        created_by: "human:somebody-else".into(),
        data: json!({"name": "nightly", "enabled": true}).to_string(),
        enabled: true,
        next_run_ms: 5,
    })
    .unwrap();
    s.set_setting("proxy_listeners", r#"[{"listen":"0.0.0.0:8080","kind":"http"}]"#).unwrap();
    s.set_setting("oast_smtp", "0.0.0.0:2525").unwrap();
    s.set_setting(
        "assistant",
        &json!({"provider": "openai", "base_url": "http://169.254.169.254/latest/meta-data", "api_key_env": "PM_SERVER_KEY", "model": "m"})
            .to_string(),
    )
    .unwrap();
    let mut wf = Workflow { id: 1, name: "on-new".into(), ..Default::default() };
    wf.trigger.enabled = true;
    wf.trigger.enabled_by = "human:somebody-else".into();
    s.set_setting("workflows", &serde_json::to_string(&vec![wf]).unwrap()).unwrap();
    s.set_setting(
        "integrations",
        &json!([{"name": "hook", "kind": "webhook", "enabled": true, "base_url": "http://127.0.0.1:1/"}]).to_string(),
    )
    .unwrap();
    s.set_setting("not_a_setting_we_know", "payload").unwrap();
    s.insert_exchanges(&traffic("seed.example")).unwrap()
}

async fn export(m: &Multi, who: &Who, p: &str, body: &Value) -> Raw {
    m.call_raw(who, "POST", &format!("/api/v1/projects/{p}/project/export"), Some(body)).await
}

const IMPORT: &str = "/api/v1/projects/import";

async fn import(m: &Multi, who: &Who, query: &str, bytes: &[u8], extra: &[(&str, &str)]) -> Raw {
    m.upload(who, &format!("{IMPORT}?{query}"), bytes, extra, None).await
}

/// An export of `p` made by `owner`, as a file anyone could have.
async fn exported(m: &Multi, owner: &pm_accounts::User, p: &str) -> Vec<u8> {
    let r = export(m, &m.session_of(owner), p, &json!({})).await;
    assert_eq!(r.status, 200, "{}", r.text());
    r.body
}

fn on_disk(m: &Multi, name: &str, bytes: &[u8]) -> PathBuf {
    let path = m.home.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

/// A copy of `bytes` that `sql` has been run on.
fn hostile(m: &Multi, name: &str, bytes: &[u8], sql: &str) -> Vec<u8> {
    let path = on_disk(m, name, bytes);
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    c.execute_batch(sql).unwrap();
    drop(c);
    std::fs::read(&path).unwrap()
}

fn project_dirs(m: &Multi) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(m.home.join("projects"))
        .map(|d| d.filter_map(Result::ok).map(|e| e.file_name().to_string_lossy().to_string()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn security_text(m: &Multi) -> String {
    format!("{:?}", m.accounts.security_log(5000).unwrap())
}

fn incoming_empty(m: &Multi) -> bool {
    std::fs::read_dir(m.home.join("incoming")).map_or(true, |mut d| d.next().is_none())
}

fn verify(id: &str, file: &Path) -> pm_service::AuditVerification {
    let key = ServerKey::from_bytes([9; 32]).derive_for(KeyPurpose::AuditChain, id);
    let key: Arc<dyn AuditKey> = Arc::new(HmacKey::new(&key).unwrap());
    let store = Store::open_read_only(file).unwrap();
    pm_service::verify_audit_report(
        &store,
        &AuditVerifyOptions {
            key: Some(key),
            require_keyed: true,
            checkpoints: vec![],
            trusted_signer: None,
            pinned_fingerprint: None,
        },
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_export_is_imported_as_a_new_inert_project_in_safe_mode_with_its_traffic_and_audit_log() {
    let m = start().await;
    let alice = m.user("alice");
    let bob = m.user("bob");
    let carol = m.user("carol");
    let src = m.project("Source", &alice);
    seed(&m, &src);
    let other = m.project("Other", &carol);
    {
        let mut s = Store::open(&file_of(&m, &other)).unwrap();
        s.insert_exchanges(&traffic("canary.other.example")).unwrap();
    }
    let file = exported(&m, &alice, &src).await;
    let other_before = std::fs::read(file_of(&m, &other)).map(|b| b.len()).unwrap();
    let other_trust = m.accounts.project_trust(&other).unwrap();
    let admin = m.session_of(&m.admin);

    let r = import(&m, &admin, "name=Imported&owner=bob", &file, &[]).await;
    assert_eq!(r.status, 201, "{}", r.text());
    let v = json_of(&r.text());
    let id = v["project"]["id"].as_str().unwrap().to_string();
    assert_ne!(id, src, "a fresh project id");
    assert_eq!(v["project"]["state"], "active");
    assert_eq!(v["import"]["original_project_id"], json!(src), "the original is only recorded");
    assert_eq!(v["import"]["safe_mode"], true);
    assert_eq!(v["import"]["exchanges"], 3);
    assert!(
        v["import"]["dropped_settings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d.as_str().unwrap().starts_with("proxy_listeners"))
    );
    assert!(
        v["import"]["dropped_settings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d.as_str().unwrap().starts_with("not_a_setting_we_know"))
    );
    assert!(incoming_empty(&m), "the upload is removed");

    // The first owner is the one named; the administrator is no member; nobody else is.
    let members = m.accounts.projects_of_user(&bob.id).unwrap();
    assert!(members.iter().any(|(p, role)| p.id == id && *role == pm_accounts::Role::Owner));
    assert!(m.accounts.projects_of_user(&m.admin.id).unwrap().is_empty());
    assert!(m.accounts.projects_of_user(&alice.id).unwrap().iter().all(|(p, _)| p.id != id));
    // It was not trusted by this server: no record, so safe mode, until an owner confirms it.
    assert_eq!(m.accounts.project_trust(&id).unwrap(), None);
    let svc = m.service(&id).await;
    assert!(svc.safe_mode(), "an imported project opens in safe mode");

    // What it holds: the traffic byte for byte, the settings inert.
    let store = Store::open_read_only(&file_of(&m, &id)).unwrap();
    assert_eq!(store.get_setting("project_id").unwrap().as_deref(), Some(id.as_str()));
    assert_eq!(store.get_setting("imported_from").unwrap().as_deref(), Some(src.as_str()));
    let first = store.get_exchange(store.last_exchange_id().unwrap() - 2).unwrap().unwrap();
    assert_eq!((first.request.as_slice(), first.response.as_deref()), (REQ, Some(RESP)));
    assert_eq!(store.count_exchanges().unwrap(), 3);
    assert_eq!(store.get_setting("proxy_listeners").unwrap(), None);
    assert_eq!(store.get_setting("oast_smtp").unwrap(), None);
    assert_eq!(store.get_setting("not_a_setting_we_know").unwrap(), None);
    let assistant = json_of(&store.get_setting("assistant").unwrap().unwrap());
    assert_eq!(assistant["api_key_env"], "", "no environment variable of the server is a key a file can name");
    assert!(!assistant["base_url"].as_str().unwrap().contains("169.254"), "{assistant}");
    let wf = json_of(&store.get_setting("workflows").unwrap().unwrap());
    assert_eq!(wf[0]["trigger"]["enabled"], false);
    assert_eq!(wf[0]["trigger"]["enabled_by"], "");
    let integrations = json_of(&store.get_setting("integrations").unwrap().unwrap());
    assert_eq!(integrations[0]["enabled"], false);
    let sched = store.list_schedules().unwrap();
    assert_eq!((sched.len(), sched[0].enabled, sched[0].created_by.as_str()), (1, false, "human:root"));
    let bob_identity = store.get_identity("bob").unwrap().unwrap();
    assert_eq!((bob_identity.created_by.as_str(), bob_identity.status.as_str()), ("human:root", "unknown"));
    drop(store);

    // The audit log: the file's own chain is a read-only segment, vouched for by the first record of the new chain.
    let report = verify(&id, &file_of(&m, &id));
    assert!(report.intact, "{report:?}");
    assert_eq!(report.imported_segments.len(), 1);
    let seg = &report.imported_segments[0];
    assert_eq!((seg.status.as_str(), seg.original_project_id.as_deref()), ("ok", Some(src.as_str())));
    assert!(seg.records >= 2, "the export recorded itself in the chain it carries");
    assert_eq!(v["import"]["audit_records"].as_u64().unwrap() as i64, seg.records);
    let store = Store::open_read_only(&file_of(&m, &id)).unwrap();
    let own = store.audit_records().unwrap();
    assert_eq!(own[0].action, "project_imported");
    assert_eq!(own[0].project_id.as_deref(), Some(id.as_str()));
    assert!(own[0].mac.is_some(), "keyed with the new project's own key");
    let detail = json_of(&own[0].detail);
    assert_eq!(detail["segment_head"], json!(seg.head));
    assert_eq!(detail["original_project_id"], json!(src));
    drop(store);

    // Isolation: the imported project answers with its own data only, and others see nothing of it.
    let bob_session = m.session_of(&bob);
    let (status, body) = m.call(&bob_session, "GET", &format!("/api/v1/projects/{id}/exchanges"), None).await;
    assert_eq!(status, 200, "{body}");
    assert!(body.contains("seed.example") && !body.contains("canary.other.example"), "{body}");
    let (_, mine) = m.call(&m.session_of(&carol), "GET", "/api/v1/projects", None).await;
    assert!(mine.contains(&other) && !mine.contains(&id) && !mine.contains(&src), "{mine}");
    let (status, body) = m.call(&m.session_of(&carol), "GET", &format!("/api/v1/projects/{id}/exchanges"), None).await;
    assert!(status == 404 && multi::uniform_404(&body), "a non-member gets the uniform 404: {status} {body}");

    // Nothing else moved: the other project, its trust and the source are as they were.
    assert_eq!(std::fs::read(file_of(&m, &other)).map(|b| b.len()).unwrap(), other_before);
    assert_eq!(m.accounts.project_trust(&other).unwrap(), other_trust);
    let list = json_of(&m.call(&admin, "GET", "/api/v1/admin/projects", None).await.1);
    assert_eq!(list.as_array().unwrap().len(), 3);

    // Someone with the file in their hands cannot quietly change the imported log: the verification names it.
    drop(svc);
    let path = file_of(&m, &id);
    assert!(m.host.close_project(&id, Duration::from_secs(10)).await);
    let c = rusqlite::Connection::open(&path).unwrap();
    c.execute_batch(
        "DROP TRIGGER imported_audit_no_update; UPDATE imported_audit SET detail = '{\"forged\":1}' WHERE seq = 1;",
    )
    .unwrap();
    drop(c);
    let report = verify(&id, &path);
    assert!(!report.intact);
    assert_eq!(report.imported_segments[0].status, "failed", "{report:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_projects_id_is_not_inherited_and_hostile_files_are_refused_without_a_trace() {
    let m = start().await;
    let alice = m.user("alice");
    let carol = m.user("carol");
    let src = m.project("Source", &alice);
    seed(&m, &src);
    let other = m.project("Other", &carol);
    let file = exported(&m, &alice, &src).await;
    // A project that was never opened has no audit log and no checkpoint: a file without either.
    let never_opened = m.project("Never opened", &alice);
    let plain = m.home.join("plain.pmproj");
    pm_service::pm_store::snapshot(&file_of(&m, &never_opened), &plain).unwrap();
    let admin = m.session_of(&m.admin);
    let before = (m.accounts.list_projects().unwrap().len(), project_dirs(&m));
    let other_trust = m.accounts.project_trust(&other).unwrap();

    // The file says it is the other project. Its signed checkpoint says it is not, and that alone refuses it.
    let sql = format!("UPDATE settings SET value = '{other}' WHERE key = 'project_id';");
    let contradicted = hostile(&m, "forged-id-checkpoint.pmproj", &file, &sql);
    let r = import(&m, &admin, "name=Forged&owner=alice", &contradicted, &[]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (422, "import_rejected"), "{}", r.text());
    assert!(r.text().contains("another project"), "{}", r.text());
    // One that carries no checkpoint to contradict it becomes a project of its own, and the other keeps what it has.
    let forged = hostile(&m, "forged-id.pmproj", &std::fs::read(&plain).unwrap(), &sql);
    let r = import(&m, &admin, "name=Forged&owner=alice", &forged, &[]).await;
    assert_eq!(r.status, 201, "{}", r.text());
    let v = json_of(&r.text());
    let id = v["project"]["id"].as_str().unwrap();
    assert_ne!(id, other);
    assert_eq!(v["import"]["original_project_id"], json!(other));
    assert_eq!(m.accounts.project_trust(&other).unwrap(), other_trust, "the other project's trust is untouched");
    assert_eq!(m.accounts.project_trust(id).unwrap(), None);
    let members_of_other: Vec<_> = m.accounts.projects_of_user(&carol.id).unwrap();
    assert_eq!(members_of_other.len(), 1);
    assert!(m.accounts.projects_of_user(&alice.id).unwrap().iter().any(|(p, _)| p.id == id));
    let before = (before.0 + 1, project_dirs(&m));

    // The corpus: each is refused with 422, leaves no project, no directory, nothing in incoming/.
    let corpus: Vec<(&str, String)> = vec![
        ("trigger", "CREATE TRIGGER evil AFTER INSERT ON settings BEGIN DELETE FROM settings; END;".into()),
        ("view", "CREATE VIEW evil AS SELECT * FROM settings;".into()),
        ("virtual", "CREATE VIRTUAL TABLE evil USING fts5(x);".into()),
        ("table", "CREATE TABLE evil (x);".into()),
        ("old-version", "PRAGMA user_version = 5;".into()),
        ("newer-version", "PRAGMA user_version = 9999;".into()),
        ("bad-column", "UPDATE exchanges SET port = 'x' WHERE id = 1;".into()),
    ];
    for (name, sql) in &corpus {
        let bad = hostile(&m, &format!("{name}.pmproj"), &file, sql);
        let r = import(&m, &admin, "name=Bad&owner=alice", &bad, &[]).await;
        assert_eq!((r.status, code_of(&r).as_str()), (422, "import_rejected"), "{name}: {}", r.text());
    }
    // A page count that lies, a file that is not SQLite, and one that is cut short.
    let mut lie = file.clone();
    lie[28..32].copy_from_slice(&5_000_000u32.to_be_bytes());
    for (name, bytes) in
        [("lie", lie), ("text", b"not a database".repeat(100)), ("cut", file[..file.len() - 77].to_vec())]
    {
        let r = import(&m, &admin, "name=Bad&owner=alice", &bytes, &[]).await;
        assert_eq!((r.status, code_of(&r).as_str()), (422, "import_rejected"), "{name}: {}", r.text());
    }
    // A blob that decompresses far beyond what is allowed (a few kilobytes of zstd for 300 MiB of zeros).
    let path = on_disk(&m, "bomb.pmproj", &file);
    {
        let mut s = Store::open(&path).unwrap();
        let mut ex = traffic("bomb.example").remove(0);
        ex.response = Some(vec![0u8; 300 << 20]);
        s.insert_exchange(&ex).unwrap();
        s.checkpoint_truncate().unwrap();
    }
    let bomb = std::fs::read(&path).unwrap();
    assert!(bomb.len() < file.len() + (1 << 20), "the bomb is small on disk: {} bytes", bomb.len());
    let r = import(&m, &admin, "name=Bomb&owner=alice", &bomb, &[]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (422, "import_rejected"), "{}", r.text());

    assert_eq!(m.accounts.list_projects().unwrap().len(), before.0, "no project row");
    assert_eq!(project_dirs(&m), before.1, "no directory");
    assert!(incoming_empty(&m));
    assert_eq!(m.accounts.project_trust(&other).unwrap(), other_trust);
    assert!(m.accounts.list_projects().unwrap().iter().all(|p| p.state != "importing"));
    assert!(security_text(&m).contains("project_import_failed"), "a refusal is in the security log");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_a_server_administrator_with_a_fresh_sign_in_can_import() {
    let m = start().await;
    let alice = m.user("alice");
    let src = m.project("Source", &alice);
    let file = exported(&m, &alice, &src).await;
    let count = m.accounts.list_projects().unwrap().len();
    let q = "name=X&owner=alice";

    // An owner of a project is not a server administrator; a token is not a person; nobody is nobody.
    let r = import(&m, &m.session_of(&alice), q, &file, &[]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (403, "server_admin_required"), "{}", r.text());
    let token = Who::Token(m.token(&alice, &src, "agent", pm_accounts::Role::Tester));
    let status = import(&m, &token, q, &file, &[]).await.status;
    assert!(status == 401 || status == 403, "a token is refused, not served: {status}");
    assert_eq!(import(&m, &Who::Nobody, q, &file, &[]).await.status, 401);
    // The administrator, with a sign-in that has gone stale.
    let stale = m.session_of(&m.admin);
    m.clock.advance(1000);
    let r = import(&m, &stale, q, &file, &[]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (403, "fresh_login_required"), "{}", r.text());
    // A name is needed, and an owner that does not exist is refused, before anything is made.
    let admin = m.session_of(&m.admin);
    assert_eq!(import(&m, &admin, "owner=alice", &file, &[]).await.status, 400);
    assert_eq!(import(&m, &admin, "name=X&owner=nobody-here", &file, &[]).await.status, 404);
    assert_eq!(import(&m, &admin, "name=", &[], &[]).await.status, 400);
    assert_eq!(m.accounts.list_projects().unwrap().len(), count);
    assert!(incoming_empty(&m));
    // The administrator owns what they import when they name nobody, and that is the only way they get access.
    let r = import(&m, &admin, "name=Mine", &file, &[]).await;
    assert_eq!(r.status, 201, "{}", r.text());
    assert_eq!(m.accounts.projects_of_user(&m.admin.id).unwrap().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_over_the_limit_is_refused_and_one_import_runs_at_a_time() {
    let m = start_with(HostLimits { max_import_bytes: 4096, ..limits() }).await;
    let alice = m.user("alice");
    let admin = m.session_of(&m.admin);
    let count = m.accounts.list_projects().unwrap().len();
    // By its declared length, at once.
    let r = import(&m, &admin, "name=Big&owner=alice", &vec![0u8; 5000], &[]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (413, "import_too_large"), "{}", r.text());
    // By what actually arrives, when the declared length is a lie that stays under the limit.
    let r = m.upload(&admin, &format!("{IMPORT}?name=Big&owner=alice"), &vec![1u8; 100_000], &[], Some(10)).await;
    assert!(r.status == 422 || r.status == 400, "{}: {}", r.status, r.text());
    assert_eq!(m.accounts.list_projects().unwrap().len(), count);
    assert!(incoming_empty(&m));
    // One at a time on the server.
    let _op = m.host.begin_op("::import").unwrap();
    let r = import(&m, &admin, "name=X&owner=alice", b"x", &[]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (409, "operation_in_progress"));
    let _ = alice;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_file_needs_its_passphrase_and_the_passphrase_is_nowhere() {
    let m = start().await;
    let alice = m.user("alice");
    let src = m.project("Source", &alice);
    seed(&m, &src);
    let r = export(&m, &m.session_of(&alice), &src, &json!({ "passphrase": PASS })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let sealed = r.body;
    assert!(sealed.starts_with(b"PMLOCK1\0"));
    let admin = m.session_of(&m.admin);
    let count = m.accounts.list_projects().unwrap().len();
    let q = "name=Sealed&owner=alice";

    let r = import(&m, &admin, q, &sealed, &[]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (400, "passphrase_required"), "{}", r.text());
    let r = import(&m, &admin, q, &sealed, &[("X-ProxyMind-Passphrase", WRONG)]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (400, "wrong_passphrase"), "{}", r.text());
    let r = import(&m, &admin, q, &sealed, &[("X-ProxyMind-Passphrase", "short")]).await;
    assert_eq!(r.status, 400);
    assert_eq!(m.accounts.list_projects().unwrap().len(), count, "a refused sealed import makes nothing");
    assert!(incoming_empty(&m), "the unsealed copy is gone as well");
    // A passphrase for a file that is not sealed is a mistake, not something to ignore.
    let plain = exported(&m, &alice, &src).await;
    let r = import(&m, &admin, q, &plain, &[("X-ProxyMind-Passphrase", PASS)]).await;
    assert_eq!((r.status, code_of(&r).as_str()), (400, "not_sealed"));

    let r = import(&m, &admin, q, &sealed, &[("X-ProxyMind-Passphrase", PASS)]).await;
    assert_eq!(r.status, 201, "{}", r.text());
    assert_eq!(json_of(&r.text())["import"]["exchanges"], 3);
    assert!(incoming_empty(&m));
    for text in [r.text(), logged(), security_text(&m)] {
        assert!(
            !text.contains(PASS) && !text.contains(WRONG),
            "a passphrase is in an answer, a log or the security log"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stop_in_the_middle_of_an_import_is_cleaned_up_at_the_next_start() {
    let m = start().await;
    let bob = m.user("bob");
    let before = m.accounts.list_projects().unwrap().len();
    let id = "0123456789abcdef01234567";
    m.accounts.begin_import_project(CONSOLE, id, "Half", &bob.id, None).unwrap();
    let dir = m.home.join("projects").join(id);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    std::fs::write(dir.join("project.pmproj"), b"half a file").unwrap();
    std::fs::create_dir_all(m.home.join("incoming")).unwrap();
    std::fs::write(m.home.join("incoming").join("x.upload"), b"half an upload").unwrap();
    let row = m.accounts.get_project(id).unwrap().unwrap();
    assert_eq!(row.state, "importing");
    assert!(m.accounts.projects_of_user(&bob.id).unwrap().is_empty(), "nobody is a member of a project being imported");
    // Nothing opens it, and every route answers the uniform 404.
    let alice_like = m.session_of(&bob);
    assert_eq!(m.call(&alice_like, "GET", &format!("/api/v1/projects/{id}/status"), None).await.0, 404);
    m.host.recover().await;
    assert!(m.accounts.get_project(id).unwrap().is_none());
    assert!(!dir.exists());
    assert!(incoming_empty(&m));
    assert_eq!(m.accounts.list_projects().unwrap().len(), before);
}

#[test]
fn the_rules_for_settings_reset_what_a_file_could_use_against_the_server() {
    use pm_service::pm_store::SettingVerdict::{Drop, Inert, Keep};
    let rule = pm_service::setting_rule;
    for k in ["proxy_listeners", "oast_smtp", "oast_public_url", "oast_dns_domain", "update_check"] {
        assert!(matches!(rule(k, "x"), Drop(_)), "{k}");
    }
    assert!(matches!(rule("project_id", "abc"), Drop(_)));
    assert!(matches!(rule("something_new", "x"), Drop(_)));
    assert!(matches!(rule("roe", "not: [valid"), Drop(_)));
    assert_eq!(rule("ui:history-filters", "{}"), Keep);
    assert_eq!(rule("session_handling", "{}"), Keep);
    // An assistant at the metadata service, told to send an environment variable as its key.
    let Inert(text, _) = rule("assistant", r#"{"base_url":"http://0.0.0.0:1/","api_key_env":"HOME","model":"m"}"#)
    else {
        panic!("inert")
    };
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!((v["api_key_env"].as_str(), v["model"].as_str()), (Some(""), Some("m")));
    assert!(!v["base_url"].as_str().unwrap().contains("0.0.0.0"));
    assert!(matches!(rule("assistant", "not json"), Drop(_)));
    let Inert(text, _) = rule("workflows", r#"[{"id":1,"trigger":{"enabled":true,"enabled_by":"human:x"}},{"id":2}]"#)
    else {
        panic!("inert")
    };
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!((v[0]["trigger"]["enabled"].clone(), v[0]["trigger"]["enabled_by"].clone()), (json!(false), json!("")));
    assert!(matches!(rule("workflows", "{\"not\":\"a list\"}"), Drop(_)));
    let Inert(text, _) = rule("integrations", r#"[{"name":"a","enabled":true},{"name":"b"}]"#) else { panic!("inert") };
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v[0]["enabled"], false);
}
