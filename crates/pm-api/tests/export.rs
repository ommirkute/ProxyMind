//! ADR-0023 step 5: whole-file export (with and without secrets), sealed export, seal at rest and unseal, and the
//! checkpoint the export carries. Real project files under a temporary server home, the real router on a real socket.
//!
//! The step's test: a round trip opens with the same data; credentials are blank without the flag; the sealed export
//! fails with a wrong passphrase; the passphrase is in no log, audit detail or error; a fresh sign-in is required; a
//! viewer and a tester get 403 on whole-file export.

mod multi;

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Once};
use std::time::Duration;

use multi::{Multi, Raw, Who, uniform_404};
use pm_accounts::{HostLimits, KeyPurpose, Role, ServerKey};
use pm_service::pm_policy::audit::{AuditKey, HmacKey};
use pm_service::pm_policy::checkpoint::Checkpoint;
use pm_service::pm_store::{IdentityRow, NewExchange, Store};
use pm_service::{AuditVerifyOptions, SendStep, Step, Workflow};
use serde_json::{Value, json};

const PASS: &str = "Unique-Passphrase-7f3a91c2";
const WRONG: &str = "Another-Passphrase-0b44d1e8";

/// What the tracing output of this test binary holds (the passphrase must not be in it).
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

async fn start() -> Multi {
    capture_logs();
    Multi::start_with(limits(), |c| {
        c.maintenance_every = Duration::from_secs(3600);
        c.vault_cost = pm_vault::Cost::insecure_for_tests();
    })
    .await
}

fn url(project: &str, rest: &str) -> String {
    format!("/api/v1/projects/{project}{rest}")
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

fn sealed_of(m: &Multi, id: &str) -> PathBuf {
    m.home.join("projects").join(id).join("project.pmlock")
}

fn state_of(m: &Multi, id: &str) -> String {
    m.accounts.get_project(id).unwrap().unwrap().state
}

/// What the seeded project holds that must not leave in a scrubbed export.
const SECRETS: [&str; 7] = [
    "SECRET_COOKIE_VALUE",
    "SECRET_BEARER_VALUE",
    "SECRET_LOGIN_PASSWORD",
    "SECRET_STEP_HEADER",
    "SECRET_MACRO_PASSWORD",
    "SECRET_PROXY_PASSWORD",
    "SECRET_WORKFLOW_TOKEN",
];

/// The recorded traffic: invalid UTF-8, a cookie. Never changed by an export.
fn traffic() -> Vec<NewExchange> {
    let req =
        b"GET /s HTTP/1.1\r\nHost: seed.example\r\nCookie: sid=RECORDED_COOKIE\r\nX-Bin: \xff\xfe\x00\x80\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nSet-Cookie: sid=RECORDED_COOKIE\r\nContent-Length: 4\r\n\r\n\xff\xfe\x00\x01";
    (0..3)
        .map(|i| NewExchange {
            ts_ms: i,
            source: "proxy".into(),
            actor_id: "human:seed".into(),
            scheme: "https".into(),
            host: "seed.example".into(),
            port: 443,
            method: "GET".into(),
            path: format!("/s/{i}"),
            status: Some(200),
            request: req.to_vec(),
            response: Some(resp.to_vec()),
            ..Default::default()
        })
        .collect()
}

/// Writes credentials of every kind and some traffic into a project's closed file; returns the exchange ids.
fn seed(m: &Multi, id: &str) -> Vec<i64> {
    let mut s = Store::open(&file_of(m, id)).unwrap();
    let identity = json!({
        "name": "bob",
        "role": "user",
        "auth": {
            "cookies": [["session", SECRETS[0]]],
            "headers": [["Authorization", format!("Bearer {}", SECRETS[1])]]
        },
        "health": null,
        "login": { "steps": [{
            "url": "http://127.0.0.1:9",
            "request": format!("POST /login HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\n\r\npassword={}", SECRETS[2]),
            "set_headers": [["X-Auth", SECRETS[3]]]
        }] }
    });
    s.upsert_identity(&IdentityRow {
        name: "bob".into(),
        role: "user".into(),
        data: identity.to_string(),
        created_by: "human:seed".into(),
        status: "ok".into(),
        updated_ms: 1,
        hosts: Some(vec!["127.0.0.1".into()]),
    })
    .unwrap();
    let session = json!({
        "macros": [{ "name": "login", "use_cookie_jar": false, "steps": [{
            "url": "http://127.0.0.1:9",
            "request": format!("POST /l HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\npassword={}", SECRETS[4]),
            "extract": []
        }] }],
        "rules": [],
        "saved_by": "human:seed"
    });
    s.set_setting("session_handling", &session.to_string()).unwrap();
    let net = json!({
        "upstream_rules": [{ "match": ["*.corp.example"], "via": "http://proxy.invalid:3128", "username": "u", "password": SECRETS[5] }]
    });
    s.set_setting("network", &net.to_string()).unwrap();
    let wf = Workflow {
        id: 1,
        name: "login-flow".into(),
        steps: vec![Step::Send(SendStep {
            raw: Some(format!(
                "GET /me HTTP/1.1\r\nHost: seed.example\r\nAuthorization: Bearer {}\r\n\r\n",
                SECRETS[6]
            )),
            ..Default::default()
        })],
        ..Default::default()
    };
    s.set_setting("workflows", &serde_json::to_string(&vec![wf]).unwrap()).unwrap();
    s.insert_exchanges(&traffic()).unwrap()
}

/// Reads a downloaded file as a project (a copy made beside the server home, never the live one).
fn open_copy(m: &Multi, bytes: &[u8], tag: &str) -> (Store, PathBuf) {
    let path = m.home.join(format!("received-{tag}.pmproj"));
    std::fs::write(&path, bytes).unwrap();
    (Store::open(&path).unwrap(), path)
}

fn checkpoint_of(r: &Raw) -> Checkpoint {
    let b64 = r.header("x-proxymind-checkpoint").expect("a checkpoint header");
    let bytes = decode_base64(b64);
    serde_json::from_slice(&bytes).expect("the checkpoint is JSON")
}

fn decode_base64(s: &str) -> Vec<u8> {
    let val = |c: u8| match c {
        b'A'..=b'Z' => c - b'A',
        b'a'..=b'z' => c - b'a' + 26,
        b'0'..=b'9' => c - b'0' + 52,
        b'+' => 62,
        b'/' => 63,
        _ => 0,
    };
    let clean: Vec<u8> = s.bytes().filter(|c| *c != b'=').collect();
    let mut out = Vec::new();
    for ch in clean.chunks(4) {
        let n = ch.iter().enumerate().fold(0u32, |a, (i, c)| a | (u32::from(val(*c)) << (18 - 6 * i)));
        out.push((n >> 16) as u8);
        if ch.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if ch.len() > 3 {
            out.push(n as u8);
        }
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let d = ring::digest::digest(&ring::digest::SHA256, bytes);
    d.as_ref().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// The chain of an exported file, checked with the project's key and the checkpoint that came beside it.
fn verify_export(id: &str, file: &Path, cp: &Checkpoint) -> pm_service::AuditVerification {
    let key = ServerKey::from_bytes([9; 32]).derive_for(KeyPurpose::AuditChain, id);
    let key: Arc<dyn AuditKey> = Arc::new(HmacKey::new(&key).unwrap());
    let store = Store::open_read_only(file).unwrap();
    pm_service::verify_audit_report(
        &store,
        &AuditVerifyOptions {
            key: Some(key),
            require_keyed: true,
            checkpoints: vec![cp.clone()],
            trusted_signer: None,
            pinned_fingerprint: None,
        },
    )
}

async fn export(m: &Multi, who: &Who, p: &str, body: &Value) -> Raw {
    m.call_raw(who, "POST", &url(p, "/project/export"), Some(body)).await
}

async fn seal_call(m: &Multi, who: &Who, p: &str, body: Value) -> Raw {
    m.call_raw(who, "POST", &url(p, "/project/seal"), Some(&body)).await
}

async fn unseal_call(m: &Multi, who: &Who, p: &str, pass: &str) -> Raw {
    m.call_raw(who, "POST", &url(p, "/project/unseal"), Some(&json!({ "passphrase": pass }))).await
}

async fn until(what: &str, f: impl Fn() -> bool) {
    for _ in 0..400 {
        if f() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for: {what}");
}

fn exports_empty(m: &Multi) -> bool {
    std::fs::read_dir(m.home.join("exports")).map_or(true, |mut d| d.next().is_none())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_scrubbed_export_opens_with_the_same_data_and_no_credentials_and_carries_a_checkpoint() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme / Engagement 7", &alice);
    let ids = seed(&m, &p);
    let owner = m.session_of(&alice);

    let r = export(&m, &owner, &p, &json!({})).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.header("content-type"), Some("application/vnd.proxymind.project"));
    let disposition = r.header("content-disposition").unwrap();
    assert!(
        disposition.starts_with("attachment; filename=\"Acme---Engagement-7-") && disposition.ends_with(".pmproj\"")
    );
    assert_eq!(r.header("x-proxymind-export-secrets"), Some("false"));
    assert_eq!(r.header("x-proxymind-export-sealed"), Some("false"));
    assert_eq!(r.header("x-proxymind-project"), Some(p.as_str()));
    assert_eq!(r.header("content-length").unwrap().parse::<usize>().unwrap(), r.body.len());
    assert_eq!(r.header("x-proxymind-export-sha256"), Some(sha256_hex(&r.body).as_str()), "the digest is of what came");
    assert_eq!(r.header("cache-control"), Some("no-store"));

    // The file is a project: it opens, with the same exchanges, byte for byte (ADR-0002), cookies in them included.
    assert!(r.body.starts_with(b"SQLite format 3\0"));
    let (copy, path) = open_copy(&m, &r.body, "scrubbed");
    assert_eq!(copy.count_exchanges().unwrap(), 3);
    let want = traffic();
    for (id, w) in ids.iter().zip(&want) {
        let e = copy.get_exchange(*id).unwrap().unwrap();
        assert_eq!(e.request, w.request, "the request is byte for byte what was recorded");
        assert_eq!(Some(e.response.unwrap()), w.response, "and so is the response");
    }
    assert!(copy.get_setting("project_id").unwrap().as_deref() == Some(p.as_str()), "it is this project");
    // No credential is in it: not in a value, and not anywhere in the file's pages.
    let text = copy.all_text().unwrap();
    for s in SECRETS {
        assert!(!text.contains(s), "{s} is in the scrubbed export's rows");
    }
    let raw = std::fs::read(&path).unwrap();
    for s in SECRETS {
        assert!(!raw.windows(s.len()).any(|w| w == s.as_bytes()), "{s} is in the scrubbed export's bytes");
    }
    assert!(text.contains("RECORDED_COOKIE"), "recorded traffic is evidence and is not rewritten");
    // What is not a credential stays: the identity, its hosts, the macro, the proxy rule, the workflow's name.
    let bob = copy.get_identity("bob").unwrap().unwrap();
    assert_eq!(bob.hosts, Some(vec!["127.0.0.1".to_string()]));
    let data: Value = serde_json::from_str(&bob.data).unwrap();
    assert_eq!(data["auth"]["cookies"], json!([["session", ""]]), "cookie values are blank");
    assert_eq!(data["auth"]["headers"], json!([["Authorization", ""]]), "header values are blank");
    assert!(text.contains("login-flow") && text.contains("proxy.invalid"), "the rest of the settings stay");
    drop(copy);

    // The chain: it verifies with the project's key, and the checkpoint that came beside the file covers the export.
    let cp = checkpoint_of(&r);
    assert!(cp.signature_valid());
    assert_eq!(cp.project_id.as_deref(), Some(p.as_str()));
    let v = verify_export(&p, &path, &cp);
    assert!(v.intact, "{v:?}");
    assert_eq!(v.checkpoints.status, "ok");
    assert!(v.checkpoints.supplied == 1 && v.checkpoints.stored >= 1, "one beside the file, one inside it: {v:?}");
    let store = Store::open_read_only(&path).unwrap();
    let records = store.audit_records().unwrap();
    let export_seq =
        records.iter().find(|r| r.action == "project_exported").expect("the export is in the file's chain").seq;
    assert!(cp.seq >= export_seq, "the checkpoint covers the record of the export itself");
    let detail = &records.iter().find(|r| r.action == "project_exported").unwrap().detail;
    assert!(detail.contains("\"secrets\":false") && detail.contains("\"sealed\":false"), "{detail}");

    // The live project keeps its credentials: the export changed nothing in it.
    let live = m.service(&p).await.store_handle().read(|s| s.all_text()).unwrap();
    for s in SECRETS {
        assert!(live.contains(s), "{s} is gone from the live project");
    }
    // The security log has it, and the temporary file is gone once the download is finished.
    assert!(m.accounts.security_log(50).unwrap().iter().any(|l| l.kind == "project_exported" && l.detail.contains(&p)));
    until("the export file is removed", || exports_empty(&m)).await;
    assert!(m.accounts.verify_security_log().unwrap().is_ok());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn credentials_are_scrubbed_even_when_a_setting_cannot_be_read() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    {
        let mut s = Store::open(&file_of(&m, &p)).unwrap();
        // Not valid for what reads them: a scrub that kept what it could not read would keep a secret.
        s.set_setting("workflows", &format!("not json {}", SECRETS[6])).unwrap();
        s.set_setting("session_handling", &format!("[\"{}\"]", SECRETS[4])).unwrap();
        s.upsert_identity(&IdentityRow {
            name: "broken".into(),
            role: "user".into(),
            data: format!("{{\"auth\": \"{}\"", SECRETS[0]),
            created_by: "human:seed".into(),
            status: "unknown".into(),
            updated_ms: 1,
            hosts: Some(vec![]),
        })
        .unwrap();
    }
    let r = export(&m, &m.session_of(&alice), &p, &json!({})).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let (copy, path) = open_copy(&m, &r.body, "broken");
    let text = copy.all_text().unwrap();
    assert!(!text.contains("SECRET_"), "an unreadable setting is emptied, not kept: {text}");
    assert_eq!(copy.get_setting("workflows").unwrap().as_deref(), Some("[]"));
    assert_eq!(copy.get_identity("broken").unwrap().unwrap().name, "broken", "the identity's name stays");
    let raw = std::fs::read(&path).unwrap();
    assert!(!raw.windows(7).any(|w| w == b"SECRET_"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_export_with_secrets_needs_a_second_sign_in_after_the_request_and_is_audited_apart() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    seed(&m, &p);
    let body = json!({ "secrets": true });

    // The first request is only recorded. It does not export, and neither does asking again with the same sign-in.
    let first = m.session_of(&alice);
    let r = export(&m, &first, &p, &body).await;
    assert_eq!((r.status, code_of(&r).as_str()), (403, "second_sign_in_required"), "{}", r.text());
    assert!(m.accounts.security_log(20).unwrap().iter().any(|l| l.kind == "project_export_secrets_armed"));
    let r = export(&m, &first, &p, &body).await;
    assert_eq!((r.status, code_of(&r).as_str()), (403, "second_sign_in_required"), "the same sign-in never grants it");
    // A sign-in made *before* the request does not count either: it is not "second".
    let earlier = m.session_of(&alice);
    m.clock.advance(5);
    assert_eq!(export(&m, &earlier, &p, &body).await.status, 403);

    // A new sign-in after the request: granted, once. The file is whole.
    let second = m.session_of(&alice);
    let r = export(&m, &second, &p, &body).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.header("x-proxymind-export-secrets"), Some("true"));
    let (copy, path) = open_copy(&m, &r.body, "secrets");
    let text = copy.all_text().unwrap();
    for s in SECRETS {
        assert!(text.contains(s), "{s} should be in an export with secrets");
    }
    drop(copy);
    let cp = checkpoint_of(&r);
    let v = verify_export(&p, &path, &cp);
    assert!(v.intact && v.checkpoints.status == "ok", "{v:?}");
    let store = Store::open_read_only(&path).unwrap();
    let actions: Vec<String> = store.audit_records().unwrap().into_iter().map(|r| r.action).collect();
    assert!(actions.contains(&"project_exported_with_secrets".to_string()), "{actions:?}");
    assert!(!actions.contains(&"project_exported".to_string()), "the record says what it was, not the milder thing");
    let kinds: Vec<String> = m.accounts.security_log(50).unwrap().into_iter().map(|l| l.kind).collect();
    assert!(kinds.contains(&"project_exported_with_secrets".to_string()), "{kinds:?}");
    // It was used up: the same sign-in asks again from the start.
    assert_eq!(code_of(&export(&m, &second, &p, &body).await), "second_sign_in_required");

    // A request nobody follows up expires: a sign-in after a quarter of an hour does not complete it.
    m.clock.advance(1000);
    let late = m.session_of(&alice);
    assert_eq!(export(&m, &late, &p, &body).await.status, 403, "that request is stale: it is a new one");
    m.clock.advance(2);
    let again = m.session_of(&alice);
    assert_eq!(export(&m, &again, &p, &body).await.status, 200, "and a sign-in after the new one completes it");
    // The sign-in must also be recent: five minutes.
    assert_eq!(export(&m, &again, &p, &body).await.status, 403);
    let fresh_enough = m.session_of(&alice);
    m.clock.advance(400);
    assert_eq!(export(&m, &fresh_enough, &p, &body).await.status, 403, "a sign-in 400 s old is too old for secrets");
    // Without the flag nothing of this applies.
    assert_eq!(export(&m, &fresh_enough, &p, &json!({})).await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whole_file_export_needs_an_owner_who_is_a_person_with_a_fresh_sign_in() {
    let m = start().await;
    let (alice, bob, carol, dan) = (m.user("alice"), m.user("bob"), m.user("carol"), m.user("dan"));
    let p = m.project("Acme", &alice);
    m.member(&p, &alice, &bob, Role::Tester);
    m.member(&p, &alice, &carol, Role::Viewer);
    let body = json!({});
    // A tester and a viewer: 403, and so with the passphrase and the secrets flag (the role decides first).
    for who in [&bob, &carol] {
        let s = m.session_of(who);
        for b in [json!({}), json!({ "secrets": true }), json!({ "passphrase": PASS })] {
            let r = export(&m, &s, &p, &b).await;
            assert_eq!(r.status, 403, "{}", r.text());
        }
    }
    // A token, even an owner's agent token: a person exports a project, never an agent.
    let token = Who::Token(m.token(&alice, &p, "claude", Role::Tester));
    let r = export(&m, &token, &p, &body).await;
    assert_eq!((r.status, code_of(&r).as_str()), (403, "token_not_allowed"), "{}", r.text());
    // Nobody signed in, a stranger, and an administrator who is not a member: the usual answers.
    assert_eq!(export(&m, &Who::Nobody, &p, &body).await.status, 401);
    let r = export(&m, &m.session_of(&dan), &p, &body).await;
    assert!(r.status == 404 && uniform_404(&r.text()), "{} {}", r.status, r.text());
    assert_eq!(export(&m, &m.session_of(&m.admin), &p, &body).await.status, 404);
    // The legacy form of the route answers a non-member with 403, as every project route does.
    let r = m.call_raw(&m.session_of(&dan), "POST", "/api/v1/project/export", Some(&body)).await;
    assert_eq!(r.status, 403);

    // The owner, with a sign-in that is no longer fresh: asked to sign in again, nothing recorded or made.
    let owner = m.session_of(&alice);
    m.clock.advance(3 * 3600);
    let r = export(&m, &owner, &p, &body).await;
    assert_eq!((r.status, code_of(&r).as_str()), (403, "fresh_login_required"), "{}", r.text());
    let owner = m.session_of(&alice);
    assert_eq!(export(&m, &owner, &p, &body).await.status, 200);
    // Of all that, one export happened, and the project's chain has exactly one record of it.
    let records = m.service(&p).await.store_handle().read(|s| s.audit_records()).unwrap();
    assert_eq!(records.iter().filter(|r| r.action == "project_exported").count(), 1);
    assert!(
        !m.accounts.security_log(200).unwrap().iter().any(|l| l.kind == "project_export_secrets_armed"),
        "a refused role never arms an export with secrets"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_export_opens_only_with_its_passphrase_and_the_passphrase_is_nowhere() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    seed(&m, &p);
    let owner = m.session_of(&alice);
    let mut answers: Vec<String> = Vec::new();

    let r = export(&m, &owner, &p, &json!({ "passphrase": PASS })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(r.header("content-type"), Some("application/vnd.proxymind.project-sealed"));
    assert_eq!(r.header("x-proxymind-export-sealed"), Some("true"));
    assert!(r.header("content-disposition").unwrap().ends_with(".pmlock\""));
    assert!(pm_vault::is_sealed(&r.body) && !r.body.starts_with(b"SQLite"), "it is a sealed file, not a project");
    assert_eq!(r.header("x-proxymind-export-sha256"), Some(sha256_hex(&r.body).as_str()));
    // With the passphrase it is the scrubbed project; with another it does not open, and neither does a damaged copy.
    let mut plain = Vec::new();
    pm_vault::open(&mut &r.body[..], &mut plain, PASS).unwrap();
    let (copy, path) = open_copy(&m, &plain, "sealed");
    assert_eq!(copy.count_exchanges().unwrap(), 3);
    for s in SECRETS {
        assert!(!copy.all_text().unwrap().contains(s), "a sealed export is scrubbed too");
    }
    let cp = checkpoint_of(&r);
    assert!(verify_export(&p, &path, &cp).intact);
    assert!(matches!(pm_vault::open(&mut &r.body[..], &mut Vec::new(), WRONG), Err(pm_vault::VaultError::Decrypt)));
    let mut cut = r.body.clone();
    cut.truncate(cut.len() - 3);
    assert!(pm_vault::open(&mut &cut[..], &mut Vec::new(), PASS).is_err());
    // The sealed bytes do not hold the project's text.
    assert!(!r.body.windows(9).any(|w| w == b"seed.exam"), "the sealed file is encrypted");

    // With secrets and a passphrase: both second-sign-in and sealing.
    let both = json!({ "secrets": true, "passphrase": PASS });
    let armed = export(&m, &owner, &p, &both).await;
    assert_eq!(armed.status, 403);
    answers.push(armed.text());
    m.clock.advance(2);
    let r = export(&m, &m.session_of(&alice), &p, &both).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let mut plain = Vec::new();
    pm_vault::open(&mut &r.body[..], &mut plain, PASS).unwrap();
    let (copy, _) = open_copy(&m, &plain, "sealed-secrets");
    assert!(copy.all_text().unwrap().contains(SECRETS[0]));

    // Refusals: a weak passphrase, and a body that is not what is asked (the error never repeats the value).
    let owner = m.session_of(&alice);
    for (body, want) in [
        (json!({ "passphrase": "short" }), 400),
        (json!({ "passphrase": "" }), 400),
        (json!({ "passphrase": 1234567890123456789_i64 }), 422),
        (json!({ "passphrase": PASS, "secret": "x" }), 422),
    ] {
        let r = export(&m, &owner, &p, &body).await;
        assert_eq!(r.status, want, "{body}: {}", r.text());
        assert!(!r.text().contains("1234567890123456789") && !r.text().contains(PASS), "{}", r.text());
        answers.push(r.text());
    }
    assert_eq!(code_of(&export(&m, &owner, &p, &json!({ "passphrase": "short" })).await), "weak_passphrase");

    // The passphrase is in no log, audit detail, record of the file or answer. Neither is the wrong one.
    let _ = pm_vault::open(&mut &r.body[..], &mut Vec::new(), WRONG);
    let live = m.service(&p).await;
    tracing::warn!("log capture check");
    assert!(logged().contains("log capture check"), "the test sees the server's log");
    let mut everything = String::new();
    everything.push_str(&format!("{:?}", m.accounts.security_log(1000).unwrap()));
    everything.push_str(&format!("{:?}", live.audit_list(1000).unwrap()));
    everything.push_str(&live.store_handle().read(|s| s.all_text()).unwrap());
    everything.push_str(&logged());
    everything.push_str(&answers.join("\n"));
    for needle in [PASS, WRONG] {
        assert!(!everything.contains(needle), "a passphrase is in a log, record or answer");
    }
    // The audit record of a sealed export says only that it was sealed.
    let sealed_records: Vec<String> = live
        .store_handle()
        .read(|s| s.audit_records())
        .unwrap()
        .into_iter()
        .filter(|r| r.action.starts_with("project_exported"))
        .map(|r| r.detail)
        .collect();
    assert!(sealed_records.iter().any(|d| d.contains("\"sealed\":true")), "{sealed_records:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_export_at_a_time_and_none_when_the_disk_is_short() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    seed(&m, &p);
    let owner = m.session_of(&alice);
    let held = m.host.begin_op(&p).expect("nothing is running");
    let r = export(&m, &owner, &p, &json!({})).await;
    assert_eq!((r.status, code_of(&r).as_str()), (409, "operation_in_progress"));
    drop(held);
    assert_eq!(export(&m, &owner, &p, &json!({})).await.status, 200);

    let short = Multi::start_with(limits(), |c| {
        c.maintenance_every = Duration::from_secs(3600);
        c.free_disk = Arc::new(|_| Some(0));
    })
    .await;
    let alice = short.user("alice");
    let p = short.project("Acme", &alice);
    seed(&short, &p);
    let r = export(&short, &short.session_of(&alice), &p, &json!({})).await;
    assert_eq!((r.status, code_of(&r).as_str()), (507, "disk_low"), "{}", r.text());
    let records = short.service(&p).await.store_handle().read(|s| s.audit_records()).unwrap();
    assert!(!records.iter().any(|r| r.action.starts_with("project_exported")), "nothing was exported or recorded");
    assert!(exports_empty(&short));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn seal_at_rest_replaces_the_file_and_unseal_brings_back_the_same_data() {
    let m = start().await;
    let (alice, bob) = (m.user("alice"), m.user("bob"));
    let p = m.project("Acme", &alice);
    m.member(&p, &alice, &bob, Role::Tester);
    let ids = seed(&m, &p);
    let owner = m.session_of(&alice);
    // The project is open and has a backup: both are things a seal has to deal with.
    drop(m.service(&p).await);
    let row = m.accounts.get_project(&p).unwrap().unwrap();
    m.host.lifecycle().backup(&row, 1_700_000_000_000).unwrap();
    assert!(m.home.join("backups").join(&p).is_dir());
    let before = m.service(&p).await.store_handle().read(|s| s.count_exchanges()).unwrap();

    // Refusals that change nothing: no confirmation, a weak passphrase, a tester, a token.
    assert_eq!(seal_call(&m, &owner, &p, json!({ "passphrase": PASS, "confirm": false })).await.status, 400);
    assert_eq!(
        code_of(&seal_call(&m, &owner, &p, json!({ "passphrase": "short", "confirm": true })).await),
        "weak_passphrase"
    );
    let r = seal_call(&m, &m.session_of(&bob), &p, json!({ "passphrase": PASS, "confirm": true })).await;
    assert_eq!(r.status, 403);
    let token = Who::Token(m.token(&alice, &p, "claude", Role::Tester));
    let r = seal_call(&m, &token, &p, json!({ "passphrase": PASS, "confirm": true })).await;
    assert_eq!((r.status, code_of(&r).as_str()), (403, "token_not_allowed"));
    assert_eq!(state_of(&m, &p), "active");

    // Seal: the project is archived, its file is a `.pmlock`, the plaintext and the backups are gone.
    let r = seal_call(&m, &owner, &p, json!({ "passphrase": PASS, "confirm": true })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(json_of(&r.text())["state"], "sealed");
    assert_eq!(state_of(&m, &p), "sealed");
    let (file, lock) = (file_of(&m, &p), sealed_of(&m, &p));
    assert!(lock.exists(), "the sealed file is there");
    for suffix in ["", "-wal", "-shm"] {
        assert!(!PathBuf::from(format!("{}{suffix}", file.display())).exists(), "plaintext {suffix} is gone");
    }
    assert!(!m.home.join("backups").join(&p).exists(), "a backup is a plaintext copy: it goes with the file");
    assert!(m.host.open_ids().is_empty());
    let head = std::fs::read(&lock).unwrap();
    assert!(pm_vault::is_sealed(&head) && !head.windows(9).any(|w| w == b"seed.exam"));
    // Nothing opens it, whoever asks, and the list and the administrator's view say so.
    let r = m.call_raw(&owner, "GET", &url(&p, "/status"), None).await;
    assert!(r.status == 404 && uniform_404(&r.text()), "{} {}", r.status, r.text());
    let (_, list) = m.call(&owner, "GET", "/api/v1/projects", None).await;
    assert_eq!(json_of(&list)[0]["state"], "sealed");
    let (_, admin_list) = m.call(&m.session_of(&m.admin), "GET", "/api/v1/admin/projects", None).await;
    assert_eq!(json_of(&admin_list)[0]["state"], "sealed");
    // A sealed project cannot be exported (nothing is open), archived again or deleted until it is unsealed.
    assert_eq!(export(&m, &owner, &p, &json!({})).await.status, 404);
    let r = m.call_raw(&owner, "DELETE", &url(&p, "/project"), Some(&json!({ "confirm_name": "Acme" }))).await;
    assert_eq!(r.status, 409, "{}", r.text());
    assert!(r.text().contains("unseal"));
    // It was made with the passphrase and no other.
    let mut plain = Vec::new();
    pm_vault::open(&mut std::io::BufReader::new(std::fs::File::open(&lock).unwrap()), &mut plain, PASS).unwrap();
    assert!(matches!(
        pm_vault::open(&mut std::io::BufReader::new(std::fs::File::open(&lock).unwrap()), &mut Vec::new(), WRONG),
        Err(pm_vault::VaultError::Decrypt)
    ));
    let (copy, _) = open_copy(&m, &plain, "unsealed-by-hand");
    assert_eq!(copy.count_exchanges().unwrap(), before);
    drop(copy);

    // Unseal: a tester cannot; a wrong passphrase leaves it sealed; the right one brings the file back as archived.
    assert_eq!(unseal_call(&m, &m.session_of(&bob), &p, PASS).await.status, 403);
    let r = unseal_call(&m, &owner, &p, WRONG).await;
    assert_eq!((r.status, code_of(&r).as_str()), (400, "wrong_passphrase"), "{}", r.text());
    assert_eq!(state_of(&m, &p), "sealed");
    assert!(!file.exists() && lock.exists());
    // Time passes: a sign-in that is no longer fresh must sign in again, for sealing and for unsealing alike.
    m.clock.advance(3 * 3600);
    let r = unseal_call(&m, &owner, &p, PASS).await;
    assert_eq!((r.status, code_of(&r).as_str()), (403, "fresh_login_required"));
    let owner = m.session_of(&alice);
    let r = unseal_call(&m, &owner, &p, PASS).await;
    assert_eq!(r.status, 200, "{}", r.text());
    assert_eq!(json_of(&r.text())["state"], "archived");
    assert!(file.exists() && !lock.exists(), "the file is back and the sealed file is gone");
    assert_eq!(unseal_call(&m, &owner, &p, PASS).await.status, 409, "it is not sealed any more");
    // Unarchive: the same data, byte for byte, and the chain tells what happened.
    let r = m.call_raw(&owner, "POST", &url(&p, "/project/unarchive"), None).await;
    assert_eq!(r.status, 200, "{}", r.text());
    let svc = m.service(&p).await;
    assert_eq!(svc.store_handle().read(|s| s.count_exchanges()).unwrap(), before);
    for (id, w) in ids.iter().zip(&traffic()) {
        let e = svc.store_handle().read(|s| s.get_exchange(*id)).unwrap().unwrap();
        assert_eq!(e.request, w.request);
        assert_eq!(e.response, w.response);
    }
    let actions: Vec<String> =
        svc.store_handle().read(|s| s.audit_records()).unwrap().into_iter().map(|r| r.action).collect();
    for a in ["project_archived", "project_sealed", "project_unsealed", "project_unarchived"] {
        assert!(actions.contains(&a.to_string()), "{a} not in {actions:?}");
    }
    let kinds: Vec<String> = m.accounts.security_log(200).unwrap().into_iter().map(|l| l.kind).collect();
    for k in ["project_sealed", "project_unsealed"] {
        assert!(kinds.contains(&k.to_string()), "{k} not in {kinds:?}");
    }
    // The passphrase is nowhere.
    let mut everything = format!("{:?}", m.accounts.security_log(1000).unwrap());
    everything.push_str(&format!("{:?}", svc.audit_list(1000).unwrap()));
    everything.push_str(&svc.store_handle().read(|s| s.all_text()).unwrap());
    everything.push_str(&logged());
    assert!(!everything.contains(PASS) && !everything.contains(WRONG));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sealed_archived_project_unseals_and_five_wrong_passphrases_stop_the_tries() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    seed(&m, &p);
    let owner = m.session_of(&alice);
    // An archived project can be sealed, the same way.
    let r = m.call_raw(&owner, "POST", &url(&p, "/project/archive"), Some(&json!({ "confirm": true }))).await;
    assert_eq!(r.status, 200);
    let r = seal_call(&m, &owner, &p, json!({ "passphrase": PASS, "confirm": true })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    // Nothing to unseal for an active project; the route is for sealed ones only.
    let other = m.project("Other", &alice);
    let r = unseal_call(&m, &owner, &other, PASS).await;
    assert_eq!((r.status, code_of(&r).as_str()), (409, "project_state"), "{}", r.text());
    for _ in 0..5 {
        assert_eq!(code_of(&unseal_call(&m, &owner, &p, WRONG).await), "wrong_passphrase");
    }
    let r = unseal_call(&m, &owner, &p, PASS).await;
    assert_eq!(r.status, 429, "the sixth try is stopped even with the right passphrase: {}", r.text());
    assert!(r.header("retry-after").is_some());
    assert_eq!(state_of(&m, &p), "sealed");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_after_a_stop_in_the_middle_settles_the_files_with_the_catalogue() {
    let m = start().await;
    let alice = m.user("alice");
    let p = m.project("Acme", &alice);
    seed(&m, &p);
    let owner = m.session_of(&alice);
    let (file, lock) = (file_of(&m, &p), sealed_of(&m, &p));
    // Stopped after the row said `sealed` and before the plaintext went: both files are there.
    let plaintext = {
        drop(m.service(&p).await);
        let r = m.call_raw(&owner, "POST", &url(&p, "/project/archive"), Some(&json!({ "confirm": true }))).await;
        assert_eq!(r.status, 200);
        until("closed", || m.host.open_ids().is_empty()).await;
        std::fs::read(&file).unwrap()
    };
    let r = seal_call(&m, &owner, &p, json!({ "passphrase": PASS, "confirm": true })).await;
    assert_eq!(r.status, 200, "{}", r.text());
    std::fs::write(&file, &plaintext).unwrap();
    std::fs::write(format!("{}.partial", lock.display()), b"half a sealed file").unwrap();
    let stray = m.home.join("backups").join(&p);
    std::fs::create_dir_all(&stray).unwrap();
    std::fs::write(stray.join("20260101T000000000Z.pmproj"), &plaintext).unwrap();
    m.host.recover().await;
    assert!(!stray.exists(), "a sealed project has no backups: they are plaintext copies");
    assert!(!file.exists(), "a sealed project has no plaintext beside its sealed file");
    assert!(lock.exists() && !PathBuf::from(format!("{}.partial", lock.display())).exists());
    // Stopped after unsealing and before the row changed: the plaintext is there and the row still says sealed.
    // (the sealed file is the project, so the plaintext is removed again, and the unseal is simply asked for again)
    // Stopped after the row said `archived` and before the sealed file went: it is a stale copy and goes.
    let r = unseal_call(&m, &owner, &p, PASS).await;
    assert_eq!(r.status, 200, "{}", r.text());
    std::fs::write(&lock, b"PMLOCK1\0stale").unwrap();
    m.host.recover().await;
    assert!(file.exists() && !lock.exists(), "a project that is not sealed has no sealed file beside its plaintext");
    assert_eq!(state_of(&m, &p), "archived");
    // The temporary files of an export that a stop interrupted are swept.
    let dir = m.home.join("exports");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("export-left.pmproj"), b"x").unwrap();
    m.host.recover().await;
    assert!(exports_empty(&m));
}
