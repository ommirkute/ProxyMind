//! ADR-0023 step 5 at the service layer: `Service::project_export` and `scrub_secrets`. The HTTP side (sign-ins,
//! sealing, downloads) is `pm-api/tests/export.rs`.

use pm_service::pm_policy::checkpoint::Checkpoint;
use pm_service::pm_policy::{Actor, ActorKind, Policy, Roe};
use pm_service::pm_store::{IdentityRow, Store};
use pm_service::{ProjectExportOptions, Service, scrub_secrets};
use serde_json::json;

const ROE: &str = "version: 1\nscope:\n  include: [\"http://127.0.0.1/\"]\n";

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pm-export-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn identity(store: &mut Store, name: &str, data: &str) {
    store
        .upsert_identity(&IdentityRow {
            name: name.into(),
            role: "user".into(),
            data: data.into(),
            created_by: "human:local".into(),
            status: "ok".into(),
            updated_ms: 1,
            hosts: Some(vec!["shop.test".into()]),
        })
        .unwrap();
}

#[test]
fn the_scrub_blanks_credentials_keeps_structure_and_empties_what_it_cannot_read() {
    let dir = temp("scrub");
    let mut s = Store::open(&dir.join("p.pmproj")).unwrap();
    identity(
        &mut s,
        "alice",
        &json!({
            "name": "alice", "role": "user",
            "auth": { "cookies": [["sid", "S3CR3T1"], ["b", "S3CR3T2"]], "headers": [["Authorization", "Bearer S3CR3T3"]] },
            "health": { "url": "http://shop.test/me", "request": "GET /me HTTP/1.1\r\nHost: shop.test\r\nAuthorization: Bearer S3CR3T4\r\n\r\n" },
            "login": { "steps": [{ "url": "http://shop.test", "request": "POST /l HTTP/1.1\r\nHost: shop.test\r\n\r\npw=S3CR3T5",
                                    "set_headers": [["X-A", "S3CR3T6"], ["X-B", "{{token}}"]] }] }
        })
        .to_string(),
    );
    identity(&mut s, "garbled", "{\"auth\": \"S3CR3T7\"");
    s.set_setting("network", &json!({ "upstream_rules": [{ "via": "http://p:1", "password": "S3CR3T8" }, { "via": "direct", "password": "" }], "upstream": { "password": "S3CR3T9" } }).to_string()).unwrap();
    s.set_setting("session_handling", &json!({ "macros": [{ "name": "m", "steps": [{ "url": "http://shop.test", "request": "POST / HTTP/1.1\r\nHost: shop.test\r\n\r\nS3CR3T10" }] }], "rules": [{ "name": "r", "set": [{ "name": "X", "value": "S3CR3T11" }, { "name": "Y", "value": "{{v}}" }] }] }).to_string()).unwrap();
    s.set_setting("workflows", "this is not json S3CR3T12").unwrap();

    let report = scrub_secrets(&mut s).unwrap();
    assert_eq!(report.identities, 2);
    assert_eq!((report.upstream_passwords, report.session_macro_steps, report.session_values), (2, 1, 1));
    assert_eq!(report.emptied, ["identity garbled", "workflows"]);
    let text = s.all_text().unwrap();
    assert!(!text.contains("S3CR3T"), "a credential is left: {text}");
    // What is not a credential stays, including a reference to a variable.
    let alice: serde_json::Value = serde_json::from_str(&s.get_identity("alice").unwrap().unwrap().data).unwrap();
    assert_eq!(alice["auth"]["cookies"], json!([["sid", ""], ["b", ""]]));
    assert_eq!(alice["login"]["steps"][0]["set_headers"], json!([["X-A", "[hidden]"], ["X-B", "{{token}}"]]));
    assert!(alice["login"]["steps"][0]["request"].as_str().unwrap().starts_with("POST /l HTTP/1.1"));
    assert_eq!(s.get_identity("alice").unwrap().unwrap().hosts, Some(vec!["shop.test".to_string()]));
    let net: serde_json::Value = serde_json::from_str(&s.get_setting("network").unwrap().unwrap()).unwrap();
    assert_eq!(net["upstream_rules"][0]["via"], "http://p:1");
    assert_eq!(net["upstream_rules"][0]["password"], "");
    // Doing it again changes nothing.
    assert_eq!(scrub_secrets(&mut s).unwrap().upstream_passwords, 0);
}

#[test]
fn an_export_is_made_by_an_owner_and_carries_a_checkpoint_that_covers_it() {
    let dir = temp("export");
    let mut store = Store::open(&dir.join("p.pmproj")).unwrap();
    identity(&mut store, "alice", &json!({ "name": "alice", "auth": { "cookies": [["sid", "S3CR3T1"]] } }).to_string());
    let svc = Service::new(store, Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    svc.attach_plugin_home(dir.join("home"));
    let human = Actor { kind: ActorKind::Human, name: "local".into() };
    let agent = Actor { kind: ActorKind::Agent, name: "claude".into() };
    let out = dir.join("exports");
    // An agent never exports the project file.
    assert!(svc.project_export(&agent, ProjectExportOptions::default(), &out).is_err());
    assert!(!out.exists() || std::fs::read_dir(&out).unwrap().next().is_none());

    let made = svc.project_export(&human, ProjectExportOptions::default(), &out).unwrap();
    assert!(
        made.path.starts_with(&out) && made.bytes > 0 && made.bytes == std::fs::metadata(&made.path).unwrap().len()
    );
    assert_eq!(made.project_id, svc.project_id().unwrap());
    assert!(made.scrub.as_ref().is_some_and(|r| r.identities == 1));
    let copy = Store::open_read_only(&made.path).unwrap();
    assert!(!copy.all_text().unwrap().contains("S3CR3T1"));
    // The checkpoint is signed, names this project, covers the record of the export, and is in the file too.
    let cp: &Checkpoint = &made.checkpoint;
    assert!(cp.signature_valid());
    assert_eq!(cp.project_id.as_deref(), Some(made.project_id.as_str()));
    let records = copy.audit_records().unwrap();
    let at = records.iter().find(|r| r.action == "project_exported").expect("recorded").seq;
    assert!(cp.seq >= at);
    assert!(copy.audit_checkpoints().unwrap().iter().any(|(seq, _, _)| *seq == cp.seq), "the file carries its own");
    pm_service::pm_policy::checkpoint::check(cp, &records, None, Some(&made.project_id)).unwrap();
    // The live project was not scrubbed.
    assert!(svc.store_handle().read(|s| s.all_text()).unwrap().contains("S3CR3T1"));

    let whole = svc.project_export(&human, ProjectExportOptions { secrets: true, sealed: false }, &out).unwrap();
    assert!(whole.scrub.is_none());
    assert!(Store::open_read_only(&whole.path).unwrap().all_text().unwrap().contains("S3CR3T1"));
    let actions: Vec<String> =
        svc.store_handle().read(|s| s.audit_records()).unwrap().into_iter().map(|r| r.action).collect();
    assert!(actions.contains(&"project_exported".to_string()));
    assert!(actions.contains(&"project_exported_with_secrets".to_string()));
    svc.audit_verify().unwrap();
}

// ---- ADR-0023 step 9: the scrub against the schema as it is now ---------------------------------------------------

/// Every project setting key the code names (`const X_SETTING: &str = "key"` in `pm-service` and `pm-store`), found
/// by reading the sources, so a setting added later is in this list or the test fails.
fn setting_keys_in_the_sources() -> std::collections::BTreeSet<String> {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let mut keys = std::collections::BTreeSet::new();
    for krate in ["pm-service", "pm-store"] {
        let mut stack = vec![root.join(krate).join("src")];
        while let Some(dir) = stack.pop() {
            for entry in std::fs::read_dir(&dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    for line in std::fs::read_to_string(&path).unwrap().lines() {
                        let line = line.trim_start();
                        let named = line.starts_with("pub const ") || line.starts_with("const ");
                        if named
                            && let Some((name, rest)) = line.split_once(": &str = \"")
                            && name.trim_end().ends_with("_SETTING")
                            && let Some((key, _)) = rest.split_once('"')
                        {
                            keys.insert(key.to_string());
                        }
                    }
                }
            }
        }
    }
    keys
}

/// How each project setting is treated by an export without secrets. A setting the code adds must be put here, with
/// the decision, or `every_setting_has_a_decision_in_the_export_scrub` fails: that is the point of the test.
const SETTING_DECISIONS: &[(&str, &str)] = &[
    // Scrubbed (`scrub_secrets`).
    ("network", "scrubbed: upstream proxy passwords blank"),
    ("session_handling", "scrubbed: macro requests and rule values hidden"),
    ("workflows", "scrubbed: request templates and values hidden"),
    ("match_replace_rules", "scrubbed: request rules hidden and off"),
    // Carry no credential: names, flags, counts, public addresses, host patterns, templates.
    ("roe", "no secret: the rules of engagement"),
    (
        "assistant",
        "no secret: the model's address and the NAME of a key variable, never a key (model-keys.json is in the home)",
    ),
    (
        "integrations",
        "no secret: where each secret is kept (slot to `saved` or `env:NAME`); the values are in the home",
    ),
    ("capture", "no secret: the in-scope-only flag"),
    ("devices", "no secret: client address to device name"),
    ("history_recording", "no secret: recording switches"),
    ("report_templates", "no secret: report layout"),
    ("scan_profiles", "no secret: scan settings"),
    ("graphql_import", "no secret: the URL and schema last imported"),
    ("openapi_import", "no secret: the URL and spec last imported"),
    ("proxy_listeners", "no secret: listener addresses and client allow-lists"),
    ("oast_public_url", "no secret: a public address"),
    ("oast_dns_domain", "no secret: a public name"),
    ("oast_smtp", "no secret: a listener address"),
    ("project_id", "no secret: the id"),
];

#[test]
fn every_setting_has_a_decision_in_the_export_scrub() {
    let known: std::collections::BTreeSet<&str> = SETTING_DECISIONS.iter().map(|d| d.0).collect();
    let found = setting_keys_in_the_sources();
    let undecided: Vec<&String> = found.iter().filter(|k| !known.contains(k.as_str())).collect();
    assert!(
        undecided.is_empty(),
        "a project setting has no decision for the export without secrets: {undecided:?}. If it can hold a credential, \
         scrub it in pm-service/src/export.rs (`scrub_secrets`) and say so here; if not, list it with the reason."
    );
}

/// Every table of the project file, with what an export without secrets does about it. A table added by a migration
/// must be put here (the import's coverage test makes the same demand for the copy).
const TABLE_DECISIONS: &[(&str, &str)] = &[
    ("exchanges", "evidence: recorded traffic is never rewritten (ADR-0002); the dialog says so"),
    ("blobs", "evidence: the bytes of recorded traffic"),
    ("streams", "evidence: recorded raw streams"),
    ("stream_chunks", "evidence: recorded raw streams"),
    ("ws_messages", "evidence: recorded WebSocket messages"),
    ("findings", "evidence: written from recorded traffic by a person or an agent through the redactor"),
    ("proofs", "evidence: re-sent requests and their answers"),
    ("authz_results", "evidence: authorization test results"),
    ("hypotheses", "text a person or an agent wrote, through the redactor"),
    ("organizer", "notes a person wrote"),
    (
        "comments",
        "scrubbed: every live comment's text becomes a marker (an internal comment is raw text a tester typed); who, when, \
         target and audience stay",
    ),
    ("comment_revisions", "scrubbed: dropped (every earlier text of a comment); the head keeps only the marker"),
    ("agent_memory", "text an agent wrote, through the redactor"),
    ("assistant_chats", "model conversation, through the redactor"),
    ("ai_scans", "model scan log, through the redactor"),
    ("attack_paths", "text an agent wrote, through the redactor"),
    ("model_snapshots", "the app model learned from recorded traffic"),
    ("oast_interactions", "callbacks received"),
    ("oast_payloads", "callback tokens of this project (open finding F-34: tokens travel in a file export)"),
    ("oast_probes", "callback tokens of this project (open finding F-34)"),
    ("approvals", "requests an agent made, as the gate showed them (open finding F-34: a person's raw request)"),
    ("scan_schedules", "scan settings; no credential (an identity is named, not carried)"),
    ("scan_tasks", "scan state: URLs and counters (open finding F-34: the identity's session is not kept)"),
    ("workflow_runs", "run records of a workflow (open finding F-34: extracted variables are in the record)"),
    ("integration_deliveries", "what was sent where: no credential"),
    ("identities", "scrubbed: cookies, header values, login steps, health request"),
    ("settings", "per key: see SETTING_DECISIONS"),
    ("audit_log", "the chain is never rewritten: credentials are never written into it (tested)"),
    ("audit_checkpoints", "signed heads"),
    ("imported_audit", "an imported chain, read only"),
    ("imported_audit_segments", "an imported chain, read only"),
    ("imported_audit_checkpoints", "an imported chain, read only"),
    ("exchange_text", "derived full-text index of recorded traffic"),
    ("exchange_text_config", "derived full-text index of recorded traffic"),
    ("exchange_text_data", "derived full-text index of recorded traffic"),
    ("exchange_text_docsize", "derived full-text index of recorded traffic"),
    ("exchange_text_idx", "derived full-text index of recorded traffic"),
    ("text_index_state", "derived"),
    ("text_index_truncated", "derived"),
    ("capture_origins", "ids of uploaded records"),
    ("capture_marks", "counters of uploads"),
];

#[test]
fn every_table_has_a_decision_in_the_export_scrub() {
    let dir = temp("tables");
    let path = dir.join("p.pmproj");
    drop(Store::open(&path).unwrap());
    let conn = rusqlite::Connection::open(&path).unwrap();
    let mut stmt = conn
        .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name")
        .unwrap();
    let tables: Vec<String> = stmt.query_map([], |r| r.get(0)).unwrap().map(Result::unwrap).collect();
    let known: std::collections::BTreeSet<&str> = TABLE_DECISIONS.iter().map(|d| d.0).collect();
    let undecided: Vec<&String> = tables.iter().filter(|t| !known.contains(t.as_str())).collect();
    assert!(
        undecided.is_empty(),
        "a table has no decision for the export without secrets: {undecided:?}. If it can hold a credential, scrub it \
         in pm-service/src/export.rs (`scrub_secrets`); if not, list it in TABLE_DECISIONS with the reason."
    );
    let stale: Vec<&&str> = known.iter().filter(|k| !tables.iter().any(|t| t == **k)).collect();
    assert!(stale.is_empty(), "TABLE_DECISIONS names tables the schema no longer has: {stale:?}");
}

#[test]
fn rules_that_change_a_request_are_never_audited_in_the_clear_and_leave_a_scrubbed_export_hidden_and_off() {
    use pm_proxy::rewrite::{Part, Rule};
    use pm_service::{SessionConfig, SessionRule, SetValue};
    let dir = temp("rules");
    let store = Store::open(&dir.join("p.pmproj")).unwrap();
    let svc = Service::new(store, Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    svc.attach_plugin_home(dir.join("home"));
    let human = Actor { kind: ActorKind::Human, name: "local".into() };
    svc.set_match_replace_rules(
        &human,
        vec![
            Rule {
                part: Part::RequestHeader,
                replace: "Authorization: Bearer S3CR3T_RULE_TOKEN".into(),
                comment: "add the API token".into(),
                ..Default::default()
            },
            Rule {
                part: Part::RequestBody,
                pattern: "old=S3CR3T_RULE_OLD".into(),
                replace: "new=S3CR3T_RULE_NEW".into(),
                ..Default::default()
            },
            Rule { part: Part::ResponseHeader, replace: "X-Frame-Options: DENY".into(), ..Default::default() },
        ],
    )
    .unwrap();
    svc.session_set(
        &human,
        SessionConfig {
            rules: vec![SessionRule {
                name: "r".into(),
                set: vec![
                    SetValue {
                        name: "Authorization".into(),
                        value: "Bearer S3CR3T_SESSION_SET".into(),
                        ..Default::default()
                    },
                    SetValue { name: "X-Token".into(), value: "{{token}}".into(), ..Default::default() },
                ],
                ..Default::default()
            }],
            ..Default::default()
        },
    )
    .unwrap();

    // The chain is never rewritten and travels with an export: nothing of the kind may be in it.
    let live = svc.store_handle().read(|s| s.all_text()).unwrap();
    let audit: String = svc
        .store_handle()
        .read(|s| s.audit_records())
        .unwrap()
        .into_iter()
        .map(|r| format!("{} {}", r.action, r.detail))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(audit.contains("match_replace_rules") && audit.contains("session_handling"), "{audit}");
    assert!(!audit.contains("S3CR3T"), "a credential was written into the audit chain: {audit}");
    assert!(audit.contains("{{token}}"), "a reference to a variable stays readable: {audit}");
    assert!(audit.contains("add the API token"), "what the rule is for stays: {audit}");
    // The live rules keep their text: only the audit record and the export are hidden.
    assert!(live.contains("S3CR3T_RULE_TOKEN"));

    let out = dir.join("exports");
    let made = svc.project_export(&human, ProjectExportOptions::default(), &out).unwrap();
    let copy = Store::open_read_only(&made.path).unwrap();
    let text = copy.all_text().unwrap();
    assert!(!text.contains("S3CR3T"), "a credential is in the export: {text}");
    let rules: Vec<Rule> = serde_json::from_str(&copy.get_setting("match_replace_rules").unwrap().unwrap()).unwrap();
    assert_eq!(rules.len(), 3);
    for r in &rules[..2] {
        assert!(!r.enabled, "a hidden rule is switched off: [hidden] must never be sent");
        assert!(r.replace == "[hidden]" && (r.pattern.is_empty() || r.pattern == "[hidden]"), "{r:?}");
    }
    assert_eq!(rules[0].comment, "add the API token");
    assert!(rules[2].enabled && rules[2].replace == "X-Frame-Options: DENY", "a response rule is kept as it is");
    assert_eq!(made.scrub.as_ref().map(|r| r.rules_hidden), Some(2));
    // The live project is untouched.
    assert!(svc.match_replace_rules().unwrap()[0].replace.contains("S3CR3T_RULE_TOKEN"));
}

// ---- ADR-0025 step 1: comments in an export ---------------------------------------------------------------------

/// A working comment, an edited one (its first revision too) and a tombstone, each with a seeded secret: an export
/// without secrets has no byte of any of them, keeps who wrote what where and when, and the export with secrets keeps all.
#[test]
fn an_export_without_secrets_has_no_comment_text_a_revision_or_a_tombstones_text_and_keeps_the_counts() {
    use pm_service::{CommentEdit, NewCommentRequest};
    let dir = temp("comments");
    let mut store = Store::open(&dir.join("p.pmproj")).unwrap();
    let id = store
        .insert_exchange(&pm_service::pm_store::NewExchange {
            ts_ms: 1,
            source: "proxy".into(),
            actor_id: "human:local".into(),
            scheme: "http".into(),
            host: "127.0.0.1".into(),
            port: 80,
            method: "GET".into(),
            path: "/".into(),
            status: Some(200),
            request: b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n".to_vec(),
            response: Some(b"HTTP/1.1 200 OK\r\n\r\nok".to_vec()),
            ..Default::default()
        })
        .unwrap();
    let svc = Service::new(store, Policy::new(Roe::parse(ROE).unwrap())).unwrap();
    svc.attach_plugin_home(dir.join("home"));
    let human = Actor { kind: ActorKind::Human, name: "local".into() };
    let new = |body: &str, audience: Option<&str>| NewCommentRequest {
        kind: "exchange".into(),
        id: Some(id),
        body: body.into(),
        audience: audience.map(Into::into),
        ..Default::default()
    };
    let working = svc.comment_add(&human, &new("password=C0MMENTSECRET1 in a working comment", None)).unwrap();
    let edited = svc.comment_add(&human, &new("first text C0MMENTSECRET2", None)).unwrap();
    svc.comment_edit(
        &human,
        edited.id,
        &CommentEdit { body: Some("second text C0MMENTSECRET3".into()), ..Default::default() },
    )
    .unwrap();
    let gone = svc.comment_add(&human, &new("C0MMENTSECRET4 then deleted", None)).unwrap();
    svc.comment_delete(&human, gone.id, false).unwrap();
    assert!(working.id > 0);

    let out = dir.join("exports");
    let made = svc.project_export(&human, ProjectExportOptions::default(), &out).unwrap();
    let report = made.scrub.clone().unwrap();
    assert_eq!((report.comments, report.comment_revisions), (2, 4));
    // The whole file, every page of it: no byte of any text, in the heads or the revisions, deleted or not.
    let bytes = std::fs::read(&made.path).unwrap();
    assert!(!bytes.windows(13).any(|w| w == b"C0MMENTSECRET"), "a comment's text is in the exported file");
    let copy = Store::open_read_only(&made.path).unwrap();
    let all = copy.all_text().unwrap();
    assert!(!all.contains("C0MMENTSECRET") && !all.contains("working comment") && !all.contains("second text"));
    // What stays: the marker, who wrote what where and when, the audience, the revision counter, the tombstone.
    let rows = copy.comments_of("exchange", id, "").unwrap();
    assert_eq!(rows.len(), 3, "the counts survive");
    assert_eq!(rows[0].body, "[comment text removed from this export]");
    assert!(rows.iter().all(|r| r.author_name == "local" && r.audience == "working" && r.target_id == id));
    assert_eq!(rows[1].revision, 2);
    assert!(rows[2].deleted_ms.is_some() && rows[2].body.is_empty());
    assert!(copy.comment_revisions(rows[1].id).unwrap().is_empty());
    // The live project is untouched.
    assert!(svc.store_handle().read(|s| s.all_text()).unwrap().contains("C0MMENTSECRET1"));
    // The file is a project file the import accepts (schema equality, the chain check with no revisions).
    let dest = dir.join("imported.pmproj");
    let opts = pm_service::pm_store::RebuildOptions {
        limits: Default::default(),
        new_project_id: "cccccccccccccccccccccccc",
        imported_by: "human:importer",
        source_sha256: "00",
        now_ms: 1,
        setting: &|_, _| pm_service::pm_store::SettingVerdict::Drop("test"),
        audit: &|_| Ok(()),
    };
    pm_service::pm_store::rebuild_project(&made.path, &dest, &opts).unwrap();
    let imported = Store::open_read_only(&dest).unwrap();
    assert_eq!(imported.comments_of("exchange", id, "").unwrap().len(), 3);
    assert!(
        imported
            .comments_of("exchange", id, "")
            .unwrap()
            .iter()
            .all(|r| r.author_user.is_none() && r.author_name == "local (imported)")
    );

    // With secrets the file is the project as the owner holds it.
    let whole = svc.project_export(&human, ProjectExportOptions { secrets: true, sealed: false }, &out).unwrap();
    assert!(whole.scrub.is_none());
    let full = Store::open_read_only(&whole.path).unwrap();
    assert!(full.all_text().unwrap().contains("C0MMENTSECRET2"), "the first revision is kept");
    assert_eq!(full.comment_revisions(edited.id).unwrap().len(), 2);
}
