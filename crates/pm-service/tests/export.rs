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
