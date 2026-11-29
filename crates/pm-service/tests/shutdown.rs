//! ADR-0023 step 0: what `Service::start_background` and `Service::shutdown` promise one project, one case at a time.
//! (The many-cycles resource test is `lifecycle.rs`.)

use std::sync::Arc;
use std::time::Duration;

use pm_service::pm_policy::audit::HmacKey;
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::Store;
use pm_service::{AuditSecurity, BackgroundOptions, CancelToken, ProxyOptions, Service};
use serde_json::json;

const ROE: &str = "version: 1\nscope:\n  include: [\"http://127.0.0.1/\"]\n";

fn temp(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("pm-shutdown-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn service(store: Store) -> Arc<Service> {
    Arc::new(Service::new(store, Policy::new(Roe::parse(ROE).unwrap())).unwrap())
}

#[tokio::test]
async fn a_cancel_token_wakes_every_waiter_and_stays_cancelled() {
    let t = CancelToken::new();
    let waiters: Vec<_> = (0..3)
        .map(|_| {
            let t = t.clone();
            tokio::spawn(async move { t.cancelled().await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert!(!t.is_cancelled() && waiters.iter().all(|w| !w.is_finished()));
    t.cancel();
    for w in waiters {
        tokio::time::timeout(Duration::from_secs(2), w).await.expect("woken").unwrap();
    }
    tokio::time::timeout(Duration::from_millis(50), t.cancelled()).await.expect("already cancelled");
}

#[tokio::test]
async fn background_tasks_end_and_release_the_service_on_shutdown() {
    // An in-memory project has no file to watch and no indexer thread; the tasks still start and stop.
    let svc = service(Store::open_in_memory().unwrap());
    let weak = Arc::downgrade(&svc);
    let rt = svc.start_background(BackgroundOptions::default()).await.unwrap();
    let names = rt.running_tasks();
    for want in ["roe watcher", "scheduler", "workflow triggers", "integration notifier"] {
        assert!(names.contains(&want), "{want} missing from {names:?}");
    }
    assert!(svc.start_background(BackgroundOptions::default()).await.is_err(), "started twice");
    let report = svc.shutdown().await;
    assert!(report.tasks_aborted.is_empty(), "{report:?}");
    assert!(rt.running_tasks().is_empty());
    assert!(rt.cancel_token().is_cancelled());
    assert!(svc.start_background(BackgroundOptions::default()).await.is_err(), "a closed project does not restart");
    drop(rt);
    drop(svc);
    assert!(weak.upgrade().is_none(), "a task still holds the Service");
}

#[tokio::test]
async fn shutdown_without_a_runtime_closes_a_file_project_and_is_idempotent() {
    let dir = temp("plain");
    let file = dir.join("p.pmproj");
    let svc = service(Store::open(&file).unwrap());
    let weak = Arc::downgrade(&svc);
    // Use it: a read opens a pooled connection, a write leaves the WAL non-empty.
    svc.audit_system("hello", json!({})).unwrap();
    assert!(!svc.audit_list(10).unwrap().is_empty());
    assert!(svc.store_handle().open_readers() >= 1);
    let first = svc.shutdown().await;
    assert!(!first.already_closed && first.checkpoint.is_none(), "no signing key, no checkpoint: {first:?}");
    assert_eq!(svc.store_handle().open_readers(), 0, "the read pool is closed");
    assert!(svc.shutdown().await.already_closed);
    // Still readable (on the write connection), as a request that was in flight would find it.
    assert!(!svc.audit_list(10).unwrap().is_empty());
    // The WAL was folded into the file: the main file alone holds the record.
    let wal = dir.join("p.pmproj-wal");
    assert!(std::fs::metadata(&wal).map_or(true, |m| m.len() == 0), "the WAL was truncated at close");
    drop(svc);
    assert!(weak.upgrade().is_none());
    let reopened = Store::open(&file).unwrap();
    assert!(reopened.audit_records().unwrap().iter().any(|r| r.action == "hello"));
    let _ = std::fs::remove_dir_all(dir);
}

/// ADR-0022 step 9 keeps its behaviour: the server signs a final checkpoint when it stops, only if the log grew.
#[tokio::test]
async fn shutdown_signs_the_final_checkpoint_when_there_is_a_signing_key() {
    let dir = temp("cp");
    let file = dir.join("p.pmproj");
    let sk = pm_service::load_or_create_signing_key(&dir.join("audit-checkpoint-key.pk8")).unwrap();
    let svc = service(Store::open(&file).unwrap());
    svc.set_audit_security(AuditSecurity {
        key: Some(Arc::new(HmacKey::new(&[7u8; 32]).unwrap())),
        require_keyed: true,
        signing_key: Some(Arc::new(sk)),
        checkpoint_every: None,
    });
    svc.audit_system("server_start", json!({})).unwrap();
    let rt = svc
        .start_background(BackgroundOptions {
            audit_checkpoint_every: Some(Duration::from_secs(3600)),
            ..Default::default()
        })
        .await
        .unwrap();
    assert!(rt.running_tasks().contains(&"audit checkpoints"));
    svc.audit_system("server_stop", json!({})).unwrap();
    let report = svc.shutdown().await;
    let cp = report.checkpoint.expect("a checkpoint at the stop");
    assert!(cp.signature_valid());
    assert_eq!(svc.audit_checkpoints().unwrap().len(), 1);
    assert!(svc.audit_verify_report(vec![], None).intact);
    let _ = std::fs::remove_dir_all(dir);
}

#[tokio::test]
async fn a_failed_start_leaves_nothing_running_and_can_be_retried() {
    let dir = temp("busy");
    let file = dir.join("p.pmproj");
    let taken = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let busy = taken.local_addr().unwrap();
    let svc = service(Store::open(&file).unwrap());
    let proxy = |listen, required| ProxyOptions {
        listen,
        ca_home: dir.clone(),
        http2: false,
        required,
        open_browser_as: None::<Actor>,
        client_filter: Default::default(),
    };
    let err = svc
        .start_background(BackgroundOptions { proxy: Some(proxy(busy, true)), ..Default::default() })
        .await
        .err()
        .expect("the port is taken");
    assert!(err.to_string().contains("binding proxy on"), "{err}");
    // An optional proxy that cannot bind is reported and the rest runs (the desktop app's choice).
    let rt = svc
        .start_background(BackgroundOptions { proxy: Some(proxy(busy, false)), ..Default::default() })
        .await
        .expect("retry after a failed start");
    assert!(rt.proxy().is_none());
    assert!(rt.running_tasks().contains(&"project watcher"));
    svc.shutdown().await;
    let _ = std::fs::remove_dir_all(dir);
}
