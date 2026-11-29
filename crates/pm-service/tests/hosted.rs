//! Hosted mode (`proxymind serve`, ADR-0023 step 2): acts that belong to the server's machine and not to a project are
//! refused at the service, whoever asks: proxy listeners, a browser window, plugins and their hooks, Collaborator
//! listeners and update settings. Single-user mode keeps all of them.

use std::sync::Arc;

use pm_service::api_types::HookAction;
use pm_service::pm_plugin::v2::HookKind;
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_store::Store;
use pm_service::{BrowserOpenRequest, Service};

fn human() -> Actor {
    Actor::parse("human:owner").unwrap()
}

fn service() -> Arc<Service> {
    let roe = "version: 1\nscope:\n  include: [\"https://shop.test/\"]\n";
    Arc::new(Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(roe).unwrap())).unwrap())
}

/// Every host-local act, as a name and a way to run it. The answer is the error text, or `None` when it was allowed.
async fn acts(svc: &Arc<Service>) -> Vec<(&'static str, Option<String>)> {
    let who = human();
    let listen = "127.0.0.1:0".parse().unwrap();
    let err = |e: pm_service::ServiceError| Some(e.to_string());
    vec![
        ("listeners_set", svc.listeners_set(&who, vec![]).err().and_then(err)),
        ("browser_open", svc.browser_open(&who, BrowserOpenRequest::default()).await.err().and_then(err)),
        ("collaborator_listen", svc.collaborator_listen(&who, listen, None).await.err().and_then(err)),
        ("collaborator_smtp", svc.collaborator_smtp(&who, listen).await.err().and_then(err)),
        ("plugin_set_enabled", svc.plugin_set_enabled(&who, "nope", true).err().and_then(err)),
        (
            "plugin_hook_set",
            svc.plugin_hook_set(&who, "nope", HookKind::Request, HookAction::Enable).err().and_then(err),
        ),
        ("plugin_accept_permissions", svc.plugin_accept_permissions(&who, "nope").err().and_then(err)),
        ("update_set", svc.update_set(&who, false).err().and_then(err)),
        ("update_check", svc.update_check(&who, false).await.err().and_then(err)),
    ]
}

#[tokio::test]
async fn every_host_local_act_is_refused_in_hosted_mode_with_a_clear_error() {
    let svc = service();
    svc.set_hosted(true);
    assert!(svc.hosted() && svc.trust_gate().is_hosted());
    for (act, answer) in acts(&svc).await {
        let text = answer.unwrap_or_else(|| panic!("{act} was allowed in hosted mode"));
        assert!(text.contains("not available on a project server"), "{act}: {text}");
        assert!(text.contains("access denied"), "{act} answers like a denial (403): {text}");
    }
}

#[tokio::test]
async fn single_user_mode_keeps_them() {
    let svc = service();
    assert!(!svc.hosted());
    for (act, answer) in acts(&svc).await {
        // They may fail for their own reasons here (no proxy, no plugin of that name, no network), never as hosted.
        if let Some(text) = answer {
            assert!(!text.contains("project server"), "{act}: {text}");
        }
    }
}

#[tokio::test]
async fn hosted_mode_is_reversible_for_embedders_and_per_service() {
    let a = service();
    let b = service();
    a.set_hosted(true);
    assert!(a.hosted() && !b.hosted(), "the flag belongs to one service");
    a.set_hosted(false);
    assert!(!a.hosted());
}

#[tokio::test]
async fn no_plugin_is_listed_or_runs_in_hosted_mode() {
    let svc = service();
    let home = std::env::temp_dir().join(format!("pm-hosted-plugins-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&home);
    let mut reg = pm_service::pm_plugin::Registry::load(&home).unwrap();
    reg.add(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../examples/plugins/debug-switch")).unwrap();
    reg.save().unwrap();
    svc.attach_plugin_home(home.clone());
    assert_eq!(svc.plugin_list().plugins.len(), 1, "single-user mode reads the install's registry");
    svc.set_hosted(true);
    assert!(svc.plugin_list().plugins.is_empty(), "the registry of the install is not read on a server");
    let _ = std::fs::remove_dir_all(&home);
}
