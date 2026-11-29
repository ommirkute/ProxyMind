//! The assistant's model calls are held to the egress floor (ADR-0023, F-23): a project that points the assistant's
//! `base_url` at loopback, link-local or the server's own address (or a name that resolves there) reaches nothing,
//! whether the provider counts as local or as a cloud API.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use pm_assistant::Assistant;
use pm_service::pm_policy::{Actor, Floor, FloorConfig, Policy, Roe};
use pm_service::pm_replay::{HostOverride, NetConfig};
use pm_service::pm_store::Store;
use pm_service::{AssistantConfig, ProviderKind, Service};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

async fn model() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            h.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s.write_all(b"HTTP/1.1 500 X\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        }
    });
    (port, hits)
}

fn configure(svc: &Service, base_url: String, provider: ProviderKind) {
    let human = Actor::parse("human:tester").unwrap();
    let cfg = AssistantConfig {
        provider,
        base_url,
        model: "m".into(),
        api_key_env: "PATH".into(),
        max_steps: 2,
        max_tokens: 100,
        ..AssistantConfig::default()
    };
    svc.assistant_config_set(&human, cfg).unwrap();
}

#[tokio::test]
async fn model_calls_to_the_machine_itself_are_refused() {
    let (port, hits) = model().await;
    let roe = "version: 1\nscope:\n  include: [\"http://shop.test/\"]\ndata:\n  allow_cloud_models: true\n";
    let svc = Arc::new(Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(roe).unwrap())).unwrap());
    svc.set_egress_floor(Floor::hosted(&FloorConfig::default(), ["203.0.113.7".parse::<IpAddr>().unwrap()]).unwrap());
    let a = Assistant::new(svc.clone()).unwrap();
    for base in [
        format!("http://127.0.0.1:{port}/v1"),
        format!("http://[::1]:{port}/v1"),
        format!("http://[::ffff:127.0.0.1]:{port}/v1"),
        "http://169.254.169.254/v1".to_string(),
        "http://203.0.113.7/v1".to_string(),
        format!("http://localhost:{port}/v1"),
        // A name that resolves to loopback is a cloud API as far as `is_local_url` can tell.
        format!("http://model.test:{port}/v1"),
    ] {
        for provider in [ProviderKind::Openai, ProviderKind::Anthropic] {
            configure(&svc, base.clone(), provider);
            // Saving the assistant settings re-reads the project's network settings, so the override goes in after.
            svc.network()
                .set(NetConfig {
                    hosts: vec![HostOverride { host: "model.test".into(), address: "127.0.0.1".parse().unwrap() }],
                    ..Default::default()
                })
                .unwrap();
            let err = a.send(None, "hello").await.expect_err(&base).to_string();
            assert!(err.contains("egress floor"), "{base}: {err}");
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "the model server on loopback never saw a connection");
}

#[tokio::test]
async fn without_a_floor_a_local_model_still_works() {
    let (port, hits) = model().await;
    let svc = Arc::new(
        Service::new(
            Store::open_in_memory().unwrap(),
            Policy::new(Roe::parse("version: 1\nscope:\n  include: [\"http://shop.test/\"]\n").unwrap()),
        )
        .unwrap(),
    );
    configure(&svc, format!("http://127.0.0.1:{port}/v1"), ProviderKind::Openai);
    let a = Assistant::new(svc).unwrap();
    // The mock answers 500, which is an error from the model, not from the floor: the call was made.
    let err = a.send(None, "hello").await.expect_err("500").to_string();
    assert!(!err.contains("egress floor"), "{err}");
    assert_eq!(hits.load(Ordering::SeqCst), 1);
}
