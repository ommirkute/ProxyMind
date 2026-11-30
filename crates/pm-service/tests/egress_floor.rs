//! The egress floor (ADR-0023 step 2, F-23): a project whose rules of engagement scope loopback, link-local, metadata
//! and the server's own address (as addresses, and as names that resolve to them) cannot send there through any path,
//! and the refused connection never reaches the listener. Public and RFC 1918 targets stay allowed, and allowed
//! traffic is untouched.

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use pm_service::pm_identity::{AuthMaterial, Identity, LoginRecipe, LoginStep};
use pm_service::pm_policy::{Actor, Floor, FloorConfig, Policy, Roe, Target};
use pm_service::pm_replay::{HostOverride, NetConfig};
use pm_service::pm_store::{NewChunk, NewExchange, NewStream, Store, StreamEnd};
use pm_service::{
    CrawlRequest, IntegrationInput, IntegrationKind, ProofRequest, RaceRequest, ReplayRequest, ReplayResult, SendStep,
    Service, Step, StreamReplayRequest, WorkflowInput, WorkflowRunRequest, WsReplayRequest,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const OWN: &str = "203.0.113.7";

fn human() -> Actor {
    Actor::parse("human:tester").unwrap()
}

/// A listener on loopback that counts connections and answers 200.
async fn canary() -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let h = hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else { return };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            });
        }
    });
    (port, hits)
}

/// How a target is written in a URL, and what the rules of engagement call it.
struct Target1 {
    label: &'static str,
    /// The host as written in a URL.
    url_host: &'static str,
    /// The scope pattern's host.
    scope_host: &'static str,
    /// `name -> address` overrides for the names that must resolve to a denied address.
    resolves_to: Option<&'static str>,
}

const TARGETS: &[Target1] = &[
    Target1 { label: "127.0.0.1", url_host: "127.0.0.1", scope_host: "127.0.0.1", resolves_to: None },
    Target1 { label: "[::1]", url_host: "[::1]", scope_host: "[::1]", resolves_to: None },
    Target1 {
        label: "::ffff:127.0.0.1",
        url_host: "[::ffff:127.0.0.1]",
        scope_host: "[::ffff:7f00:1]",
        resolves_to: None,
    },
    Target1 { label: "169.254.169.254", url_host: "169.254.169.254", scope_host: "169.254.169.254", resolves_to: None },
    Target1 { label: "the server's own address", url_host: OWN, scope_host: OWN, resolves_to: None },
    Target1 {
        label: "name -> 127.0.0.1",
        url_host: "loop.test",
        scope_host: "loop.test",
        resolves_to: Some("127.0.0.1"),
    },
    Target1 { label: "name -> ::1", url_host: "loop6.test", scope_host: "loop6.test", resolves_to: Some("::1") },
    Target1 {
        label: "name -> ::ffff:127.0.0.1",
        url_host: "mapped.test",
        scope_host: "mapped.test",
        resolves_to: Some("::ffff:127.0.0.1"),
    },
    Target1 {
        label: "name -> 169.254.169.254",
        url_host: "meta.test",
        scope_host: "meta.test",
        resolves_to: Some("169.254.169.254"),
    },
    Target1 { label: "name -> own address", url_host: "own.test", scope_host: "own.test", resolves_to: Some(OWN) },
    Target1 { label: "localhost", url_host: "localhost", scope_host: "localhost", resolves_to: None },
];

fn floor(config: FloorConfig) -> Floor {
    Floor::hosted(&config, [OWN.parse::<IpAddr>().unwrap()]).unwrap()
}

fn service_for(t: &Target1, port: u16, config: FloorConfig) -> Arc<Service> {
    let roe = format!("version: 1\nscope:\n  include: [\"http://{}:*/\"]\n", t.scope_host);
    let svc = Arc::new(Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(&roe).unwrap())).unwrap());
    if let Some(addr) = t.resolves_to {
        svc.network()
            .set(NetConfig {
                hosts: vec![HostOverride { host: t.url_host.into(), address: addr.parse().unwrap() }],
                ..Default::default()
            })
            .unwrap();
    }
    svc.set_egress_floor(floor(config));
    let _ = port;
    svc
}

fn exchange(svc: &Service, t: &Target1, port: u16, status: u16, request: &str) -> i64 {
    svc.store_handle()
        .write(|db| {
            db.insert_exchange(&NewExchange {
                ts_ms: 1,
                source: "proxy".into(),
                actor_id: "human:local".into(),
                scheme: "http".into(),
                host: t.url_host.trim_matches(['[', ']']).into(),
                port,
                method: "GET".into(),
                path: "/".into(),
                status: Some(status),
                request: request.as_bytes().to_vec(),
                response: Some(format!("HTTP/1.1 {status} X\r\n\r\n").into_bytes()),
                ..Default::default()
            })
        })
        .unwrap()
}

/// The text of what a path answered, for "was it the floor that said no".
fn said<T: std::fmt::Debug, E: std::fmt::Display>(r: Result<T, E>) -> String {
    match r {
        Ok(v) => format!("{v:?}"),
        Err(e) => e.to_string(),
    }
}

fn refused_by_floor(svc: &Service, mark: &mut i64, path: &str, t: &Target1, text: &str) {
    let recorded = recorded_errors(svc, mark);
    assert!(
        text.contains("egress floor") || recorded.contains("egress floor"),
        "{path} to {}: not refused by the floor: {text} / recorded: {recorded}",
        t.label
    );
    assert!(!recorded.contains("connection refused") && !recorded.contains("timed out"), "{path}: {recorded}");
}

/// What the service recorded about failed sends since `mark` (the last exchange id looked at): paths that keep going
/// after a refused request (a scan, a crawl, a proof) report the refusal in the exchanges they stored, not in their
/// summary. Moves `mark` to the newest exchange, so the next path is judged on its own.
fn recorded_errors(svc: &Service, mark: &mut i64) -> String {
    let mut out = Vec::new();
    for id in *mark + 1..=*mark + 300 {
        match svc.store_handle().read(|db| db.get_exchange(id)).ok().flatten() {
            Some(ex) => {
                *mark = id;
                out.extend(ex.summary.error);
            }
            None => break,
        }
    }
    out.join(" | ")
}

#[tokio::test]
async fn no_send_path_reaches_a_denied_address_or_a_name_that_resolves_to_one() {
    let (port, hits) = canary().await;
    for t in TARGETS {
        let svc = service_for(t, port, FloorConfig { integrations_allow_private: true, ..Default::default() });
        let mut mark = 0;
        let base = format!("http://{}:{port}", t.url_host);
        let raw = format!("GET / HTTP/1.1\r\nHost: {}:{port}\r\n\r\n", t.url_host);
        let ex = exchange(&svc, t, port, 200, &format!("GET /?q=a HTTP/1.1\r\nHost: {}:{port}\r\n\r\n", t.url_host));

        // Replay.
        let r = svc
            .replay_send(
                &human(),
                ReplayRequest { url: Some(base.clone()), raw: Some(raw.clone()), ..Default::default() },
            )
            .await;
        refused_by_floor(&svc, &mut mark, "replay", t, &said(r));

        // Race.
        let r = svc
            .race_send(
                &human(),
                RaceRequest { url: Some(base.clone()), raw: Some(raw.clone()), count: Some(2), ..Default::default() },
            )
            .await;
        refused_by_floor(&svc, &mut mark, "race", t, &said(r));

        // Scan.
        let r = svc
            .scan_active(
                &human(),
                pm_service::ActiveScanRequest {
                    exchange_id: ex,
                    checks: vec!["reflected_input".into()],
                    ..Default::default()
                },
            )
            .await;
        refused_by_floor(&svc, &mut mark, "scan", t, &said(r));

        // Crawl.
        let r = svc.crawl(&human(), CrawlRequest { url: format!("{base}/"), ..Default::default() }).await;
        refused_by_floor(&svc, &mut mark, "crawl", t, &said(r));

        // Workflow.
        svc.workflow_create(
            &human(),
            WorkflowInput {
                name: "wf".into(),
                description: String::new(),
                steps: vec![Step::Send(SendStep {
                    url: Some(base.clone()),
                    raw: Some(raw.clone()),
                    ..Default::default()
                })],
            },
        )
        .unwrap();
        let r = svc.workflow_run(&human(), WorkflowRunRequest { workflow: "wf".into(), ..Default::default() }).await;
        refused_by_floor(&svc, &mut mark, "workflow", t, &said(r));

        // Proof.
        let r = svc
            .proof_run(
                &human(),
                ProofRequest {
                    oracle: "timing".into(),
                    url: Some(base.clone()),
                    baseline_raw: Some(raw.clone()),
                    payload_raw: Some(raw.clone()),
                    samples: Some(5),
                    ..Default::default()
                },
            )
            .await;
        refused_by_floor(&svc, &mut mark, "proof", t, &said(r));

        // Identity login.
        svc.identity_set(
            &human(),
            Identity {
                name: "alice".into(),
                role: "user".into(),
                auth: AuthMaterial::default(),
                health: None,
                logged_out: None,
                hosts: vec![],
                login: Some(LoginRecipe {
                    steps: vec![LoginStep {
                        url: base.clone(),
                        request: "POST /login HTTP/1.1\r\nHost: x\r\nContent-Length: 0\r\n\r\n".into(),
                        ..Default::default()
                    }],
                }),
            },
        )
        .unwrap();
        let r = svc.identity_login("alice").await;
        refused_by_floor(&svc, &mut mark, "identity login", t, &said(r));

        // Stream replay.
        let stream = svc
            .store_handle()
            .write(|db| {
                db.record_stream(
                    &NewStream {
                        start_ms: 1,
                        host: t.url_host.trim_matches(['[', ']']).into(),
                        port,
                        client_addr: Some("10.0.0.7".into()),
                        source: "proxy".into(),
                        ..Default::default()
                    },
                    vec![NewChunk { ts_ms: 1, to_server: true, len: 3, data: b"hi\n".to_vec() }],
                    StreamEnd { end_ms: 2, bytes_to_server: 3, ended: "client_closed".into(), ..Default::default() },
                )
            })
            .unwrap();
        let r = svc
            .stream_replay(&human(), StreamReplayRequest { stream_id: stream, read_ms: Some(50), ..Default::default() })
            .await;
        refused_by_floor(&svc, &mut mark, "stream replay", t, &said(r));

        // WebSocket replay.
        let ws = exchange(
            &svc,
            t,
            port,
            101,
            &format!(
                "GET /ws HTTP/1.1\r\nHost: {}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
                 Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                t.url_host
            ),
        );
        let r =
            svc.ws_replay(&human(), WsReplayRequest { exchange_id: ws, wait_ms: Some(50), ..Default::default() }).await;
        refused_by_floor(&svc, &mut mark, "websocket replay", t, &said(r));

        // Integration (the administrator allowed private destinations, so only the floor is left to refuse).
        let set = svc.integration_set(
            &human(),
            "hook",
            IntegrationInput {
                name: "hook".into(),
                kind: IntegrationKind::Webhook,
                base_url: base.clone(),
                allow_private: true,
                ..Default::default()
            },
        );
        match set {
            Ok(_) => {
                let r = svc.integration_test(&human(), "hook").await;
                let text = said(r);
                assert!(
                    text.contains("egress floor") || text.contains("never allowed"),
                    "integration to {}: {text}",
                    t.label
                );
            }
            // A literal link-local address is refused when the integration is saved, even earlier.
            Err(e) => assert!(!e.to_string().is_empty()),
        }
    }
    assert_eq!(hits.load(Ordering::SeqCst), 0, "no refused path connected to the canary on 127.0.0.1");
}

async fn send_to(svc: &Service, raw: &str, port: u16) -> Result<ReplayResult, pm_service::ServiceError> {
    let req =
        ReplayRequest { url: Some(format!("http://127.0.0.1:{port}")), raw: Some(raw.into()), ..Default::default() };
    svc.replay_send(&human(), req).await
}

#[tokio::test]
async fn the_floor_can_be_changed_live_and_the_roe_cannot_lift_it() {
    let (port, hits) = canary().await;
    let t = &TARGETS[0];
    let mut mark = 0;
    // A rules file that tries everything: scope it, and name no denied network at all.
    let roe = format!(
        "version: 1\nscope:\n  include: [\"http://127.0.0.1:{port}/\"]\n  deny_networks: [\"203.0.113.0/24\"]\n"
    );
    let svc = Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(&roe).unwrap())).unwrap();
    let raw = format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    // No floor (single-user mode): sent.
    assert!(matches!(send_to(&svc, &raw, port).await.unwrap(), ReplayResult::Sent { .. }));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // The floor on: refused, at once, for the sender that already exists.
    svc.set_egress_floor(floor(FloorConfig::default()));
    refused_by_floor(&svc, &mut mark, "replay", t, &said(send_to(&svc, &raw, port).await));
    // The ROE is replaced (a project owner editing the rules): the floor stays.
    svc.set_egress_floor(floor(FloorConfig::default()));
    let again = format!("version: 1\nscope:\n  include: [\"http://127.0.0.1:{port}/\", \"http://**.test:*/\"]\n");
    svc.roe_set(&human(), &again).unwrap();
    refused_by_floor(&svc, &mut mark, "replay after a rules change", t, &said(send_to(&svc, &raw, port).await));
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // The floor off again (a server never does this; an embedder might).
    svc.set_egress_floor(Floor::off());
    assert!(matches!(send_to(&svc, &raw, port).await.unwrap(), ReplayResult::Sent { .. }));
    assert_eq!(hits.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn allowed_traffic_is_untouched_and_public_and_rfc1918_targets_pass() {
    // A floor that refuses link-local only: the canary on loopback is reachable, and its bytes arrive as sent.
    let (port, hits) = canary().await;
    let t = &TARGETS[0];
    let svc = service_for(t, port, FloorConfig::default());
    svc.set_egress_floor(Floor::with_networks(vec!["169.254.0.0/16".parse().unwrap()]));
    let raw = format!("GET /a%2fb?x=1 HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Odd:  spaced \r\n\r\n");
    let r = svc
        .replay_send(
            &human(),
            ReplayRequest {
                url: Some(format!("http://127.0.0.1:{port}")),
                raw: Some(raw.clone()),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let ReplayResult::Sent { exchange_id, .. } = r else { panic!("{r:?}") };
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert_eq!(svc.exchange_raw(exchange_id).unwrap().request, raw.as_bytes(), "the request is recorded byte for byte");

    // The default floor of a server: public and private-range targets pass the gate; resolved addresses too.
    let policy = Policy::new(
        Roe::parse(
            "version: 1\nscope:\n  include: [\"http://10.1.2.3/\", \"http://192.168.5.5/\", \"http://172.16.0.9/\", \
             \"https://app.example.com/\", \"http://[fd12:3456::1]/\", \"http://93.184.216.34/\"]\n",
        )
        .unwrap(),
    );
    policy.set_floor(floor(FloorConfig::default()));
    for url in [
        "http://10.1.2.3/",
        "http://192.168.5.5/",
        "http://172.16.0.9/",
        "https://app.example.com/",
        "http://[fd12:3456::1]/",
        "http://93.184.216.34/",
    ] {
        policy.scope_check(&Target::from_url(url).unwrap()).unwrap_or_else(|e| panic!("{url}: {e}"));
    }
    for ip in ["10.0.0.5", "172.31.0.1", "192.168.0.1", "93.184.216.34", "fc00::1", "2606:2800:220:1::1"] {
        policy.check_resolved(&[ip.parse().unwrap()]).unwrap_or_else(|e| panic!("{ip}: {e}"));
    }
    // And the admin's networks are refused, RFC 1918 or not.
    policy.set_floor(floor(FloorConfig { deny: vec!["10.99.0.0/16".into()], ..Default::default() }));
    assert!(policy.check_resolved(&["10.99.1.1".parse().unwrap()]).is_err());
    assert!(policy.check_resolved(&["10.98.1.1".parse().unwrap()]).is_ok());
}

#[tokio::test]
async fn upstream_proxy_rules_need_the_administrators_allow_list() {
    let (port, hits) = canary().await;
    let t = &TARGETS[0];
    let mut mark = 0;
    let svc = service_for(t, port, FloorConfig::default());
    let upstream = |host: &str| NetConfig {
        upstream_rules: vec![pm_service::pm_replay::UpstreamRule {
            via: format!("http://{host}:3128"),
            ..Default::default()
        }],
        ..Default::default()
    };
    // Saving a rule for a proxy nobody allowed is refused (the sender refuses it again at every connection).
    let err = svc.network_set(&human(), upstream("proxy.corp")).unwrap_err().to_string();
    assert!(err.contains("egress floor") && err.contains("upstream_allow"), "{err}");
    svc.set_egress_floor(floor(FloorConfig { upstream_allow: vec!["proxy.corp".into()], ..Default::default() }));
    svc.network_set(&human(), upstream("proxy.corp")).unwrap();
    // A rule already in the project (an older file) cannot send through a proxy that is not allowed.
    svc.network().set(upstream("evil.corp")).unwrap();
    let r = svc
        .replay_send(
            &human(),
            ReplayRequest {
                url: Some(format!("http://127.0.0.1:{port}")),
                raw: Some(format!("GET / HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n")),
                ..Default::default()
            },
        )
        .await;
    refused_by_floor(&svc, &mut mark, "replay through an unallowed proxy", t, &said(r));
    assert_eq!(hits.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn an_integrations_allow_private_flag_needs_the_administrator() {
    let svc = Service::new(
        Store::open_in_memory().unwrap(),
        Policy::new(Roe::parse("version: 1\nscope:\n  include: [\"http://10.1.2.3/\"]\n").unwrap()),
    )
    .unwrap();
    let input = || IntegrationInput {
        name: "wh".into(),
        kind: IntegrationKind::Webhook,
        base_url: "http://10.1.2.3/hook".into(),
        allow_private: true,
        ..Default::default()
    };
    // Single-user mode (no floor): as before.
    svc.integration_set(&human(), "wh", input()).unwrap();
    // On a server, until the administrator allows it.
    svc.set_egress_floor(floor(FloorConfig::default()));
    let err = svc.integration_set(&human(), "wh", input()).unwrap_err().to_string();
    assert!(err.contains("administrator"), "{err}");
    svc.set_egress_floor(floor(FloorConfig { integrations_allow_private: true, ..Default::default() }));
    svc.integration_set(&human(), "wh", input()).unwrap();
}

/// ADR-0023 step 2 says no redirect gets around the floor, and the sender never follows one itself: a hop a crawl
/// follows is a new send through the same connect path. An allowed server answering `302` to a denied address (here
/// a second loopback address, denied by the floor) sees its redirect refused, and the denied listener never hears from
/// the crawl.
#[tokio::test]
async fn a_redirect_to_a_denied_address_is_a_new_send_and_is_refused() {
    let denied = TcpListener::bind("127.0.0.2:0").await.unwrap();
    let denied_port = denied.local_addr().unwrap().port();
    let denied_hits = Arc::new(AtomicUsize::new(0));
    let h = denied_hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = denied.accept().await else { return };
            h.fetch_add(1, Ordering::SeqCst);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecret").await;
        }
    });
    let allowed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let allowed_port = allowed.local_addr().unwrap().port();
    let allowed_hits = Arc::new(AtomicUsize::new(0));
    let h = allowed_hits.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = allowed.accept().await else { return };
            h.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = s.read(&mut buf).await;
                let reply = format!(
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.2:{denied_port}/internal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                );
                let _ = s.write_all(reply.as_bytes()).await;
            });
        }
    });
    let roe = "version: 1\nscope:\n  include: [\"http://127.0.0.1:*/\", \"http://127.0.0.2:*/\"]\n";
    let svc = Arc::new(Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(roe).unwrap())).unwrap());
    svc.set_egress_floor(Floor::with_networks(vec!["127.0.0.2/32".parse().unwrap()]));
    let r = svc
        .crawl(
            &human(),
            CrawlRequest {
                url: format!("http://127.0.0.1:{allowed_port}/"),
                robots: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let text = format!("{r:?}");
    assert!(allowed_hits.load(Ordering::SeqCst) >= 1, "the allowed server was crawled: {text}");
    assert_eq!(denied_hits.load(Ordering::SeqCst), 0, "the redirect reached the denied address: {text}");
    assert!(text.contains("127.0.0.2"), "the redirect target was seen and not followed: {text}");
}
