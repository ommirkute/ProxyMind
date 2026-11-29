//! Identity credentials are bound to hosts (threat model F-18): captured on host A they are applied to A and its
//! subdomains, never to host B; a send that would is refused (and audited), not put up for approval; only a person
//! adds hosts; every send path goes through one enforcement point.

use pm_service::pm_fuzz::PayloadSet;
use pm_service::pm_identity::{AuthMaterial, HealthCheck, Identity, LoginRecipe, LoginStep};
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_replay::{HostOverride, NetConfig};
use pm_service::pm_store::{IdentityRow, NewExchange, Store};
use pm_service::{
    AuthzCheckRequest, FuzzerRequest, GroupItem, GroupMode, GroupRequest, RaceRequest, ReplayRequest, ReplayResult,
    Service,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

fn human() -> Actor {
    Actor::parse("human:omkar").unwrap()
}
fn agent() -> Actor {
    Actor::parse("agent:test").unwrap()
}

/// A server that answers every request with the request it got, so a test can see which credentials arrived.
async fn echo() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut t, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 8192];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match t.read(&mut buf).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", got.len());
                let _ = t.write_all(resp.as_bytes()).await;
                let _ = t.write_all(&got).await;
                let _ = t.shutdown().await;
            });
        }
    });
    port
}

const RECORDED: &str =
    "GET /me HTTP/1.1\r\nHost: app.test\r\nCookie: session=ALICE\r\nAuthorization: Bearer tok-A\r\n\r\n";

fn exchange(host: &str, port: u16) -> NewExchange {
    NewExchange {
        source: "proxy".into(),
        actor_id: "human:local".into(),
        scheme: "http".into(),
        host: host.into(),
        port,
        method: "GET".into(),
        path: "/me".into(),
        request: RECORDED.replace("app.test", host).into_bytes(),
        ..Default::default()
    }
}

struct Env {
    s: Service,
    port: u16,
    /// Recorded exchanges: on app.test, on other.test and on api.app.test.
    on_a: i64,
    on_b: i64,
    on_sub: i64,
}

async fn env() -> Env {
    let port = echo().await;
    let mut store = Store::open_in_memory().unwrap();
    let on_a = store.insert_exchange(&exchange("app.test", port)).unwrap();
    let on_b = store.insert_exchange(&exchange("other.test", port)).unwrap();
    let on_sub = store.insert_exchange(&exchange("api.app.test", port)).unwrap();
    let include: Vec<String> =
        ["app.test", "api.app.test", "other.test"].iter().map(|h| format!("\"http://{h}:{port}/\"")).collect();
    let roe = format!("version: 1\nscope:\n  include: [{}]\n", include.join(", "));
    let s = Service::new(store, Policy::new(Roe::parse(&roe).unwrap())).unwrap();
    // Every `*.test` name is this machine.
    s.network_set(
        &human(),
        NetConfig {
            hosts: vec![HostOverride { host: "*.test".into(), address: "127.0.0.1".parse().unwrap() }],
            ..Default::default()
        },
    )
    .unwrap();
    Env { s, port, on_a, on_b, on_sub }
}

/// Sends the recorded request of `exchange` as `identity` and returns the echoed request, or the refusal.
async fn send_as(e: &Env, actor: &Actor, exchange: i64, identity: &str) -> Result<String, String> {
    let r =
        e.s.replay_send(
            actor,
            ReplayRequest { exchange_id: Some(exchange), identity: Some(identity.into()), ..Default::default() },
        )
        .await
        .map_err(|err| err.to_string())?;
    match r {
        ReplayResult::Sent { exchange_id, .. } => {
            // The echo server's answer is the request it received.
            let ex = e.s.store_handle().read(|db| db.get_exchange(exchange_id)).unwrap().unwrap();
            Ok(String::from_utf8_lossy(&ex.response.unwrap_or_default()).into_owned())
        }
        other => Err(format!("{other:?}")),
    }
}

fn refusals(e: &Env) -> Vec<String> {
    e.s.audit_list(500)
        .unwrap()
        .into_iter()
        .filter(|r| r.action == "identity_host_refused")
        .map(|r| format!("{} {}", r.decision, r.detail))
        .collect()
}

#[tokio::test]
async fn credentials_captured_on_a_go_to_a_and_its_subdomains_and_not_to_b() {
    let e = env().await;
    let info = e.s.identity_capture(&agent(), "alice", "user", e.on_a).unwrap();
    assert_eq!(info.hosts, ["app.test"], "the capture host is where the credentials apply");

    // A: applied. A subdomain of A: applied by the rule. B: refused, however it is asked.
    let at_a = send_as(&e, &agent(), e.on_a, "alice").await.unwrap();
    assert!(at_a.contains("session=ALICE") && at_a.contains("tok-A"), "{at_a}");
    assert!(send_as(&e, &agent(), e.on_sub, "alice").await.unwrap().contains("session=ALICE"));
    let before = refusals(&e).len();
    let err = send_as(&e, &agent(), e.on_b, "alice").await.unwrap_err();
    assert!(err.contains("not applied to other.test") && err.contains("app.test"), "{err}");
    let err = send_as(&e, &human(), e.on_b, "alice").await.unwrap_err();
    assert!(err.contains("not applied to other.test"), "a person's send too: {err}");
    assert_eq!(refusals(&e).len(), before + 2, "each refusal is audited as a denial: {:?}", refusals(&e));
    assert!(refusals(&e)[0].starts_with("deny "));
    // It is a refusal, not an approval: nothing is waiting for a person, and nothing was sent to B.
    assert!(e.s.approvals_for(&human(), None, 50).unwrap().is_empty());
    let sent_to_b = || {
        let rows = e.s.store_handle().read(|db| db.list_exchanges(100, Some("other.test"))).unwrap();
        rows.iter().filter(|r| r.source != "proxy").count()
    };
    assert_eq!(sent_to_b(), 0, "no request reached host B");
    // The same request without the identity (what a person does by hand) is not affected.
    let hand =
        e.s.replay_send(
            &agent(),
            ReplayRequest { exchange_id: Some(e.on_b), identity: Some("anonymous".into()), ..Default::default() },
        )
        .await
        .unwrap();
    assert!(matches!(hand, ReplayResult::Sent { .. }));

    // An agent cannot widen the list; a person can, and then B is allowed.
    assert!(e.s.identity_hosts_set(&agent(), "alice", &["other.test".into()]).is_err());
    assert_eq!(e.s.identity_list().unwrap()[0].hosts, ["app.test"]);
    let after =
        e.s.identity_hosts_set(&human(), "alice", &["https://App.Test:8443/x".into(), "other.test".into()]).unwrap();
    assert_eq!(after.hosts, ["app.test", "other.test"], "entries are reduced to their host");
    assert!(send_as(&e, &agent(), e.on_b, "alice").await.unwrap().contains("session=ALICE"));
    let set: Vec<_> = e.s.audit_list(500).unwrap().into_iter().filter(|r| r.action == "identity_hosts_set").collect();
    assert_eq!(set.len(), 1, "only the person's change is recorded as a change");
    assert!(set[0].detail.contains("before") && set[0].detail.contains("after"));
    // And back: an empty list means nowhere.
    e.s.identity_hosts_set(&human(), "alice", &[]).unwrap();
    assert!(send_as(&e, &human(), e.on_a, "alice").await.unwrap_err().contains("has no hosts yet"));
    // Bad entries are refused whole.
    for bad in ["*.app.test", "a b", "x@y.test", ""] {
        let r = e.s.identity_hosts_set(&human(), "alice", &[bad.to_string()]);
        if bad.is_empty() {
            assert!(r.is_ok(), "blank entries are skipped");
        } else {
            assert!(r.is_err(), "{bad}");
        }
    }
    assert!(e.s.identity_hosts_set(&human(), "nobody", &[]).is_err());
}

#[tokio::test]
async fn every_path_that_applies_an_identity_refuses_another_host() {
    let e = env().await;
    e.s.identity_capture(&human(), "alice", "user", e.on_a).unwrap();
    let denied = |r: Result<String, String>| {
        let err = r.unwrap_err();
        assert!(err.contains("not applied to other.test"), "{err}");
    };
    // replay (and so every path through `send_as`: scans, crawl, discovery, proofs, workflows, the fuzzer's
    // sends, health checks, AI scan tools).
    denied(send_as(&e, &human(), e.on_b, "alice").await);
    // authz check.
    let r =
        e.s.authz_check(
            &human(),
            AuthzCheckRequest { exchange_id: e.on_b, identities: vec!["alice".into()], include_anonymous: Some(false) },
        )
        .await;
    denied(r.map(|_| String::new()).map_err(|e| e.to_string()));
    // race.
    let r =
        e.s.race_send(
            &human(),
            RaceRequest {
                exchange_id: Some(e.on_b),
                count: Some(2),
                identity: Some("alice".into()),
                ..Default::default()
            },
        )
        .await;
    denied(r.map(|_| String::new()).map_err(|e| e.to_string()));
    // group.
    let item = |id| GroupItem { exchange_id: Some(id), ..Default::default() };
    let r =
        e.s.replay_group(
            &human(),
            GroupRequest {
                requests: vec![item(e.on_b), item(e.on_b)],
                mode: GroupMode::Sequence,
                identity: Some("alice".into()),
                ..Default::default()
            },
        )
        .await;
    denied(r.map(|_| String::new()).map_err(|e| e.to_string()));
    // fuzzer.
    let fuzz = FuzzerRequest {
        exchange_id: Some(e.on_b),
        raw: "GET /me?x=§1§ HTTP/1.1\r\nHost: other.test\r\n\r\n".into(),
        payload_sets: vec![PayloadSet { list: vec!["1".into()], ..Default::default() }],
        identity: Some("alice".into()),
        ..Default::default()
    };
    let r = e.s.fuzzer_run(&human(), fuzz).await;
    denied(r.map(|_| String::new()).map_err(|e| e.to_string()));
    // The same paths work toward A.
    assert!(send_as(&e, &human(), e.on_a, "alice").await.is_ok());
    let ok =
        e.s.race_send(
            &human(),
            RaceRequest {
                exchange_id: Some(e.on_a),
                count: Some(2),
                identity: Some("alice".into()),
                ..Default::default()
            },
        )
        .await;
    assert!(ok.is_ok(), "{ok:?}");
}

#[tokio::test]
async fn capturing_again_keeps_a_persons_hosts_on_the_same_app_and_starts_over_on_another() {
    let e = env().await;
    e.s.identity_capture(&agent(), "alice", "user", e.on_a).unwrap();
    e.s.identity_hosts_set(&human(), "alice", &["app.test".into(), "extra.test".into()]).unwrap();
    // New tokens seen on a subdomain of a host the identity covers: same app, the person's list stays.
    let info = e.s.identity_capture(&agent(), "alice", "user", e.on_sub).unwrap();
    assert_eq!(info.hosts, ["app.test", "extra.test"]);
    // Credentials seen on a host it does not cover are that host's: they are not carried to the older hosts.
    let info = e.s.identity_capture(&agent(), "alice", "user", e.on_b).unwrap();
    assert_eq!(info.hosts, ["other.test"]);
    assert!(send_as(&e, &agent(), e.on_a, "alice").await.is_err());
    assert!(send_as(&e, &agent(), e.on_b, "alice").await.is_ok());
}

#[tokio::test]
async fn identities_defined_by_hand_take_their_hosts_from_what_they_name_or_apply_nowhere() {
    let e = env().await;
    let login = |host: &str| LoginRecipe {
        steps: vec![LoginStep {
            url: format!("http://{host}:{}", e.port),
            request: "POST /login HTTP/1.1\r\nHost: x\r\n\r\n".into(),
            ..Default::default()
        }],
    };
    let creds = AuthMaterial { cookies: vec![("session".into(), "BOB".into())], headers: vec![] };
    // A recipe names its host: that is where the credentials apply.
    let with_login =
        Identity { name: "bob".into(), auth: creds.clone(), login: Some(login("app.test")), ..Default::default() };
    assert_eq!(e.s.identity_set(&human(), with_login).unwrap().hosts, ["app.test"]);
    // A health check names one too; both are used.
    let with_health = Identity {
        name: "carol".into(),
        auth: creds.clone(),
        health: Some(HealthCheck {
            url: format!("http://other.test:{}", e.port),
            request: "GET /me HTTP/1.1\r\nHost: x\r\n\r\n".into(),
            expect_status: None,
            expect_contains: None,
        }),
        login: Some(login("app.test")),
        ..Default::default()
    };
    let mut hosts = e.s.identity_set(&human(), with_health).unwrap().hosts;
    hosts.sort();
    assert_eq!(hosts, ["app.test", "other.test"]);
    // Hosts the person wrote win; editing credentials again without hosts keeps what the identity had.
    let written =
        Identity { name: "dave".into(), auth: creds.clone(), hosts: vec!["API.app.test".into()], ..Default::default() };
    assert_eq!(e.s.identity_set(&human(), written).unwrap().hosts, ["api.app.test"]);
    let again = Identity {
        name: "dave".into(),
        auth: AuthMaterial { cookies: vec![("session".into(), "D2".into())], headers: vec![] },
        ..Default::default()
    };
    assert_eq!(e.s.identity_set(&human(), again).unwrap().hosts, ["api.app.test"]);
    // Static credentials that name no host apply nowhere, with a clear error, until a person adds one.
    let bare = Identity { name: "erin".into(), auth: creds, ..Default::default() };
    assert!(e.s.identity_set(&human(), bare).unwrap().hosts.is_empty());
    let err = send_as(&e, &human(), e.on_a, "erin").await.unwrap_err();
    assert!(err.contains("has no hosts yet") && err.contains("a person can add"), "{err}");
    e.s.identity_hosts_set(&human(), "erin", &["app.test".into()]).unwrap();
    assert!(send_as(&e, &human(), e.on_a, "erin").await.is_ok());
    // A health check on a host the identity does not cover cannot be set (the check carries the credentials).
    e.s.identity_capture(&agent(), "frank", "user", e.on_a).unwrap();
    let err = e.s.identity_set_health_from(&agent(), "frank", e.on_b, None, None).unwrap_err().to_string();
    assert!(err.contains("other.test") && err.contains("a person adds it first"), "{err}");
    assert!(e.s.identity_set_health_from(&agent(), "frank", e.on_sub, None, None).is_ok());
}

#[tokio::test]
async fn identities_saved_before_hosts_existed_get_the_hosts_they_were_set_up_for_once() {
    let e = env().await;
    e.s.identity_capture(&agent(), "alice", "user", e.on_a).unwrap();
    let login = LoginRecipe {
        steps: vec![LoginStep {
            url: format!("http://other.test:{}", e.port),
            request: "POST /login HTTP/1.1\r\nHost: x\r\n\r\n".into(),
            ..Default::default()
        }],
    };
    let old_row = |name: &str, ident: &Identity| IdentityRow {
        name: name.into(),
        role: "user".into(),
        data: serde_json::to_string(ident).unwrap(),
        created_by: "human:omkar".into(),
        status: "unknown".into(),
        updated_ms: 1,
        hosts: None,
    };
    let creds = AuthMaterial { cookies: vec![("session".into(), "X".into())], headers: vec![] };
    let handle = e.s.store_handle();
    // alice: as saved by the release before this one (no hosts); her capture is in the audit log.
    let alice = handle.read(|db| db.get_identity("alice")).unwrap().unwrap();
    handle.write(|db| db.upsert_identity(&IdentityRow { hosts: None, ..alice.clone() })).unwrap();
    // gina: no capture on record, but a login recipe; hank: nothing at all.
    let gina = Identity { name: "gina".into(), auth: creds.clone(), login: Some(login), ..Default::default() };
    let hank = Identity { name: "hank".into(), auth: creds, ..Default::default() };
    handle.write(|db| db.upsert_identity(&old_row("gina", &gina))).unwrap();
    handle.write(|db| db.upsert_identity(&old_row("hank", &hank))).unwrap();

    let list = e.s.identity_list().unwrap();
    let hosts_of = |n: &str| list.iter().find(|i| i.name == n).unwrap().hosts.clone();
    assert_eq!(hosts_of("alice"), ["app.test"], "from the exchange she was captured on");
    assert_eq!(hosts_of("gina"), ["other.test"], "from her login recipe");
    assert!(hosts_of("hank").is_empty(), "nothing to go on: applies nowhere");
    // Not repeated, and recorded once.
    e.s.identity_list().unwrap();
    let backfills: Vec<_> =
        e.s.audit_list(500).unwrap().into_iter().filter(|r| r.action == "identity_hosts_backfill").collect();
    assert_eq!(backfills.len(), 1);
    assert!(backfills[0].detail.contains("alice") && backfills[0].detail.contains("other.test"));
    // The upgraded identities are bound like any other.
    assert!(send_as(&e, &agent(), e.on_a, "alice").await.is_ok());
    assert!(send_as(&e, &agent(), e.on_b, "alice").await.unwrap_err().contains("not applied"));
    assert!(send_as(&e, &agent(), e.on_a, "hank").await.unwrap_err().contains("has no hosts yet"));
}

/// The source-level argument: identity credentials enter a request in one place. `pm_identity::apply` is called
/// from `Service::apply_identity` (after the host check) and nowhere else, except `regress.rs`, which calls it with
/// an empty `AuthMaterial` to strip credentials (it adds none). The gate also refuses early (`gate_send_with`).
#[test]
fn identity_credentials_enter_requests_at_one_checked_place() {
    let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut hits = Vec::new();
    for entry in std::fs::read_dir(&src).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|x| x != "rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        for (n, line) in text.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if line.contains("pm_identity::apply(") || line.contains("identity::apply(") {
                hits.push(format!("{}:{}", path.file_name().unwrap().to_string_lossy(), n + 1));
            }
        }
    }
    hits.sort();
    let names: Vec<&str> = hits.iter().map(|h| h.split(':').next().unwrap()).collect();
    assert_eq!(names, ["identity.rs", "regress.rs"], "a new call of pm_identity::apply skips the host check: {hits:?}");
    let regress = std::fs::read_to_string(src.join("regress.rs")).unwrap();
    assert!(
        regress.contains("pm_identity::apply(raw.as_bytes(), &pm_identity::AuthMaterial::default())"),
        "regress.rs may only strip credentials (an empty AuthMaterial)"
    );
    // The gate refuses before an approval is asked for.
    let replay = std::fs::read_to_string(src.join("replay.rs")).unwrap();
    assert!(replay.contains("check_identity_host_named"));
}
