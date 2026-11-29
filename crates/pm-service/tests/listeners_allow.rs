//! Saving proxy listeners (threat model F-4): people only, and a listener beyond loopback needs allowed clients.

use pm_service::Service;
use pm_service::pm_policy::{Actor, Policy, Roe};
use pm_service::pm_proxy::ListenerConfig;
use pm_service::pm_store::Store;

fn service() -> Service {
    let roe = "version: 1\nscope:\n  include: [\"http://127.0.0.1:1/\"]\n";
    Service::new(Store::open_in_memory().unwrap(), Policy::new(Roe::parse(roe).unwrap())).unwrap()
}

fn listener(bind: &str, allow: &[&str]) -> ListenerConfig {
    ListenerConfig {
        bind: bind.into(),
        allow_clients: allow.iter().map(|s| s.to_string()).collect(),
        ..Default::default()
    }
}

#[test]
fn a_listener_beyond_loopback_is_saved_only_with_allowed_clients_and_only_by_a_person() {
    let s = service();
    let me = Actor::parse("human:omkar").unwrap();
    let agent = Actor::parse("agent:test").unwrap();

    let e = s.listeners_set(&me, vec![listener("0.0.0.0:18081", &[])]).unwrap_err().to_string();
    assert!(e.contains("no allowed clients"), "{e}");
    assert!(s.listeners_get().unwrap().listeners.is_empty(), "a refused save changes nothing");
    let e = s.listeners_set(&me, vec![listener("0.0.0.0:18081", &["office"])]).unwrap_err().to_string();
    assert!(e.contains("office"), "{e}");

    // Loopback needs none; a LAN range is enough beyond it; any address is allowed when written down.
    let ok = vec![
        listener("127.0.0.1:18082", &[]),
        listener("0.0.0.0:18081", &["192.168.1.0/24", "fd00::/8"]),
        listener("[::]:18083", &["0.0.0.0/0", "::/0"]),
    ];
    let view = s.listeners_set(&me, ok.clone()).unwrap();
    assert_eq!(view.listeners, ok);
    assert_eq!(s.listeners_get().unwrap().listeners[1].allow_clients, ["192.168.1.0/24", "fd00::/8"]);

    // Agents cannot save or widen listeners, and nothing about it changes.
    let widened = vec![listener("0.0.0.0:18081", &["0.0.0.0/0"])];
    assert!(s.listeners_set(&agent, widened).is_err());
    assert_eq!(s.listeners_get().unwrap().listeners, ok);
    // Old saved settings without the field read as "no allowed clients".
    let old: ListenerConfig = serde_json::from_str(r#"{"bind":"0.0.0.0:18084"}"#).unwrap();
    assert!(old.allow_clients.is_empty() && old.exposure_refusal().unwrap().contains("not started"));
}
