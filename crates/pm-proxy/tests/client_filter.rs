//! The client allow-list of listeners (threat model F-4): a client that is not allowed is disconnected at accept,
//! before a byte is read or written, and counted; an allowed one is served as before; a listener beyond loopback
//! does not start without an allowed client.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use pm_proxy::{Hooks, ListenerConfig, ListenerKind, Listeners, Proxy, Recorder};
use pm_store::Store;
use pm_tls::CertAuthority;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};

struct Setup {
    proxy: Arc<Proxy>,
    project: std::path::PathBuf,
}

async fn setup(name: &str) -> Setup {
    let dir = std::env::temp_dir().join(format!("pm-filter-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ca = Arc::new(CertAuthority::load_or_create(&dir).unwrap());
    let project = dir.join("p.pmproj");
    let (recorder, _w) = Recorder::spawn(Store::open(&project).unwrap());
    let proxy = Proxy::with_hooks(ca, recorder, false, Hooks::default()).unwrap();
    Setup { proxy, project }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

async fn backend() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut t, _)) = l.accept().await {
            tokio::spawn(async move {
                let mut buf = vec![0u8; 4096];
                let mut got = Vec::new();
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match t.read(&mut buf).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let body = "hello from the backend";
                let resp =
                    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
                let _ = t.write_all(resp.as_bytes()).await;
                let _ = t.shutdown().await;
            });
        }
    });
    port
}

/// Connects from another loopback address (127.0.0.2); `None` where the system has no such address (macOS, Windows).
async fn connect_from_other_loopback(port: u16) -> Option<TcpStream> {
    let socket = TcpSocket::new_v4().ok()?;
    socket.bind("127.0.0.2:0".parse().unwrap()).ok()?;
    socket.connect(SocketAddr::from(([127, 0, 0, 1], port))).await.ok()
}

/// Everything a refused client can read: the connection must end without a single byte.
async fn read_everything(mut c: TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), c.read_to_end(&mut out)).await;
    out
}

async fn wait_refused(l: &Listeners, bind: &str, at_least: u64) -> u64 {
    for _ in 0..100 {
        let n = l.status().iter().find(|s| s.bind == bind).map_or(0, |s| s.refused_clients);
        if n >= at_least {
            return n;
        }
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
    panic!("the listener never counted {at_least} refused connections: {:?}", l.status());
}

#[tokio::test]
async fn a_client_outside_the_list_is_closed_without_a_byte_and_an_allowed_one_is_served() {
    let target = backend().await;
    let s = setup("http").await;
    let port = free_port();
    let bind = format!("127.0.0.1:{port}");
    let listeners = Listeners::new(s.proxy.clone(), None);
    // Only 127.0.0.2 may connect; the test's default client is 127.0.0.1.
    let cfg =
        vec![ListenerConfig { bind: bind.clone(), allow_clients: vec!["127.0.0.2".into()], ..Default::default() }];
    pm_proxy::listeners::validate(&cfg).unwrap();
    listeners.sync(&cfg);
    assert!(listeners.status().iter().all(|l| l.running), "{:?}", listeners.status());

    // A refused client sends a full request and still gets nothing, not even an error page.
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let _ = c
        .write_all(format!("GET http://127.0.0.1:{target}/x HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n").as_bytes())
        .await;
    assert!(read_everything(c).await.is_empty(), "a refused client must not receive a byte");
    assert_eq!(wait_refused(&listeners, &bind, 1).await, 1);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(Store::open(&s.project).unwrap().count_exchanges().unwrap(), 0, "nothing of it was read or recorded");

    // The allowed client (where this system has the second loopback address) is proxied as usual.
    if let Some(mut ok) = connect_from_other_loopback(port).await {
        ok.write_all(
            format!("GET http://127.0.0.1:{target}/x HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n").as_bytes(),
        )
        .await
        .unwrap();
        let text = String::from_utf8_lossy(&read_everything(ok).await).into_owned();
        assert!(text.starts_with("HTTP/1.1 200") && text.ends_with("hello from the backend"), "{text}");
        assert_eq!(listeners.status()[0].refused_clients, 1, "an allowed client is not counted");
    }

    // Changing the list of the running listener takes effect for the next connection.
    let widened = vec![ListenerConfig { allow_clients: vec!["127.0.0.0/8".into()], ..cfg[0].clone() }];
    listeners.sync(&widened);
    let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    c.write_all(format!("GET http://127.0.0.1:{target}/y HTTP/1.1\r\nHost: 127.0.0.1:{target}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let text = String::from_utf8_lossy(&read_everything(c).await).into_owned();
    assert!(text.ends_with("hello from the backend"), "{text}");
}

#[tokio::test]
async fn socks5_and_transparent_listeners_filter_too() {
    let s = setup("kinds").await;
    let (a, b) = (free_port(), free_port());
    let listeners = Listeners::new(s.proxy.clone(), None);
    let deny = vec!["192.0.2.0/24".to_string()];
    let mut cfg = vec![ListenerConfig {
        bind: format!("127.0.0.1:{a}"),
        kind: ListenerKind::Socks5,
        allow_clients: deny.clone(),
        ..Default::default()
    }];
    if pm_proxy::transparent::SUPPORTED {
        cfg.push(ListenerConfig {
            bind: format!("127.0.0.1:{b}"),
            transparent: true,
            allow_clients: deny,
            ..Default::default()
        });
    }
    pm_proxy::listeners::validate(&cfg).unwrap();
    listeners.sync(&cfg);
    for l in &cfg {
        let port: u16 = l.bind.rsplit(':').next().unwrap().parse().unwrap();
        let mut c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        // The SOCKS5 greeting (no authentication) and, for the other kinds, a TLS-looking first byte.
        let _ = c.write_all(&[5, 1, 0]).await;
        assert!(read_everything(c).await.is_empty(), "{}: a refused client must not receive a byte", l.bind);
        wait_refused(&listeners, &l.bind, 1).await;
    }
}

#[tokio::test]
async fn a_listener_beyond_loopback_needs_an_allowed_client_to_start() {
    let s = setup("exposed").await;
    let port = free_port();
    let bind = format!("0.0.0.0:{port}");
    let listeners = Listeners::new(s.proxy.clone(), None);
    let open = ListenerConfig { bind: bind.clone(), ..Default::default() };

    // Settings that are saved or typed are refused outright.
    let e = pm_proxy::listeners::validate(std::slice::from_ref(&open)).unwrap_err().to_string();
    assert!(e.contains("no allowed clients") && e.contains(&bind), "{e}");
    // A project saved before the setting existed (or edited by hand) is not started, and says why.
    listeners.sync(std::slice::from_ref(&open));
    let st = listeners.status();
    assert_eq!(st.len(), 1);
    assert!(!st[0].running && st[0].error.as_deref().is_some_and(|e| e.contains("no allowed clients")), "{st:?}");
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err(), "nothing listens");

    // With an allowed client it starts; only that client is served.
    let allowed = ListenerConfig { allow_clients: vec!["127.0.0.2/32".into()], ..open.clone() };
    pm_proxy::listeners::validate(std::slice::from_ref(&allowed)).unwrap();
    listeners.sync(std::slice::from_ref(&allowed));
    assert!(listeners.status()[0].running, "{:?}", listeners.status());
    let c = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    assert!(read_everything(c).await.is_empty());

    // Taking the last entry away stops it again rather than leaving it open.
    listeners.sync(std::slice::from_ref(&open));
    assert!(!listeners.status()[0].running);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err(), "the listener stopped");

    // Any address is a choice that must be written down.
    let any = ListenerConfig { allow_clients: vec!["0.0.0.0/0".into(), "::/0".into()], ..open };
    pm_proxy::listeners::validate(std::slice::from_ref(&any)).unwrap();
    // Bad entries are refused with the listener's name.
    let bad = ListenerConfig { allow_clients: vec!["lan".into()], ..any };
    assert!(pm_proxy::listeners::validate(&[bad]).unwrap_err().to_string().contains("lan"));
}
