//! `proxymind proxy` and `proxymind ui` and the client allow-list (threat model F-4): a listener beyond loopback
//! does not start without one, bad entries are refused, and a client outside the list is disconnected unread.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

fn home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pm-allow-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn pm(dir: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_proxymind"));
    c.args(["--home", dir.join("home").to_str().unwrap(), "--project", dir.join("p.pmproj").to_str().unwrap()])
        .args(args);
    c
}

fn with_roe(dir: &Path) {
    let roe = dir.join("roe.yaml");
    std::fs::write(&roe, "version: 1\nscope:\n  include: [\"https://client.example/\"]\n").unwrap();
    assert!(pm(dir, &["roe", "use", roe.to_str().unwrap()]).output().unwrap().status.success());
}

fn refused(dir: &Path, args: &[&str]) -> String {
    let out = pm(dir, args).output().unwrap();
    assert!(!out.status.success(), "{args:?} must be refused");
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

#[test]
fn a_listener_beyond_loopback_is_refused_without_allowed_clients() {
    let dir = home("refuse");
    with_roe(&dir);
    // The proxy command.
    for listen in ["0.0.0.0:18080", "192.168.1.10:18080", "[::]:18080"] {
        let e = refused(&dir, &["proxy", "--listen", listen]);
        assert!(e.contains("no allowed clients") && e.contains("--allow-client"), "{listen}: {e}");
    }
    assert!(refused(&dir, &["proxy", "--allow-client", "lan"]).contains("lan"));
    assert!(
        refused(&dir, &["proxy", "--listen", "0.0.0.0:18080", "--allow-client", "10.0.0.0/33"]).contains("10.0.0.0/33")
    );
    // The UI and API listener: beyond loopback only with --bind-any, and then with a client list.
    let e = refused(&dir, &["ui", "--listen", "0.0.0.0:17777", "--no-proxy"]);
    assert!(e.contains("--bind-any") && e.contains("--allow-client"), "{e}");
    let e = refused(&dir, &["ui", "--listen", "0.0.0.0:17777", "--bind-any", "--no-proxy"]);
    assert!(e.contains("no allowed clients") && e.contains("--allow-client"), "{e}");
    // The proxy of `ui` has its own list.
    let e = refused(&dir, &["ui", "--proxy", "0.0.0.0:18080"]);
    assert!(e.contains("no allowed clients") && e.contains("--proxy-allow-client"), "{e}");
    let e = refused(&dir, &["ui", "--proxy", "0.0.0.0:18080", "--allow-client", "127.0.0.1"]);
    assert!(e.contains("--proxy-allow-client"), "the UI list does not cover the proxy: {e}");
    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_ui(dir: &Path, ui: u16, proxy: u16, extra: &[&str]) -> (Child, mpsc::Receiver<String>) {
    let mut child = pm(dir, &["ui", "--listen", &format!("127.0.0.1:{ui}"), "--proxy", &format!("127.0.0.1:{proxy}")])
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let out = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    (child, rx)
}

/// What the server sends back to a client that asks for the status page (empty: disconnected unread). `from`: a
/// loopback address to connect from (127.0.0.2), where the system has it; `Err` when it does not.
fn ask(from: Option<&str>, port: u16, token: &str) -> Result<Vec<u8>, ()> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    rt.block_on(async {
        let target: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let socket = tokio::net::TcpSocket::new_v4().map_err(|_| ())?;
        if let Some(from) = from {
            socket.bind(format!("{from}:0").parse().unwrap()).map_err(|_| ())?;
        }
        let mut s = socket.connect(target).await.map_err(|_| ())?;
        let _ = s
            .write_all(
                format!(
                    "GET /api/v1/status HTTP/1.1\r\nHost: localhost:{port}\r\nAuthorization: Bearer {token}\r\n\
                     Connection: close\r\n\r\n"
                )
                .as_bytes(),
            )
            .await;
        let mut out = Vec::new();
        let _ = tokio::time::timeout(Duration::from_secs(5), s.read_to_end(&mut out)).await;
        Ok(out)
    })
}

#[test]
fn ui_disconnects_clients_outside_the_list_before_reading() {
    let dir = home("ui");
    with_roe(&dir);
    let (ui, proxy) = (free_port(), free_port());
    let (mut child, rx) =
        spawn_ui(&dir, ui, proxy, &["--allow-client", "127.0.0.2", "--proxy-allow-client", "127.0.0.2"]);
    let mut token = None;
    while let Ok(line) = rx.recv_timeout(Duration::from_secs(60)) {
        if let Some(rest) = line.split("token=").nth(1) {
            token = Some(rest.trim().to_string());
            break;
        }
    }
    let token = token.expect("the UI printed its login link");
    // 127.0.0.1 is not in the list: nothing comes back, with the right token and the right Host.
    assert!(ask(None, ui, &token).unwrap().is_empty(), "a refused client must not receive a byte");
    // Nor does the proxy answer it.
    let mut p = TcpStream::connect(("127.0.0.1", proxy)).unwrap();
    p.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = p.write_all(b"GET http://127.0.0.1:1/ HTTP/1.1\r\nHost: 127.0.0.1:1\r\n\r\n");
    let mut got = Vec::new();
    let _ = p.read_to_end(&mut got);
    assert!(got.is_empty(), "the proxy refused client got {} bytes", got.len());
    // An allowed client (where the system has 127.0.0.2) is served: the token and Host rules still apply.
    if let Ok(bytes) = ask(Some("127.0.0.2"), ui, &token) {
        let text = String::from_utf8_lossy(&bytes).into_owned();
        assert!(text.starts_with("HTTP/1.1 200"), "{text}");
        let no_token = String::from_utf8_lossy(&ask(Some("127.0.0.2"), ui, "wrong").unwrap()).into_owned();
        assert!(no_token.starts_with("HTTP/1.1 401") || no_token.starts_with("HTTP/1.1 403"), "{no_token}");
    }
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
}
