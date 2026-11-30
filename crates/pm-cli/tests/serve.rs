//! `proxymind serve --accounts` and `proxymind server reset-owner` (ADR-0022 step 4): refusals before anything is
//! touched, and one real start with a setup, a sign-in and a reset.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

fn home(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("pm-serve-{name}-{}", std::process::id()));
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

#[test]
fn unsafe_combinations_are_refused_before_anything_is_opened() {
    let dir = home("refuse");
    with_roe(&dir);
    let sh = dir.join("server");
    let sh = sh.to_str().unwrap();
    let base = ["serve", "--accounts", "--server-home", sh];
    let run = |extra: &[&str]| refused(&dir, &[&base[..], extra].concat());
    // Plain HTTP beyond loopback: refused, the message names the way out.
    for listen in ["0.0.0.0:7777", "192.168.1.10:7777", "[::]:7777"] {
        let e = run(&["--listen", listen]);
        assert!(e.contains("without TLS") && e.contains("--behind-proxy"), "{listen}: {e}");
    }
    // The same with a public URL and allowed hosts: still plain HTTP.
    assert!(
        run(&["--listen", "0.0.0.0:7777", "--public-url", "http://pm.example.com", "--allowed-host", "pm.example.com"])
            .contains("without TLS")
    );
    // TLS needs the public URL beyond loopback; a proxy needs its address; the two do not mix.
    assert!(run(&["--listen", "0.0.0.0:7777", "--tls-self-signed"]).contains("--public-url"));
    assert!(
        run(&["--listen", "127.0.0.1:7777", "--behind-proxy", "--public-url", "https://pm.example.com"])
            .contains("--trusted-proxy")
    );
    assert!(
        run(&[
            "--listen",
            "0.0.0.0:7777",
            "--behind-proxy",
            "--trusted-proxy",
            "10.0.0.2",
            "--public-url",
            "https://pm.example.com"
        ])
        .contains("loopback or private")
    );
    assert!(
        run(&[
            "--behind-proxy",
            "--tls-self-signed",
            "--trusted-proxy",
            "10.0.0.2",
            "--public-url",
            "https://pm.example.com"
        ])
        .contains("terminates TLS")
    );
    assert!(
        run(&["--tls-self-signed", "--tls-cert", "a.pem", "--tls-key", "b.pem"]).contains("one certificate source")
    );
    assert!(run(&["--tls-cert", "a.pem"]).contains("--tls-key"));
    assert!(run(&["--trusted-proxy", "10.0.0.2"]).contains("--behind-proxy"));
    // The server's own proxy listener (off by default) never binds beyond loopback (F-4, F-8).
    for proxy in ["0.0.0.0:8080", "192.168.1.10:8080", "[::]:8080"] {
        let e = run(&["--proxy", proxy]);
        assert!(e.contains("only bind a loopback address"), "{proxy}: {e}");
    }
    // `serve` without --accounts is not a mode of its own.
    assert!(refused(&dir, &["serve", "--server-home", sh]).contains("--accounts"));
    assert!(!Path::new(sh).exists(), "a refused start creates nothing");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Starts `serve` on a free port and returns it with the child and its stdout lines. A port taken from the OS and
/// released can be taken by another test before the server binds it, so a start that fails with the address in use is
/// retried on a new port; any other early exit fails with the server's stderr.
fn spawn_server(dir: &Path, extra: &[&str]) -> (Child, mpsc::Receiver<String>, u16) {
    let sh = dir.join("server");
    let mut last_err = String::new();
    for _ in 0..5 {
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        let mut child = pm(
            dir,
            &["serve", "--accounts", "--server-home", sh.to_str().unwrap(), "--listen", &format!("127.0.0.1:{port}")],
        )
        .args(extra)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
        let (tx, rx) = mpsc::channel();
        let out = child.stdout.take().unwrap();
        std::thread::spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                let _ = tx.send(line);
            }
        });
        let err = child.stderr.take().unwrap();
        let (etx, erx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut s = String::new();
            let _ = BufReader::new(err).read_to_string(&mut s);
            let _ = etx.send(s);
        });
        // Up once the first line is out; an exit before that is a failed start.
        let (ftx, frx) = mpsc::channel();
        match rx.recv_timeout(Duration::from_secs(60)) {
            Ok(first) => {
                let _ = ftx.send(first);
                std::thread::spawn(move || {
                    for line in rx {
                        if ftx.send(line).is_err() {
                            return;
                        }
                    }
                });
                return (child, frx, port);
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                last_err = erx.recv_timeout(Duration::from_secs(5)).unwrap_or_default();
                let lower = last_err.to_lowercase();
                if !(lower.contains("address already in use") || lower.contains("address in use")) {
                    panic!("serve did not start: {last_err}");
                }
            }
        }
    }
    panic!("serve did not start after five ports: {last_err}");
}

fn http(
    port: u16,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<serde_json::Value>,
) -> (u16, String, String) {
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nOrigin: http://127.0.0.1:{port}\r\nX-ProxyMind: 1\r\nConnection: close\r\nContent-Length: {}\r\n",
        body.len()
    );
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: pm_session={c}\r\n"));
    }
    if !body.is_empty() {
        req.push_str("Content-Type: application/json\r\n");
    }
    req.push_str("\r\n");
    req.push_str(&body);
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else { return (0, String::new(), String::new()) };
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((&out, ""));
    let status = head.split(' ').nth(1).and_then(|x| x.parse().ok()).unwrap_or(0);
    (status, head.to_string(), body.to_string())
}

fn b32(s: &str) -> Vec<u8> {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut buf, mut bits, mut out) = (0u32, 0u32, Vec::new());
    for c in s.bytes() {
        buf = (buf << 5) | A.iter().position(|a| *a == c).unwrap() as u32;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    out
}

#[test]
fn serve_sets_up_an_owner_and_reset_owner_ends_sessions() {
    let dir = home("run");
    with_roe(&dir);
    let (mut child, lines, port) = spawn_server(&dir, &[]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        // The setup URL appears on the console, with the token in the fragment.
        let setup = loop {
            let l = lines.recv_timeout(Duration::from_secs(60)).expect("the server printed a setup URL");
            if let Some(i) = l.find("#setup=") {
                break l[i + "#setup=".len()..].trim().to_string();
            }
        };
        assert!(setup.starts_with("pmset_"));
        let server = dir.join("server");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode(&server.join("server.key")), 0o600);
            assert_eq!(mode(&server.join("server.db")), 0o600);
        }
        // Wait until it answers, then set up, enrol and use the session.
        let pw = "correct horse battery staple";
        let mut tries = 0;
        let (st, _, body) = loop {
            let r = http(port, "GET", "/api/v1/auth/state", None, None);
            if r.0 == 200 || tries > 100 {
                break r;
            }
            tries += 1;
            std::thread::sleep(Duration::from_millis(100));
        };
        assert_eq!(st, 200, "{body}");
        assert!(body.contains("\"setup_required\":true"));
        let (st, _, body) = http(
            port,
            "POST",
            "/api/v1/auth/setup",
            None,
            Some(serde_json::json!({"setup_token": setup, "username": "owner", "password": pw})),
        );
        assert_eq!(st, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        let pending = v["pending"].as_str().unwrap().to_string();
        let (_, _, body) =
            http(port, "POST", "/api/v1/auth/login/enrol", None, Some(serde_json::json!({ "pending": pending })));
        let secret =
            serde_json::from_str::<serde_json::Value>(&body).unwrap()["secret_base32"].as_str().unwrap().to_string();
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let code = format!("{:06}", pm_accounts::totp(&b32(&secret), now, 30, 6));
        let (st, head, body) = http(
            port,
            "POST",
            "/api/v1/auth/login/enrol/confirm",
            None,
            Some(serde_json::json!({"pending": pending, "code": code})),
        );
        assert_eq!(st, 200, "{body}");
        let cookie = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .starts_with("set-cookie: pm_session=")
                    .then(|| l.split(['=', ';']).nth(1).unwrap().to_string())
            })
            .expect("a session cookie");
        let (st, _, body) = http(port, "GET", "/api/v1/status", Some(&cookie), None);
        assert_eq!(st, 200, "{body}");
        assert!(body.contains("human:owner"), "{body}");
        // The install token's launch link is not a door here.
        assert_eq!(http(port, "GET", "/auth?token=x", None, None).0, 404);

        // reset-owner, from the server's own host, while it runs: a new URL, and every session is over.
        let out = pm(
            &dir,
            &[
                "server",
                "reset-owner",
                "--server-home",
                server.to_str().unwrap(),
                "--public-url",
                &format!("http://127.0.0.1:{port}"),
            ],
        )
        .output()
        .unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let text = String::from_utf8_lossy(&out.stdout).to_string();
        let new_token = text.split("#setup=").nth(1).expect("a setup URL").trim().to_string();
        assert!(new_token.starts_with("pmset_") && new_token != setup);
        assert!(text.contains(&format!("http://127.0.0.1:{port}/#setup=")));
        assert_eq!(http(port, "GET", "/api/v1/status", Some(&cookie), None).0, 401, "the session ended");
        let (st, _, body) = http(
            port,
            "POST",
            "/api/v1/auth/setup",
            None,
            Some(serde_json::json!({"setup_token": new_token, "username": "second", "password": pw})),
        );
        assert_eq!(st, 200, "{body}");
    }));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

#[cfg(unix)]
#[test]
fn a_server_key_other_users_can_read_is_refused() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home("keymode");
    with_roe(&dir);
    let (mut child, lines, port) = spawn_server(&dir, &[]);
    // Wait for the first start to have made the key, then stop it and loosen the mode.
    loop {
        let l = lines.recv_timeout(Duration::from_secs(60)).expect("the server started");
        if l.contains("#setup=") {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    let key = dir.join("server").join("server.key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
    let e = refused(
        &dir,
        &[
            "serve",
            "--accounts",
            "--server-home",
            dir.join("server").to_str().unwrap(),
            "--listen",
            &format!("127.0.0.1:{port}"),
        ],
    );
    assert!(e.contains("readable by other users"), "{e}");
    let e = refused(&dir, &["server", "reset-owner", "--server-home", dir.join("server").to_str().unwrap()]);
    assert!(e.contains("readable by other users"), "{e}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// ADR-0022 step 9: the server makes no interception CA (its key stays on the tester's machine, F-8), keeps its
/// checkpoint signing key beside `server.key` (0600), and a stop by `SIGTERM` writes a signed checkpoint of the audit log
/// that `audit verify` then finds in the project.
#[cfg(unix)]
#[test]
fn serve_never_makes_the_interception_ca_and_signs_a_checkpoint_when_it_stops() {
    use std::os::unix::fs::PermissionsExt;
    let dir = home("shutdown");
    with_roe(&dir);
    let (mut child, lines, port) = spawn_server(&dir, &[]);
    loop {
        let l = lines.recv_timeout(Duration::from_secs(60)).expect("the server started");
        if l.contains("#setup=") {
            break;
        }
    }
    let mut tries = 0;
    while http(port, "GET", "/api/v1/auth/state", None, None).0 != 200 && tries < 100 {
        tries += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
    let server = dir.join("server");
    let key = server.join("audit-checkpoint-key.pk8");
    assert_eq!(std::fs::metadata(&key).unwrap().permissions().mode() & 0o777, 0o600);
    // Nothing of the interception CA, in the home folder or the server home.
    for d in [dir.join("home"), server.clone()] {
        for entry in std::fs::read_dir(&d).unwrap().flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            assert!(!name.contains("-ca."), "the server made an interception CA file: {name}");
        }
    }
    // Stop it the way a service manager does.
    let status = Command::new("kill").args(["-TERM", &child.id().to_string()]).status().unwrap();
    assert!(status.success());
    let exited = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        matches!(child.try_wait(), Ok(Some(_)))
    });
    if !exited {
        let _ = child.kill();
    }
    let _ = child.wait();
    assert!(exited, "the server did not stop on SIGTERM");
    let out = pm(&dir, &["audit", "verify"]).output().unwrap();
    let text = String::from_utf8_lossy(&out.stdout).to_string();
    assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
    assert!(text.contains("checkpoints: ok (") && !text.contains("checkpoints: none"), "{text}");
    assert!(text.contains("keyed"), "{text}");
    let _ = std::fs::remove_dir_all(&dir);
}

/// Sets up the first owner of a server that was just started and returns the session cookie.
fn owner_session(port: u16, lines: &mpsc::Receiver<String>) -> String {
    let setup = loop {
        let l = lines.recv_timeout(Duration::from_secs(60)).expect("the server printed a setup URL");
        if let Some(i) = l.find("#setup=") {
            break l[i + "#setup=".len()..].trim().to_string();
        }
    };
    let mut tries = 0;
    while http(port, "GET", "/api/v1/auth/state", None, None).0 != 200 && tries < 100 {
        tries += 1;
        std::thread::sleep(Duration::from_millis(100));
    }
    let pw = "correct horse battery staple";
    let (st, _, body) = http(
        port,
        "POST",
        "/api/v1/auth/setup",
        None,
        Some(serde_json::json!({"setup_token": setup, "username": "owner", "password": pw})),
    );
    assert_eq!(st, 200, "{body}");
    let pending = serde_json::from_str::<serde_json::Value>(&body).unwrap()["pending"].as_str().unwrap().to_string();
    let (_, _, body) =
        http(port, "POST", "/api/v1/auth/login/enrol", None, Some(serde_json::json!({ "pending": pending })));
    let secret =
        serde_json::from_str::<serde_json::Value>(&body).unwrap()["secret_base32"].as_str().unwrap().to_string();
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let code = format!("{:06}", pm_accounts::totp(&b32(&secret), now, 30, 6));
    let (st, head, body) = http(
        port,
        "POST",
        "/api/v1/auth/login/enrol/confirm",
        None,
        Some(serde_json::json!({"pending": pending, "code": code})),
    );
    assert_eq!(st, 200, "{body}");
    head.lines()
        .find_map(|l| {
            l.to_ascii_lowercase()
                .starts_with("set-cookie: pm_session=")
                .then(|| l.split(['=', ';']).nth(1).unwrap().to_string())
        })
        .expect("a session cookie")
}

/// The real `proxymind serve`: the egress floor and hosted mode are on from the first request, a project whose rules
/// scope loopback cannot send there, the command line's networks show in the settings, and a host-local act is refused.
#[test]
fn serve_holds_the_egress_floor_under_a_project_that_scopes_loopback() {
    let dir = home("floor");
    // A listener on loopback that must never see a connection from the server's sender.
    let canary = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let canary_port = canary.local_addr().unwrap().port();
    canary.set_nonblocking(true).unwrap();
    let roe = dir.join("roe.yaml");
    std::fs::write(&roe, "version: 1\nscope:\n  include: [\"http://127.0.0.1:*/\", \"http://localhost:*/\"]\n")
        .unwrap();
    assert!(pm(&dir, &["roe", "use", roe.to_str().unwrap()]).output().unwrap().status.success());
    let (mut child, lines, port) = spawn_server(&dir, &["--egress-deny", "10.99.0.0/16"]);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let cookie = owner_session(port, &lines);
        for host in ["127.0.0.1", "localhost"] {
            let (st, _, body) = http(
                port,
                "POST",
                "/api/v1/replay",
                Some(&cookie),
                Some(serde_json::json!({
                    "url": format!("http://{host}:{canary_port}"),
                    "raw": format!("GET / HTTP/1.1\r\nHost: {host}\r\n\r\n"),
                })),
            );
            assert!(body.contains("egress floor"), "{host}: {st} {body}");
        }
        assert!(canary.accept().is_err(), "the canary on loopback saw no connection");
        // The settings show what the command line added, and the built-in floor.
        let (st, _, body) = http(port, "GET", "/api/v1/auth/settings/egress", Some(&cookie), None);
        assert_eq!(st, 200, "{body}");
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["command_line"]["deny"], serde_json::json!(["10.99.0.0/16"]));
        let networks = v["networks"].to_string();
        assert!(networks.contains("127.0.0.0/8") && networks.contains("169.254.0.0/16"), "{networks}");
        assert!(networks.contains("10.99.0.0/16") && !networks.contains("10.0.0.0/8"), "{networks}");
        // Hosted mode: a window on the server is not the owner's to open.
        let (st, _, body) = http(port, "POST", "/api/v1/browser/open", Some(&cookie), Some(serde_json::json!({})));
        assert_eq!(st, 403, "{body}");
        assert!(body.contains("not available on a project server"), "{body}");
    }));
    let _ = child.kill();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}

/// ADR-0023 step 3, the tripwire: a project server whose process has `HOME` (and `USERPROFILE`) pointing at an empty
/// folder, and no `--home`, serves a project, makes a second one at the console, and is used (evidence key, checkpoint,
/// trust, settings). Afterwards the folder is still empty: a hosted `Service` creates nothing in the install home. What
/// a project keeps outside its file is in `<server home>/projects/<id>/home/`.
#[test]
fn a_hosted_project_creates_nothing_in_the_install_home() {
    let dir = home("tripwire");
    with_roe(&dir);
    let tripwire = dir.join("tripwire");
    std::fs::create_dir_all(&tripwire).unwrap();
    let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let sh = dir.join("server");
    let bare = |args: &[&str]| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_proxymind"));
        c.env("HOME", &tripwire)
            .env("USERPROFILE", &tripwire)
            .env_remove("PROXYMIND_HOME")
            .env_remove("PROXYMIND_PROJECT");
        c.args(args);
        c
    };
    let mut child = bare(&[
        "--project",
        dir.join("p.pmproj").to_str().unwrap(),
        "serve",
        "--accounts",
        "--server-home",
        sh.to_str().unwrap(),
        "--listen",
        &format!("127.0.0.1:{port}"),
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::piped())
    .spawn()
    .unwrap();
    let (tx, lines) = mpsc::channel();
    let out = child.stdout.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let cookie = owner_session(port, &lines);
        let (st, _, body) = http(port, "GET", "/api/v1/projects", Some(&cookie), None);
        assert_eq!(st, 200, "{body}");
        let list: serde_json::Value = serde_json::from_str(&body).unwrap();
        let id = list[0]["id"].as_str().expect("the registered project is listed").to_string();
        assert_eq!(list[0]["default"], true);
        // Things that keep files outside the project: the evidence key, a checkpoint, the trust record, the plugin and
        // integration lists, the assistant's key store.
        for (method, tail, body) in [
            ("GET", "/evidence/fingerprint", None),
            ("POST", "/audit/checkpoint", None),
            ("GET", "/project/trust", None),
            ("POST", "/project/trust", Some(serde_json::json!({}))),
            ("GET", "/integrations", None),
            ("GET", "/plugins", None),
            ("GET", "/assistant", None),
            ("GET", "/status", None),
        ] {
            let (st, _, text) = http(port, method, &format!("/api/v1/projects/{id}{tail}"), Some(&cookie), body);
            assert!(st < 500, "{method} {tail}: {st} {text}");
        }
        assert!(sh.join("projects").join(&id).join("home").is_dir(), "the project's own home");
        // A second project, made at the console, is found by the running server.
        let roe = dir.join("roe2.yaml");
        std::fs::write(&roe, "version: 1\nscope:\n  include: [\"https://second.example/\"]\n").unwrap();
        let made = bare(&[
            "server",
            "project",
            "create",
            "--name",
            "Second",
            "--owner",
            "owner",
            "--roe",
            roe.to_str().unwrap(),
            "--server-home",
            sh.to_str().unwrap(),
        ])
        .output()
        .unwrap();
        assert!(made.status.success(), "{}", String::from_utf8_lossy(&made.stderr));
        let (_, _, body) = http(port, "GET", "/api/v1/projects", Some(&cookie), None);
        let list: serde_json::Value = serde_json::from_str(&body).unwrap();
        // The new project's first owner is the account the console named; the setup account is that same "owner".
        assert_eq!(list.as_array().unwrap().len(), 2, "{body}");
        let second = list.as_array().unwrap().iter().find(|p| p["name"] == "Second").unwrap()["id"]
            .as_str()
            .unwrap()
            .to_string();
        let (st, _, body) =
            http(port, "GET", &format!("/api/v1/projects/{second}/evidence/fingerprint"), Some(&cookie), None);
        assert!(st < 500, "{st} {body}");
        assert!(sh.join("projects").join(&second).join("home").is_dir());
        let listed = bare(&["server", "project", "list", "--server-home", sh.to_str().unwrap()]).output().unwrap();
        let text = String::from_utf8_lossy(&listed.stdout).to_string();
        assert!(text.contains(&id) && text.contains(&second) && text.contains("Second"), "{text}");
    }));
    let _ = Command::new("kill").args(["-TERM", &child.id().to_string()]).status();
    let _ = (0..100).any(|_| {
        std::thread::sleep(Duration::from_millis(100));
        matches!(child.try_wait(), Ok(Some(_)))
    });
    let _ = child.kill();
    let _ = child.wait();
    let left: Vec<_> = std::fs::read_dir(&tripwire).unwrap().flatten().map(|e| e.file_name()).collect();
    let _ = std::fs::remove_dir_all(&dir);
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
    assert!(left.is_empty(), "a hosted project created something in the install home: {left:?}");
}
