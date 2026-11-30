//! `proxymind capture set | push | status | off | clear` (ADR-0023 step 7), with the real binary against a real
//! `proxymind serve --accounts`: a tester's local project goes to a server project with a capture token, the config file
//! is private and the token is in no output, and the refusals say what to do.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pm-capture-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// The binary with `--home` at `<dir>/home`, and `HOME` away from the real one.
fn bin(d: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_proxymind"));
    c.env("HOME", d).env("USERPROFILE", d).env_remove("PROXYMIND_HOME").env_remove("PROXYMIND_PROJECT");
    c.args(["--home", d.join("home").to_str().unwrap()]).args(args);
    c
}

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run(mut c: Command) -> Out {
    let o = c.output().unwrap();
    Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).to_string(),
        stderr: String::from_utf8_lossy(&o.stderr).to_string(),
    }
}

fn ok(c: Command) -> String {
    let o = run(c);
    assert!(o.ok, "{}{}", o.stdout, o.stderr);
    o.stdout
}

struct Server(Child);

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn listening(port: u16) -> bool {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", port)) else { return false };
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let _ = s.write_all(
        format!("GET /api/v1/auth/state HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes(),
    );
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out.starts_with("HTTP/1.1")
}

fn exchange(i: usize) -> pm_store::NewExchange {
    pm_store::NewExchange {
        ts_ms: 1_000 + i as i64,
        source: "proxy".into(),
        actor_id: "human:local".into(),
        scheme: "https".into(),
        host: "app.example.test".into(),
        port: 443,
        method: "GET".into(),
        path: format!("/cli/{i}"),
        status: Some(200),
        request: format!("GET /cli/{i} HTTP/1.1\r\nHost: app.example.test\r\n\r\n").into_bytes(),
        response: Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()),
        ..Default::default()
    }
}

#[test]
fn a_tester_sets_up_pushes_and_checks_against_a_running_server() {
    let d = dir("flow");
    let sh = d.join("server");
    std::fs::create_dir_all(&sh).unwrap();
    // The server home: one account, the owner of the project made at the console.
    {
        let key = pm_accounts::ServerKey::load_or_create(&sh.join("server.key")).unwrap();
        let acc = pm_accounts::Accounts::open_with(
            &sh.join("server.db"),
            key,
            pm_accounts::Config::insecure_for_tests(),
            std::sync::Arc::new(pm_accounts::SystemClock),
        )
        .unwrap();
        let t = acc.create_setup_token().unwrap();
        acc.bootstrap_owner(t.token.expose(), "owner", "Owner", "correct horse battery staple", &Default::default())
            .unwrap();
    }
    let roe = d.join("server-roe.yaml");
    std::fs::write(&roe, "version: 1\nscope:\n  include: [\"https://app.example.test:*/\"]\n").unwrap();
    let said = ok(bin(
        &d,
        &[
            "server",
            "project",
            "create",
            "--name",
            "Acme",
            "--owner",
            "owner",
            "--roe",
            roe.to_str().unwrap(),
            "--server-home",
            sh.to_str().unwrap(),
        ],
    ));
    let project = said.split_whitespace().nth(2).unwrap().to_string();
    assert_eq!(project.len(), 24, "{said}");
    let token_of = |kind: &str, name: &str| {
        ok(bin(
            &d,
            &[
                "token",
                "create",
                "--kind",
                kind,
                "--name",
                name,
                "--server-home",
                sh.to_str().unwrap(),
                "--user",
                "owner",
                "--project-id",
                &project,
            ],
        ))
        .trim()
        .to_string()
    };
    let capture = token_of("capture", "laptop");
    let agent = token_of("agent", "claude");
    assert!(capture.starts_with("pm3_capture_"), "{capture}");

    // The server.
    let port = free_port();
    let mut cmd = bin(
        &d,
        &["serve", "--accounts", "--server-home", sh.to_str().unwrap(), "--listen", &format!("127.0.0.1:{port}")],
    );
    let mut child = cmd.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn().unwrap();
    let (out, err) = (child.stdout.take().unwrap(), child.stderr.take().unwrap());
    std::thread::spawn(move || for _ in BufReader::new(out).lines().map_while(Result::ok) {});
    std::thread::spawn(move || for _ in BufReader::new(err).lines().map_while(Result::ok) {});
    let _server = Server(child);
    for _ in 0..300 {
        if listening(port) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    assert!(listening(port), "the server did not start");

    // The tester's machine: a local project with five recorded exchanges.
    let local = d.join("local.pmproj");
    let local_roe = d.join("local-roe.yaml");
    std::fs::write(&local_roe, "version: 1\nscope:\n  include: [\"https://app.example.test:*/\"]\n").unwrap();
    ok(bin(&d, &["-p", local.to_str().unwrap(), "roe", "use", local_roe.to_str().unwrap()]));
    {
        let mut s = pm_store::Store::open(&local).unwrap();
        for i in 1..=5 {
            s.insert_exchange(&exchange(i)).unwrap();
        }
    }
    let url = format!("http://127.0.0.1:{port}");
    let cap = |args: &[&str]| {
        let mut c = bin(&d, &["-p", local.to_str().unwrap(), "capture"]);
        c.args(args);
        c
    };

    // Nothing is set up yet.
    let s = ok(cap(&["status", "--local"]));
    assert!(s.contains("Not set up") && s.contains("proxymind capture set"), "{s}");
    // Refusals say what to do: no project, not a capture token, a token the server does not know, a wrong project, plain
    // HTTP beyond loopback.
    let set = |extra: &[&str], token: &str| {
        let mut c = bin(&d, &["capture", "set", "--token-env", "PM_CAPTURE_TOKEN"]);
        c.args(extra).env("PM_CAPTURE_TOKEN", token);
        run(c)
    };
    let o = set(&["--server", &url], &capture);
    assert!(!o.ok && o.stderr.contains("--project ID"), "{}", o.stderr);
    let o = set(&["--server", &url, "--project", &project], &agent);
    assert!(!o.ok && o.stderr.contains("not a capture token"), "{}", o.stderr);
    let o = set(&["--server", &url, "--project", &project], &format!("pm3_capture_{}", "00".repeat(32)));
    assert!(!o.ok && o.stderr.contains("refused the token"), "{}", o.stderr);
    let o = set(&["--server", &url, "--project", &"0".repeat(24)], &capture);
    assert!(!o.ok && o.stderr.contains("no such project"), "{}", o.stderr);
    let o = set(&["--server", "http://example.com:7777", "--project", &project], &capture);
    assert!(!o.ok && o.stderr.contains("loopback"), "{}", o.stderr);
    assert!(!d.join("home").join("capture.json").exists(), "a refused set saves nothing");

    // Set it up: the server is asked, the file is private.
    let o = set(&["--server", &url, "--project", &project], &capture);
    assert!(o.ok, "{}{}", o.stdout, o.stderr);
    assert!(o.stdout.contains("accepts the token") && o.stdout.contains("Only traffic in scope"), "{}", o.stdout);
    let file = d.join("home").join("capture.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(std::fs::metadata(&file).unwrap().permissions().mode() & 0o077, 0, "the token file is private");
    }
    assert!(std::fs::read_to_string(&file).unwrap().contains(&capture));
    for text in [&o.stdout, &o.stderr] {
        assert!(!text.contains(&capture), "the token is in no output");
    }

    // Status before and after pushing; the token is never printed.
    let s = ok(cap(&["status", "--local"]));
    assert!(s.contains("Waiting: 5 exchange(s)") && s.contains("in scope only"), "{s}");
    let j: serde_json::Value = serde_json::from_str(&ok(cap(&["status", "--local", "--json"]))).unwrap();
    assert_eq!((j["configured"].as_bool(), j["queue"]["exchanges"].as_u64()), (Some(true), Some(5)));
    assert!(!j.to_string().contains(&capture));
    let pushed = ok(cap(&["push"]));
    assert!(pushed.contains("5 stored") && pushed.contains("0 refused"), "{pushed}");
    assert!(!pushed.contains(&capture));
    let s = ok(cap(&["status"]));
    assert!(s.contains("Waiting: 0 exchange(s)") && s.contains("The server has handled up to: exchange 5"), "{s}");
    // The server's project holds them, byte for byte what was recorded.
    let served = sh.join("projects").join(&project).join("project.pmproj");
    let read = pm_store::Store::open_read_only(&served).unwrap();
    assert_eq!(read.count_exchanges().unwrap(), 5);
    let rows = read.list_exchanges(10, None).unwrap();
    assert!(rows.iter().all(|r| r.source == "capture" && r.actor_id == "capture:laptop"), "{rows:?}");
    let first = read.get_exchange(rows.iter().map(|r| r.id).min().unwrap()).unwrap().unwrap();
    assert_eq!(first.request, exchange(1).request);
    drop(read);

    // New rows go the next time, only those.
    {
        let mut s = pm_store::Store::open(&local).unwrap();
        for i in 6..=7 {
            s.insert_exchange(&exchange(i)).unwrap();
        }
    }
    let pushed = ok(cap(&["push"]));
    assert!(pushed.contains("2 stored") && pushed.contains("0 already there"), "{pushed}");
    assert_eq!(pm_store::Store::open_read_only(&served).unwrap().count_exchanges().unwrap(), 7);
    // Switched off, it refuses to push; switched on again it works; cleared, it is not set up.
    ok(cap(&["off"]));
    let o = run(cap(&["push"]));
    assert!(!o.ok && o.stderr.contains("switched off"), "{}", o.stderr);
    ok(cap(&["off", "--on"]));
    assert!(ok(cap(&["push"])).contains("0 request(s)"));
    ok(cap(&["clear"]));
    assert!(!file.exists());
    let o = run(cap(&["push"]));
    assert!(!o.ok && o.stderr.contains("capture set"), "{}", o.stderr);
}
