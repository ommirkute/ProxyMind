//! `proxymind oast-host` (ADR-0024 step 1), with the real binary: the console administration (projects, tokens, the
//! enrollment string shown once, limits, status) and `run` serving the API and HTTP callbacks on loopback.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::Duration;

use pm_oast::ids::{IdKey, generate};
use pm_oastd::Enrollment;

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pm-oasth-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn host(d: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_proxymind"));
    c.args(["oast-host", "--dir", d.to_str().unwrap()]).args(args);
    c
}

struct Out {
    ok: bool,
    stdout: String,
    stderr: String,
}

fn run(c: &mut Command) -> Out {
    let o = c.output().unwrap();
    Out {
        ok: o.status.success(),
        stdout: String::from_utf8_lossy(&o.stdout).to_string(),
        stderr: String::from_utf8_lossy(&o.stderr).to_string(),
    }
}

#[test]
fn the_console_manages_projects_and_tokens_and_shows_secrets_once() {
    let d = dir("console");
    let add = run(&mut host(&d, &["project", "add", "acme", "--api-url", "http://127.0.0.1:9999"]));
    assert!(add.ok, "{}", add.stderr);
    // The secret is on stdout alone, one line; nothing of it on stderr.
    assert_eq!(add.stdout.trim().lines().count(), 1);
    let e = Enrollment::parse(&add.stdout).expect("an enrollment string");
    assert_eq!((e.project.as_str(), e.api_url.as_str()), ("acme", "http://127.0.0.1:9999"));
    assert!(e.token.starts_with("pm3_oast_") && e.token.len() == 9 + 64);
    assert!(!add.stderr.contains(&e.token) && !add.stderr.contains(&e.id_key));
    assert!(!run(&mut host(&d, &["project", "add", "acme"])).ok, "a second project of the name is refused");

    let list = run(&mut host(&d, &["project", "list"]));
    assert!(list.stdout.contains("acme") && list.stdout.contains("active"), "{}", list.stdout);
    assert!(!list.stdout.contains(&e.token), "a listing never shows a token");

    let second = run(&mut host(&d, &["token", "create", "acme", "--label", "ci", "--days", "30"]));
    assert!(second.ok, "{}", second.stderr);
    let e2 = Enrollment::parse(&second.stdout).unwrap();
    assert_ne!(e.token, e2.token);
    assert_eq!(e.id_key, e2.id_key, "the project's id key is the same for every token");
    assert!(!run(&mut host(&d, &["token", "create", "acme", "--label", "x", "--days", "400"])).ok, "a year at most");
    assert!(!run(&mut host(&d, &["token", "create", "nobody", "--label", "x"])).ok);

    let tokens = run(&mut host(&d, &["token", "list", "acme"]));
    assert_eq!(tokens.stdout.matches("active").count(), 2, "{}", tokens.stdout);
    assert!(!tokens.stdout.contains(&e.token) && !tokens.stdout.contains(&e2.token));
    assert!(run(&mut host(&d, &["token", "revoke", "2"])).ok);
    assert!(!run(&mut host(&d, &["token", "revoke", "2"])).ok, "already revoked");
    let tokens = run(&mut host(&d, &["token", "list", "acme"]));
    assert!(tokens.stdout.contains("revoked") && tokens.stdout.matches("active").count() == 1);

    assert!(run(&mut host(&d, &["project", "suspend", "acme"])).ok);
    assert!(run(&mut host(&d, &["project", "list"])).stdout.contains("suspended"));
    assert!(run(&mut host(&d, &["project", "resume", "acme"])).ok);

    assert!(run(&mut host(&d, &["limit", "set", "max_per_id", "7"])).ok);
    assert!(!run(&mut host(&d, &["limit", "set", "no_such_limit", "7"])).ok);
    assert!(!run(&mut host(&d, &["limit", "set", "max_per_id", "0"])).ok);

    let st = run(&mut host(&d, &["status", "--json"]));
    let v: serde_json::Value = serde_json::from_str(&st.stdout).unwrap();
    assert_eq!(v["projects"][0]["name"], "acme");
    assert_eq!(v["projects"][0]["tokens"], 1);
    assert!(!st.stdout.contains("pm3_oast_"));

    let rm = run(&mut host(&d, &["project", "remove", "acme"]));
    assert!(!rm.ok && rm.stderr.contains("--yes"), "removal needs --yes");
    assert!(run(&mut host(&d, &["project", "remove", "acme", "--yes"])).ok);
    assert!(!run(&mut host(&d, &["project", "list"])).stdout.contains("acme"));

    // The state directory and its files are private.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(d.clone()), 0o700);
        assert_eq!(mode(d.join("server.key")), 0o600);
        assert_eq!(mode(d.join("oast.db")), 0o600);
    }
    let _ = std::fs::remove_dir_all(&d);
}

/// Sends one request and returns (status, body).
fn http(addr: &str, req: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(20))).unwrap();
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    let status = out.split(' ').nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
    (status, out.split_once("\r\n\r\n").map(|x| x.1.to_string()).unwrap_or_default())
}

#[test]
fn run_serves_the_api_and_http_callbacks_and_refuses_a_public_api_bind() {
    let d = dir("run");
    let add = run(&mut host(&d, &["project", "add", "acme"]));
    let e = Enrollment::parse(&add.stdout).unwrap();

    let refused = run(&mut host(&d, &["run", "--api", "0.0.0.0:0"]));
    assert!(!refused.ok && refused.stderr.contains("loopback"), "{}", refused.stderr);

    let mut child = host(&d, &["run", "--api", "127.0.0.1:0", "--http", "127.0.0.1:0"])
        .stderr(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    let (tx, rx) = mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let (mut api, mut http_addr) = (None, None);
    while api.is_none() || http_addr.is_none() {
        let line = rx.recv_timeout(Duration::from_secs(60)).expect("the server announces its listeners");
        if let Some(a) = line.strip_prefix("oast-host: API on http://") {
            api = Some(a.to_string());
        }
        if let Some(a) = line.strip_prefix("oast-host: HTTP callbacks on ") {
            http_addr = Some(a.to_string());
        }
    }
    let (api, http_addr) = (api.unwrap(), http_addr.unwrap());

    let (st, body) = http(&api, "GET /healthz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    assert_eq!(st, 200);
    assert!(body.starts_with("ok "));
    let bearer = |path: &str| {
        format!("GET {path} HTTP/1.1\r\nHost: x\r\nAuthorization: Bearer {}\r\nConnection: close\r\n\r\n", e.token)
    };
    let (st, body) = http(&api, &bearer("/v1/info"));
    assert_eq!(st, 200, "{body}");
    assert!(body.contains("\"project\":\"acme\""));

    // An enrolled client derives an id offline; the callback is stored and long-polled.
    let key = IdKey::from_bytes(&e.id_key_bytes().unwrap());
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
    let id = generate(&key, e.kid, now).unwrap();
    let (st, body) = http(&http_addr, &format!("GET /{id}/blind HTTP/1.1\r\nHost: t\r\nConnection: close\r\n\r\n"));
    assert_eq!((st, body.as_str()), (200, "ok"));
    let (st, body) = http(&api, &bearer("/v1/interactions?since=0&wait=15"));
    assert_eq!(st, 200, "{body}");
    assert!(body.contains(&format!("\"id\":\"{id}\"")) && body.contains("\"seq\":1"), "{body}");
    // The console, in another process, suspends the project; the running server notices.
    assert!(run(&mut host(&d, &["project", "suspend", "acme"])).ok);
    let (_, body) = http(&api, &bearer("/v1/info"));
    assert!(body.contains("\"suspended\":true"), "{body}");

    child.kill().unwrap();
    let _ = child.wait();
    let _ = std::fs::remove_dir_all(&d);
}
