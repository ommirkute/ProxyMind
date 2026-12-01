//! Keeps `pm-oastd` what ADR-0024 says it is: free of `pm-service`, `pm-store` and project files, of `unsafe`, of an
//! outbound connection in non-test code (a callback server never connects out: no relay, no bounce, no fetch), and of
//! log lines that could carry a token, a key or callback content. Test code is not scanned.

use std::path::Path;

fn sources() -> Vec<(String, String)> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|e| e == "rs") {
            let text = std::fs::read_to_string(&path).unwrap();
            // Everything before the unit tests; `#[cfg(test)]` modules sit at the end of each file.
            let code = text.split("#[cfg(test)]").next().unwrap().to_string();
            out.push((path.file_name().unwrap().to_string_lossy().to_string(), code));
        }
    }
    assert!(out.len() >= 8, "the scan found the sources");
    out
}

#[test]
fn it_imports_nothing_it_must_not() {
    for (name, code) in sources() {
        for banned in ["pm_service", "pm_store", "pm_api", "pm_policy", "pm_proxy", "pm_http", "pm_accounts"] {
            assert!(!code.contains(banned), "{name} uses {banned}");
        }
    }
    let manifest = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    let deps = manifest.split("[dev-dependencies]").next().unwrap();
    for banned in ["pm-service", "pm-store", "pm-api", "pm-policy", "pm-proxy", "pm-accounts"] {
        assert!(!deps.contains(banned), "Cargo.toml depends on {banned}");
    }
    for allowed in ["pm-core", "pm-oast"] {
        assert!(deps.contains(allowed));
    }
}

#[test]
fn it_never_connects_out_and_has_no_unsafe() {
    for (name, code) in sources() {
        for banned in [
            "TcpStream::connect",
            "UdpSocket::connect",
            "TcpSocket",
            ".connect(",
            "lettre",
            "ToSocketAddrs",
            "lookup_host",
            "unsafe",
            "Command::new",
            "std::process",
        ] {
            assert!(!code.contains(banned), "{name} contains {banned}");
        }
    }
}

#[test]
fn log_lines_carry_no_secrets_or_callback_content() {
    for (name, code) in sources() {
        for (n, line) in code.lines().enumerate() {
            if line.contains("tracing::")
                || line.contains("println!")
                || line.contains("eprintln!")
                || line.contains("dbg!")
            {
                let l = line.to_ascii_lowercase();
                for word in ["token", "secret", "key", "raw", "enrollment", "authorization", "body"] {
                    assert!(!l.contains(word), "{name}:{}: a log line mentions {word}: {line}", n + 1);
                }
            }
        }
    }
}

#[test]
fn the_api_never_shares_a_listener_with_callbacks() {
    // The API is served only by `api::serve_api`, which the server binds to `Config::api`; the callback listeners
    // never import the API module, and the API module never touches the callback entry point.
    for (name, code) in sources() {
        match name.as_str() {
            "listeners.rs" => assert!(!code.contains("crate::api"), "listeners must not know the API"),
            "api.rs" => assert!(!code.contains(".callback("), "the API must not record callbacks"),
            _ => {}
        }
    }
}
