//! ADR-0023 step 3: **no path inside `pm-service` is built from the install's home folder in hosted mode.**
//!
//! `pm-service` never works out a home folder itself: everything it keeps outside the project file (integration secrets
//! and their trust, model keys, the evidence signing key, the checkpoint key when the server gives none, update
//! settings, skills) is under the folder it was handed (`attach_plugin_home`; the project's own `home/` on a server),
//! and trust under a server is a table behind `TrustBackend`. This scan keeps it that way: no source file of the crate
//! reads the environment for a home folder or asks the platform for one, and every use of the handed-over folder goes
//! through the two places that hold it (`plugin_home` and the trust gate's `home`).

use std::path::PathBuf;

fn sources() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap().flatten() {
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "rs") {
            out.push((
                path.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&path).unwrap().replace("\r\n", "\n"),
            ));
        }
    }
    assert!(out.len() > 60, "the scan found only {} source files", out.len());
    out
}

/// The production part of a file: everything before its `#[cfg(test)]` module.
fn production(text: &str) -> &str {
    text.split("\n#[cfg(test)]").next().unwrap_or(text)
}

#[test]
fn the_service_never_asks_the_platform_for_a_home_folder() {
    let forbidden = [
        "\"HOME\"",
        "\"USERPROFILE\"",
        "\"APPDATA\"",
        "\"XDG_",
        "\"LOCALAPPDATA\"",
        "dirs::",
        "home_dir(",
        "\".proxymind\"",
        "env::var_os(",
    ];
    let mut bad = Vec::new();
    for (name, text) in sources() {
        let code = production(&text);
        for line in code.lines().filter(|l| !l.trim_start().starts_with("//")) {
            for f in forbidden {
                if line.contains(f) {
                    bad.push(format!("{name}: {}", line.trim()));
                }
            }
        }
    }
    assert!(bad.is_empty(), "pm-service builds a path from the platform's home:\n{}", bad.join("\n"));
}

/// The folder handed over is read from exactly two places, so a hosted `Service` has one home: its project's.
#[test]
fn the_handed_over_home_is_read_from_two_places_only() {
    let allowed = ["plugin_home", "trust.home()", "inner.home"];
    let mut users = Vec::new();
    for (name, text) in sources() {
        let code = production(&text);
        for (i, line) in code.lines().enumerate() {
            let t = line.trim_start();
            if t.starts_with("//") {
                continue;
            }
            if line.contains(".join(") && (line.contains("home") || line.contains("Home")) {
                let ok =
                    allowed.iter().any(|a| line.contains(a)) || line.contains("home.join(") || line.contains("h.join(");
                if !ok {
                    users.push(format!("{name}:{}: {}", i + 1, t));
                }
            }
        }
    }
    assert!(users.is_empty(), "a path under a home that is not the handed-over one:\n{}", users.join("\n"));
}
