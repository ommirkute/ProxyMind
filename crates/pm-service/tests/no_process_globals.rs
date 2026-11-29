//! ADR-0023 step 0: per-project state belongs to the `Service` and goes when it is dropped. A process-global
//! `static`, a `Box::leak` or a `mem::forget` in `pm-service` or `pm-api` is a place where a closed project could
//! leave something behind, so each one needs a reviewed entry here with the reason it is safe.

use std::path::{Path, PathBuf};

/// `(file under crates/, the static's name, why it may stay)`.
const ALLOWED: &[(&str, &str, &str)] = &[
    ("pm-service/src/login_record.rs", "RE", "a compiled regular expression: immutable, project-independent"),
    ("pm-service/src/workflow.rs", "RE", "compiled regular expressions: immutable, project-independent"),
    ("pm-service/src/session.rs", "RE", "a compiled regular expression: immutable, project-independent"),
    (
        "pm-service/src/approvals.rs",
        "COUNTER",
        "a counter that only makes approval ids differ within a process: no project data",
    ),
    ("pm-api/src/lib.rs", "LAST", "the last timestamp handed out, to keep them increasing: no project data"),
    (
        "pm-service/src/access.rs",
        "REQUEST",
        "a task-local: the request's principal lives for the request's task and is dropped with it",
    ),
    (
        "pm-service/src/trust.rs",
        "MEMORY",
        "trust records for a process with no home folder (tests, library use): one small record per project id, \
         so a reopened project stays trusted. Server mode keeps trust in the account database (ADR-0023 step 3), \
         and every real process has a home",
    ),
];

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            sources(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

/// The name of a static declared on this line, if it is one.
fn static_name(line: &str) -> Option<&str> {
    let t = line.trim_start();
    let t = t.strip_prefix("pub ").or_else(|| t.strip_prefix("pub(crate) ")).unwrap_or(t);
    let rest = t.strip_prefix("static ")?;
    let rest = rest.strip_prefix("mut ").unwrap_or(rest);
    rest.split([':', ' ']).next().filter(|n| !n.is_empty())
}

#[test]
fn no_unreviewed_process_global_in_the_service_or_the_api() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap().to_path_buf();
    let mut files = Vec::new();
    for c in ["pm-service", "pm-api"] {
        sources(&crates.join(c).join("src"), &mut files);
    }
    let mut found: Vec<(String, String)> = Vec::new();
    let mut bad: Vec<String> = Vec::new();
    for f in &files {
        let rel = f.strip_prefix(&crates).unwrap().to_string_lossy().replace('\\', "/");
        for (n, line) in std::fs::read_to_string(f).unwrap().lines().enumerate() {
            let code = line.split("//").next().unwrap_or("");
            if code.contains("Box::leak") || code.contains("mem::forget") || code.contains("lazy_static!") {
                bad.push(format!("{rel}:{}: {}", n + 1, line.trim()));
            }
            if let Some(name) = static_name(code) {
                found.push((rel.clone(), name.to_string()));
            }
        }
    }
    assert!(bad.is_empty(), "leaks keep a closed project's memory for the life of the process:\n{}", bad.join("\n"));
    for (file, name) in &found {
        assert!(
            ALLOWED.iter().any(|(f, n, _)| f == file && n == name),
            "{file}: `static {name}` is process-global state; own it from the Service, or add it to ALLOWED with the \
             reason it is safe when a project closes"
        );
    }
    for (f, n, _) in ALLOWED {
        assert!(found.iter().any(|(file, name)| file == f && name == n), "ALLOWED lists `{f}` `{n}`, which is gone");
    }
}
