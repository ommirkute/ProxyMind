//! ADR-0025 step 5 (security review of 3.4, F-38): the text of a comment reaches no log line and no event.
//!
//! A source scan, like the ones in `comments.rs` (audit detail, `CommentChanged`) but over every place a comment, an
//! assignment or a presence view passes through: the store modules, the service modules, the API and the MCP server. It
//! fails the day somebody adds a log line, a debug print or an event field that could carry what a person typed.

use std::path::{Path, PathBuf};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd {
        let path = e.unwrap().path();
        if path.is_dir() {
            rust_files(&path, out);
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
}

/// The non-comment lines of a file, up to its test module, with their numbers.
fn code_lines(path: &Path) -> Vec<(usize, String)> {
    let text = std::fs::read_to_string(path).unwrap();
    let end = text.find("#[cfg(test)]").unwrap_or(text.len());
    text[..end]
        .lines()
        .enumerate()
        .filter(|(_, l)| !l.trim_start().starts_with("//"))
        .map(|(n, l)| (n + 1, l.to_string()))
        .collect()
}

#[test]
fn the_modules_of_shared_work_write_no_log_line_and_no_debug_print() {
    for file in [
        "pm-store/src/comments.rs",
        "pm-store/src/assignments.rs",
        "pm-service/src/comments.rs",
        "pm-service/src/presence.rs",
    ] {
        for (n, l) in code_lines(&root().join(file)) {
            for banned in ["tracing::", "println!", "eprintln!", "dbg!", "log::"] {
                assert!(!l.contains(banned), "{file}:{n} writes a log line: {l}");
            }
        }
    }
    // assignments.rs has two warnings, about a failed release and a failed audit write: their arguments are the error
    // only, never an assignment's handle or note.
    let mut seen = 0;
    for (n, l) in code_lines(&root().join("pm-service/src/assignments.rs")) {
        if l.contains("tracing::") {
            seen += 1;
            assert!(l.contains("{e}\")"), "assignments.rs:{n} logs more than the error: {l}");
        }
        assert!(!l.contains("println!") && !l.contains("dbg!"), "assignments.rs:{n}: {l}");
    }
    assert_eq!(seen, 2, "a new log line in assignments.rs: check that it names no handle, state or text");
}

#[test]
fn no_log_line_of_the_api_or_the_mcp_server_names_a_comment_a_body_or_a_request() {
    let mut files = Vec::new();
    for krate in ["pm-api", "pm-mcp"] {
        rust_files(&root().join(krate).join("src"), &mut files);
    }
    assert!(files.len() > 10, "the scan found no sources");
    for f in files {
        let lines = code_lines(&f);
        for (i, (n, l)) in lines.iter().enumerate() {
            if !(l.contains("tracing::") || l.contains("println!") || l.contains("dbg!")) {
                continue;
            }
            // The whole statement: a log call may span lines, up to the line that closes it.
            let mut stmt = String::new();
            for (_, s) in &lines[i..] {
                stmt.push_str(s);
                stmt.push(' ');
                if s.contains(");") {
                    break;
                }
            }
            for word in ["comment", "body", "text", "req.", "request", "preview", "audience", "mention"] {
                assert!(
                    !stmt.to_ascii_lowercase().contains(word),
                    "{}:{n} a log line near `{word}`: {stmt}",
                    f.display()
                );
            }
        }
    }
}

#[test]
fn the_events_of_shared_work_have_no_field_that_could_hold_what_a_person_typed() {
    let events = std::fs::read_to_string(root().join("pm-service/src/events.rs")).unwrap();
    for variant in ["CommentChanged {", "AssignmentChanged {", "PresenceChanged {"] {
        let body =
            events.split(variant).nth(1).unwrap_or_else(|| panic!("{variant} not found")).split('}').next().unwrap();
        let fields: Vec<&str> =
            body.lines().filter(|l| l.contains(": ")).map(|l| l.trim().split(':').next().unwrap()).collect();
        assert!(!fields.is_empty(), "{variant} has no fields?");
        for name in fields {
            assert!(
                !matches!(
                    name,
                    "body"
                        | "text"
                        | "title"
                        | "description"
                        | "note"
                        | "message"
                        | "preview"
                        | "url"
                        | "path"
                        | "query"
                        | "host"
                ),
                "{variant} has a field named {name}"
            );
        }
    }
}
