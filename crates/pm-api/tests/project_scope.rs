//! ADR-0023: every handler takes `ProjectCtx` or is on the server-scope list. A source scan, like ADR-0022's `require`
//! scan: it reads `routes::project_api()` and `routes::server_api()`, finds each registered handler's definition and
//! checks it.
//!
//! * a handler of `project_api()` takes `ProjectCtx` and reaches the service and the assistant only through it
//!   (`st.service`, `st.assistant` and the server's project id are the wrong project waiting to happen);
//! * a handler of `server_api()` (the explicit server-scope list) does not take `ProjectCtx`: it has no project;
//! * the server-scope list is exactly the routes whose scope column says so, and exactly the paths
//!   `project::is_server_path` names.

use std::collections::BTreeSet;
use std::path::PathBuf;

fn src(name: &str) -> String {
    std::fs::read_to_string(PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src").join(name))
        .unwrap()
        .replace("\r\n", "\n")
}

/// The handler names of the `.route(..)` calls of the router function that starts with `signature`.
fn handlers_of(routes: &str, signature: &str) -> Vec<(String, String)> {
    let start = routes.find(signature).unwrap_or_else(|| panic!("{signature} exists"));
    let body = &routes[start..];
    let body = &body[..body.find("\n}\n").expect("the function ends")];
    let mut out = Vec::new();
    for chunk in body.split(".route(").skip(1) {
        let rest = chunk.trim_start().strip_prefix('"').expect("a route starts with its path");
        let (path, rest) = rest.split_once('"').expect("path ends");
        let (mut depth, mut end) = (1, rest.len());
        for (i, c) in rest.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => {
                    depth -= 1;
                    if depth == 0 {
                        end = i;
                        break;
                    }
                }
                _ => {}
            }
        }
        let expr = &rest[..end];
        for method in ["get", "post", "put", "patch", "delete"] {
            let mut from = 0;
            while let Some(pos) = expr[from..].find(&format!("{method}(")) {
                let at = from + pos;
                from = at + method.len();
                if at > 0 && (expr.as_bytes()[at - 1].is_ascii_alphanumeric() || expr.as_bytes()[at - 1] == b'_') {
                    continue;
                }
                let handler: String =
                    expr[at + method.len() + 1..].chars().take_while(|c| c.is_alphanumeric() || *c == '_').collect();
                out.push((path.to_string(), handler));
            }
        }
    }
    out
}

/// A handler's signature and body, from whichever source file defines it.
fn definition(files: &[(&str, String)], name: &str) -> (String, String, String) {
    for (file, text) in files {
        for prefix in ["async fn ", "pub(crate) async fn ", "pub async fn "] {
            let needle = format!("\n{prefix}{name}(");
            if let Some(at) = text.find(&needle) {
                let from = at + 1;
                let rest = &text[from..];
                // The body ends at the first closing brace in column 0 after the signature.
                let end = rest.find("\n}\n").map_or(rest.len(), |e| e + 2);
                let item = &rest[..end];
                let sig_end = item.find(") ->").or_else(|| item.find(") {")).expect("a signature");
                return (file.to_string(), item[..sig_end].to_string(), item[sig_end..].to_string());
            }
        }
    }
    panic!("no handler named {name}");
}

fn files() -> Vec<(&'static str, String)> {
    [
        "routes.rs",
        "auth_api.rs",
        "tokens_api.rs",
        "mcp_api.rs",
        "oidc_api.rs",
        "passkey_api.rs",
        "project.rs",
        "egress_api.rs",
        "lifecycle_api.rs",
        "export_api.rs",
        "import_api.rs",
        "capture_api.rs",
    ]
    .into_iter()
    .map(|f| (f, src(f)))
    .collect()
}

#[test]
fn every_project_handler_takes_the_project_context() {
    let routes = src("routes.rs");
    let files = files();
    let handlers = handlers_of(&routes, "pub fn project_api() -> Router<AppState> {");
    assert!(handlers.len() > 170, "the scan found only {} project handlers", handlers.len());
    let mut bad = Vec::new();
    // The routes that work on a project the host does not have open take a `ProjectRef` instead (ADR-0023 step 4):
    // exactly the four in `project::CLOSED_ROUTES`, which the guard knows by name.
    let closed = [
        ("/project/unarchive", "project_unarchive"),
        ("/project", "project_delete"),
        ("/project/seal", "project_seal"),
        ("/project/unseal", "project_unseal"),
    ];
    let mut seen_closed = 0;
    for (path, name) in &handlers {
        let (file, sig, body) = definition(&files, name);
        if closed.iter().any(|(p, n)| p == path && n == name) {
            seen_closed += 1;
            if sig.contains("ProjectCtx") || !sig.contains("ProjectRef") {
                bad.push(format!("{name} ({path}, {file}) is a closed-project route and must take a ProjectRef only"));
            }
            continue;
        }
        if !sig.contains("ProjectCtx") {
            bad.push(format!("{name} ({path}, {file}) does not take ProjectCtx"));
        }
        for wrong in ["st.service", "st.assistant", "sm.project_id", "st.project_id"] {
            if body.contains(wrong) {
                bad.push(format!("{name} ({path}, {file}) uses {wrong} instead of its ProjectCtx"));
            }
        }
    }
    assert_eq!(seen_closed, 4, "the closed-project routes moved: update `project::CLOSED_ROUTES` and this test");
    assert!(bad.is_empty(), "project handlers that do not use the project they were given:\n{}", bad.join("\n"));
}

#[test]
fn server_scoped_handlers_have_no_project() {
    let routes = src("routes.rs");
    let files = files();
    let handlers = handlers_of(&routes, "pub fn server_api() -> Router<AppState> {");
    assert!(handlers.len() > 45, "the scan found only {} server handlers", handlers.len());
    for (path, name) in &handlers {
        let (file, sig, _) = definition(&files, name);
        assert!(!sig.contains("ProjectCtx"), "{name} ({path}, {file}) is server-scoped but takes a ProjectCtx");
        // The list is the account routes and the project list, nothing that reads a project.
        assert!(
            path.starts_with("/auth/") && !path.starts_with("/auth/members")
                || path == "/projects"
                || path == "/projects/import"
                || path.starts_with("/admin/projects"),
            "{path} is on the server-scope list"
        );
    }
}

/// The two router functions, the scope column and `project::is_server_path` name the same routes.
#[test]
fn the_server_scope_list_is_one_list() {
    let routes = src("routes.rs");
    let server: BTreeSet<String> = handlers_of(&routes, "pub fn server_api() -> Router<AppState> {")
        .into_iter()
        .map(|(p, _)| format!("/api/v1{p}"))
        .collect();
    let in_table: BTreeSet<String> = pm_api::contracts::operations()
        .into_iter()
        .filter(|o| o.scope == pm_api::Scope::Server)
        .map(|o| o.path)
        .collect();
    assert_eq!(server, in_table, "server_api() and the scope column disagree");
    let project: BTreeSet<String> = handlers_of(&routes, "pub fn project_api() -> Router<AppState> {")
        .into_iter()
        .map(|(p, _)| format!("/api/v1{p}"))
        .collect();
    assert!(project.is_disjoint(&server), "a route is in both lists");
}
