#![no_main]
//! Import of a project file by rebuild (ADR-0023 step 6, F-24): a hostile file must be refused or rebuilt, never panic,
//! never write the source, never leave a file behind when it is refused, and what is rebuilt is a project file that
//! passes SQLite's own check with every reference intact.
//!
//! Two kinds of input. The raw bytes themselves (almost all stop at the header check, which is the point). And, when the
//! first byte is odd, a valid project file with the remaining bytes read as patches `(offset, value)`: single bytes
//! changed anywhere in a real file, which reaches the schema comparison, the typed reader, the blob checks and, since
//! the template holds comments with revisions and assignments (ADR-0025), the comment and assignment checks: a rebuilt
//! file never has an account as an author, a mention, an assignee, a state but `open`, an assignment of a finding or
//! Organizer item it does not have, or a revision chain with a gap.
use libfuzzer_sys::fuzz_target;
use pm_store::{
    AssignmentRow, CommentChange, CommentInsert, NewComment, NewExchange, RebuildLimits, RebuildOptions, SettingVerdict, SourceAudit,
    Store, rebuild_project,
};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("pm-fuzz-import-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&d);
    d
}

/// A valid project file with traffic, settings, comments with revisions and an audit record, made once.
fn template() -> &'static Vec<u8> {
    static T: OnceLock<Vec<u8>> = OnceLock::new();
    T.get_or_init(|| {
        let live = dir().join("template-live.pmproj");
        let plain = dir().join("template.pmproj");
        let _ = std::fs::remove_file(&live);
        let _ = std::fs::remove_file(&plain);
        {
            let mut s = Store::open(&live).expect("a store");
            for i in 0..3 {
                let ex = NewExchange {
                    ts_ms: i,
                    source: "proxy".into(),
                    actor_id: "human:fuzz".into(),
                    scheme: "https".into(),
                    host: "fuzz.example".into(),
                    port: 443,
                    method: "GET".into(),
                    path: format!("/{i}"),
                    status: Some(200),
                    request: b"GET / HTTP/1.1\r\nHost: fuzz.example\r\n\r\n".to_vec(),
                    response: Some(vec![i as u8; 2000]),
                    ..Default::default()
                };
                s.insert_exchange(&ex).expect("an exchange");
            }
            for n in 0..3 {
                let c = NewComment {
                    target_kind: "exchange".into(),
                    target_id: 1,
                    author_user: Some("u_fuzz".into()),
                    author_name: "fuzz".into(),
                    author_kind: "human".into(),
                    author_role: "tester".into(),
                    audience: if n == 0 { "working" } else { "all" }.into(),
                    body: format!("comment {n}"),
                    mentions: "[\"u_other\"]".into(),
                    ts_ms: n,
                    ..Default::default()
                };
                if let CommentInsert::Added(id) = s.insert_comment(&c, 200, 20_000).expect("a comment") {
                    let change = CommentChange {
                        body: format!("edited {n}"),
                        audience: "all".into(),
                        mentions: "[]".into(),
                        actor: "fuzz".into(),
                        ts_ms: n + 10,
                    };
                    s.change_comment(id, &change).expect("an edit");
                }
            }
            // An Organizer item held by someone, and an assignment of an item the file does not have.
            let item = s
                .insert_row(
                    "organizer",
                    &serde_json::json!({
                        "exchange_id": 1, "status": "new", "note": "", "actor": "human:fuzz", "created_ms": 1, "updated_ms": 1
                    })
                    .as_object()
                    .cloned()
                    .expect("a row"),
                )
                .expect("an Organizer item");
            for target in [item, item + 100] {
                let held = AssignmentRow {
                    target_kind: "organizer".into(),
                    target_id: target,
                    assignee_user: Some("u_fuzz".into()),
                    assignee_name: "fuzz".into(),
                    state: "review".into(),
                    assigned_by: "fuzz".into(),
                    assigned_ms: 5,
                    updated_ms: 6,
                };
                s.put_assignment(&held).expect("an assignment");
            }
            s.set_setting("project_id", "aaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
            s.set_setting("roe", "version: 1\nscope:\n  include: [\"https://fuzz.example/\"]\n").unwrap();
            s.set_setting("proxy_listeners", "[]").unwrap();
            s.checkpoint_truncate().unwrap();
        }
        pm_store::snapshot(&live, &plain).expect("a snapshot");
        let bytes = std::fs::read(&plain).expect("the snapshot");
        let _ = std::fs::remove_file(&live);
        let _ = std::fs::remove_file(&plain);
        bytes
    })
}

fn rule(key: &str, _value: &str) -> SettingVerdict {
    if key == "roe" || key.starts_with("ui:") { SettingVerdict::Keep } else { SettingVerdict::Drop("fuzz") }
}

fn accept(_: &SourceAudit) -> Result<(), String> {
    Ok(())
}

fuzz_target!(|data: &[u8]| {
    let bytes: Vec<u8> = match data.split_first() {
        Some((first, rest)) if first & 1 == 1 => {
            let mut b = template().clone();
            for patch in rest.chunks_exact(3).take(64) {
                let at = (usize::from(patch[0]) << 8 | usize::from(patch[1])) % b.len();
                b[at] = patch[2];
            }
            b
        }
        _ => data.to_vec(),
    };
    let d = dir();
    let src = d.join("src.pmproj");
    let dest = d.join("out.pmproj");
    let _ = std::fs::remove_file(&dest);
    std::fs::write(&src, &bytes).expect("write the input");
    let opts = RebuildOptions {
        limits: RebuildLimits {
            max_file_bytes: 1 << 20,
            max_blob_raw: 1 << 20,
            max_total_raw: 8 << 20,
            max_dest_bytes: None,
            ..Default::default()
        },
        new_project_id: "bbbbbbbbbbbbbbbbbbbbbbbb",
        imported_by: "human:fuzz",
        source_sha256: "00",
        now_ms: 1,
        setting: &rule,
        audit: &accept,
    };
    let made = rebuild_project(&src, &dest, &opts);
    assert_eq!(std::fs::read(&src).expect("the source"), bytes, "the source is never written");
    match made {
        Ok(_) => check_rebuilt(&dest),
        Err(_) => {
            assert!(!dest.exists(), "a refused import leaves no file");
            assert!(!Path::new(&format!("{}-wal", dest.display())).exists());
        }
    }
    let _ = std::fs::remove_file(&dest);
    for suffix in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", dest.display()));
    }
});

/// What was rebuilt is a project file: it opens, passes the integrity check and no row refers to a missing one.
fn check_rebuilt(dest: &Path) {
    let conn = rusqlite::Connection::open(dest).expect("the rebuilt file opens");
    let verdict: String = conn.pragma_query_value(None, "integrity_check", |r| r.get(0)).expect("a verdict");
    assert_eq!(verdict, "ok");
    let bad: i64 = conn.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0)).unwrap();
    assert_eq!(bad, 0, "dangling references in a rebuilt file");
    let id: String =
        conn.query_row("SELECT value FROM settings WHERE key = 'project_id'", [], |r| r.get(0)).expect("a project id");
    assert_eq!(id, "bbbbbbbbbbbbbbbbbbbbbbbb");
    // Authors of a file are never trusted: no account, no mention, every name marked as imported, and the revisions of
    // each comment run 1..n and end at the comment's own number.
    let n = |sql: &str| -> i64 { conn.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(n("SELECT count(*) FROM comments WHERE author_user IS NOT NULL OR mentions <> '[]'"), 0);
    assert_eq!(n("SELECT count(*) FROM comments WHERE author_name NOT LIKE '% (imported)'"), 0);
    assert_eq!(
        n("SELECT count(*) FROM (SELECT r.comment_id FROM comment_revisions r JOIN comments c ON c.id = r.comment_id
           GROUP BY r.comment_id HAVING min(r.revision) <> 1 OR max(r.revision) <> count(*) OR max(r.revision) <> c.revision)"),
        0,
        "a revision chain with a gap in a rebuilt file"
    );
    // The people of a file hold nothing here, and nothing is assigned that the file does not have.
    assert_eq!(n("SELECT count(*) FROM assignments WHERE assignee_user IS NOT NULL OR state <> 'open'"), 0);
    assert_eq!(
        n("SELECT count(*) FROM assignments WHERE (target_kind = 'organizer' AND target_id NOT IN (SELECT id FROM organizer))
              OR (target_kind = 'finding' AND target_id NOT IN (SELECT id FROM findings))"),
        0,
        "an assignment of a missing item in a rebuilt file"
    );
}
