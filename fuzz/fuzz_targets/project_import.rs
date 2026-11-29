#![no_main]
//! Import of a project file by rebuild (ADR-0023 step 6, F-24): a hostile file must be refused or rebuilt, never panic,
//! never write the source, never leave a file behind when it is refused, and what is rebuilt is a project file that
//! passes SQLite's own check with every reference intact.
//!
//! Two kinds of input. The raw bytes themselves (almost all stop at the header check, which is the point). And, when the
//! first byte is odd, a valid project file with the remaining bytes read as patches `(offset, value)`: single bytes
//! changed anywhere in a real file, which reaches the schema comparison, the typed reader and the blob checks.
use libfuzzer_sys::fuzz_target;
use pm_store::{NewExchange, RebuildLimits, RebuildOptions, SettingVerdict, SourceAudit, Store, rebuild_project};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

fn dir() -> PathBuf {
    let d = std::env::temp_dir().join(format!("pm-fuzz-import-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&d);
    d
}

/// A valid project file with traffic, settings, an identity and an audit record, made once.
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
        limits: RebuildLimits { max_file_bytes: 1 << 20, max_blob_raw: 1 << 20, max_total_raw: 8 << 20, max_dest_bytes: None },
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
}
