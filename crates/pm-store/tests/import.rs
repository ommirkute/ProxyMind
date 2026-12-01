//! The rebuild of a project file from elsewhere (ADR-0023 step 6, F-24): a corpus of hostile files, each rejected or
//! rebuilt inert, and the recorded bytes of a good one preserved exactly.

use std::cell::RefCell;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

use pm_store::{
    AuditRecord, ImportError, NewExchange, RebuildLimits, RebuildOptions, RebuildReport, SettingVerdict, SourceAudit,
    Store, rebuild_project,
};
use rusqlite::Connection;

static N: AtomicU32 = AtomicU32::new(0);

struct Dir(PathBuf);

impl Dir {
    fn new() -> Self {
        let p =
            std::env::temp_dir().join(format!("pm-import-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        std::fs::create_dir_all(&p).unwrap();
        Dir(p)
    }
    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const REQ: &[u8] = b"GET /a HTTP/1.1\r\nHost: t.test\r\nX-Bin: \xff\xfe\x00\x80\r\n\r\n";
const RESP: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n\xc3\x28\x00\xa0\xa1";

fn exchange(host: &str, req: &[u8], resp: Option<&[u8]>) -> NewExchange {
    NewExchange {
        ts_ms: 1000,
        source: "proxy".into(),
        actor_id: "human:alice".into(),
        scheme: "https".into(),
        host: host.into(),
        port: 443,
        method: "GET".into(),
        path: "/a".into(),
        status: Some(200),
        request: req.to_vec(),
        response: resp.map(<[u8]>::to_vec),
        ..Default::default()
    }
}

/// A good project file (one file, no journal) with traffic, settings and a few rows that would act.
fn good(dir: &Dir) -> PathBuf {
    let live = dir.file("live.pmproj");
    if !live.exists() {
        {
            let mut s = Store::open(&live).unwrap();
            s.insert_exchange(&exchange("t.test", REQ, Some(RESP))).unwrap();
            s.insert_exchange(&exchange("u.test", b"POST /x HTTP/1.1\r\n\r\n", None)).unwrap();
            s.set_setting("project_id", "aaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
            s.set_setting("roe", "engagement: {}").unwrap();
            s.set_setting("proxy_listeners", r#"[{"addr":"0.0.0.0:8080"}]"#).unwrap();
            s.set_setting("unknown_setting", "x").unwrap();
            s.checkpoint_truncate().unwrap();
        }
        let c = Connection::open(&live).unwrap();
        c.execute_batch(
            "INSERT INTO identities (name, role, data, created_by, status, updated_ms) VALUES ('alice','user','{}','human:root','ok',1);
             INSERT INTO scan_schedules (id, created_by, data, enabled, next_run_ms) VALUES (1,'human:root','{\"enabled\":true}',1,5);
             INSERT INTO approvals (id, created_ms, actor, action, tier, summary, params, params_hash, status, requested_user)
               VALUES ('ap1',1,'agent:x','send','active','s','{}','h','approved','u_root');
             INSERT INTO ai_scans (target, status, max_steps, deadline_ms, actor, created_ms, updated_ms) VALUES ('t','running',5,9,'agent:x',1,1);
             INSERT INTO scan_tasks (id, actor, status, data, created_ms, updated_ms) VALUES ('t1','human:root','crawling','{}',1,1);
             INSERT INTO oast_payloads (token, actor, created_ms) VALUES ('tok','human:root',1);",
        )
        .unwrap();
    }
    let plain = dir.file("good.pmproj");
    if !plain.exists() {
        pm_store::snapshot(&live, &plain).unwrap();
    }
    plain
}

fn rule(key: &str, _value: &str) -> SettingVerdict {
    match key {
        "project_id" | "roe" => SettingVerdict::Keep,
        "proxy_listeners" => SettingVerdict::Drop("listeners are not started on a server"),
        _ => SettingVerdict::Drop("unknown setting"),
    }
}

fn accept(_: &SourceAudit) -> Result<(), String> {
    Ok(())
}

fn run(src: &Path, dest: &Path, limits: RebuildLimits) -> Result<RebuildReport, ImportError> {
    let opts = RebuildOptions {
        limits,
        new_project_id: "bbbbbbbbbbbbbbbbbbbbbbbb",
        imported_by: "human:importer",
        source_sha256: "00",
        now_ms: 42,
        setting: &rule,
        audit: &accept,
    };
    rebuild_project(src, dest, &opts)
}

fn reject(src: &Path, dir: &Dir) -> String {
    let dest = dir.file("out.pmproj");
    match run(src, &dest, RebuildLimits::default()) {
        Err(ImportError::Rejected(why)) => {
            assert!(!dest.exists(), "a rejected import leaves no file");
            assert!(!Path::new(&format!("{}-wal", dest.display())).exists());
            why
        }
        other => panic!("expected a rejection, got {other:?}"),
    }
}

/// A copy of the good file that `sql` has been run on.
fn hostile(dir: &Dir, name: &str, sql: &str) -> PathBuf {
    let p = dir.file(name);
    std::fs::copy(good(dir), &p).unwrap();
    let c = Connection::open(&p).unwrap();
    c.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    c.execute_batch(sql).unwrap();
    drop(c);
    p
}

#[test]
fn a_good_file_is_rebuilt_with_its_traffic_byte_for_byte() {
    let d = Dir::new();
    let src = good(&d);
    let before = std::fs::read(&src).unwrap();
    let dest = d.file("new.pmproj");
    let rep = run(&src, &dest, RebuildLimits::default()).unwrap();
    assert_eq!(std::fs::read(&src).unwrap(), before, "the source is never written");
    assert_eq!(rep.exchanges, 2);
    assert_eq!(rep.original_project_id.as_deref(), Some("aaaaaaaaaaaaaaaaaaaaaaaa"));
    let s = Store::open(&dest).unwrap();
    assert_eq!(s.get_setting("project_id").unwrap().as_deref(), Some("bbbbbbbbbbbbbbbbbbbbbbbb"));
    assert_eq!(s.get_setting("imported_from").unwrap().as_deref(), Some("aaaaaaaaaaaaaaaaaaaaaaaa"));
    assert_eq!(s.get_setting("roe").unwrap().as_deref(), Some("engagement: {}"));
    let ex = s.get_exchange(1).unwrap().unwrap();
    assert_eq!(ex.request, REQ);
    assert_eq!(ex.response.as_deref(), Some(RESP));
    assert_eq!(s.get_exchange(2).unwrap().unwrap().response, None);
    // Nothing that was left out is in the new file.
    assert_eq!(s.get_setting("proxy_listeners").unwrap(), None);
    assert_eq!(s.get_setting("unknown_setting").unwrap(), None);
    assert!(rep.dropped_settings.iter().any(|d| d.starts_with("proxy_listeners")));
    let c = Connection::open(&dest).unwrap();
    let count = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    assert_eq!(count("SELECT count(*) FROM scan_tasks"), 0, "live jobs are not carried");
    assert_eq!(count("SELECT count(*) FROM oast_payloads"), 0, "callback tokens are not carried");
    assert_eq!(count("SELECT enabled FROM scan_schedules"), 0);
    assert_eq!(count("SELECT count(*) FROM scan_schedules WHERE created_by = 'human:importer'"), 1);
    assert_eq!(count("SELECT count(*) FROM identities WHERE created_by = 'human:importer' AND status = 'unknown'"), 1);
    assert_eq!(count("SELECT count(*) FROM approvals WHERE status = 'denied' AND requested_user IS NULL"), 1);
    assert_eq!(count("SELECT count(*) FROM ai_scans WHERE status = 'failed'"), 1);
    let data: String = c.query_row("SELECT data FROM scan_schedules", [], |r| r.get(0)).unwrap();
    assert!(data.contains("\"enabled\":false"), "{data}");
    assert_eq!(count("SELECT count(*) FROM pragma_foreign_key_check"), 0);
    let q: String = c.pragma_query_value(None, "quick_check", |r| r.get(0)).unwrap();
    assert_eq!(q, "ok");
}

#[test]
fn an_extra_trigger_view_index_or_virtual_table_is_refused() {
    let d = Dir::new();
    for (name, sql) in [
        ("trigger", "CREATE TRIGGER evil AFTER INSERT ON settings BEGIN DELETE FROM settings; END;"),
        ("view", "CREATE VIEW evil AS SELECT * FROM settings;"),
        ("index", "CREATE INDEX evil ON settings(value);"),
        ("table", "CREATE TABLE evil (x);"),
        ("virtual", "CREATE VIRTUAL TABLE evil USING fts5(x);"),
        ("trigger_on_exchanges", "CREATE TRIGGER evil BEFORE DELETE ON exchanges BEGIN SELECT 1; END;"),
    ] {
        let why = reject(&hostile(&d, &format!("{name}.pmproj"), sql), &d);
        assert!(why.contains("schema") && why.contains("evil"), "{name}: {why}");
    }
}

#[test]
fn a_changed_definition_or_the_wrong_schema_for_the_version_is_refused() {
    let d = Dir::new();
    let why = reject(&hostile(&d, "col.pmproj", "ALTER TABLE settings ADD COLUMN extra TEXT;"), &d);
    assert!(why.contains("schema"), "{why}");
    let why = reject(&hostile(&d, "drop.pmproj", "ALTER TABLE identities DROP COLUMN hosts;"), &d);
    assert!(why.contains("schema"), "{why}");
    // An older version number on today's schema.
    let why = reject(&hostile(&d, "old.pmproj", "PRAGMA user_version = 5;"), &d);
    assert!(why.contains("schema"), "{why}");
    let why = reject(&hostile(&d, "zero.pmproj", "PRAGMA user_version = 0;"), &d);
    assert!(why.contains("version"), "{why}");
    let why = reject(&hostile(&d, "new.pmproj", "PRAGMA user_version = 9999;"), &d);
    assert!(why.contains("newer"), "{why}");
}

#[test]
fn a_page_count_that_lies_and_other_bad_headers_are_refused() {
    let d = Dir::new();
    let bytes = std::fs::read(good(&d)).unwrap();
    let mut lie = bytes.clone();
    lie[28..32].copy_from_slice(&1_000_000u32.to_be_bytes());
    let p = d.file("lie.pmproj");
    std::fs::write(&p, &lie).unwrap();
    let why = reject(&p, &d);
    assert!(why.contains("page count"), "{why}");
    // A file cut in the middle of a page.
    let p = d.file("cut.pmproj");
    std::fs::write(&p, &bytes[..bytes.len() - 100]).unwrap();
    assert!(reject(&p, &d).contains("page count"));
    // Not SQLite at all; empty; too short.
    for (n, b) in
        [("txt", b"hello world, this is not a database at all".repeat(10)), ("empty", vec![]), ("short", vec![1, 2])]
    {
        let p = d.file(n);
        std::fs::write(&p, b).unwrap();
        reject(&p, &d);
    }
    // UTF-16 text, a reserved region, a page size that is not a power of two.
    for (off, val, what) in [(59usize, 2u8, "encoding"), (20, 8, "reserved"), (17, 3, "page_size")] {
        let mut b = bytes.clone();
        b[off] = val;
        let p = d.file(what);
        std::fs::write(&p, &b).unwrap();
        reject(&p, &d);
    }
    // A sealed project is not a SQLite file.
    let mut sealed = bytes.clone();
    sealed.splice(0..8, *b"PMLOCK1\0");
    let p = d.file("sealed");
    std::fs::write(&p, &sealed).unwrap();
    assert!(reject(&p, &d).contains("not a project file"));
}

#[test]
fn a_damaged_page_is_refused() {
    let d = Dir::new();
    let mut bytes = std::fs::read(good(&d)).unwrap();
    let n = bytes.len();
    // Scribble over the last pages (table data), keeping the header and the schema page.
    for b in &mut bytes[n - 8192..] {
        *b = 0xA5;
    }
    let p = d.file("damaged.pmproj");
    std::fs::write(&p, &bytes).unwrap();
    reject(&p, &d);
}

#[test]
fn a_blob_that_decompresses_huge_or_lies_is_refused() {
    let d = Dir::new();
    // 64 MiB of zeros is a few kilobytes of zstd.
    let zeros = vec![0u8; 64 << 20];
    let big = zstd::encode_all(zeros.as_slice(), 3).unwrap();
    assert!(big.len() < 100_000);
    let hash = blake3::hash(&zeros);
    let src = hostile(&d, "bomb.pmproj", "SELECT 1;");
    let c = Connection::open(&src).unwrap();
    c.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    c.execute(
        "INSERT INTO blobs (hash, raw_len, zstd_data) VALUES (?1, ?2, ?3)",
        (hash.as_bytes().as_slice(), 64i64 << 20, &big),
    )
    .unwrap();
    c.execute("UPDATE exchanges SET resp_hash = ?1 WHERE id = 2", [hash.as_bytes().as_slice()]).unwrap();
    drop(c);
    // Within the limit it is fine; over it, refused whatever the declared length says.
    let dest = d.file("ok.pmproj");
    run(&src, &dest, RebuildLimits { max_blob_raw: 128 << 20, ..Default::default() }).unwrap();
    let dest = d.file("limited.pmproj");
    let small = RebuildLimits { max_blob_raw: 1 << 20, ..Default::default() };
    assert!(matches!(run(&src, &dest, small), Err(ImportError::Rejected(w)) if w.contains("over the limit")));
    assert!(!dest.exists());
    // The same bytes declared as a small blob: the decoder stops at the declared length plus one.
    let c = Connection::open(&src).unwrap();
    c.execute("UPDATE blobs SET raw_len = 10 WHERE hash = ?1", [hash.as_bytes().as_slice()]).unwrap();
    drop(c);
    let why = match run(&src, &d.file("lie.pmproj"), RebuildLimits::default()) {
        Err(ImportError::Rejected(w)) => w,
        other => panic!("{other:?}"),
    };
    assert!(why.contains("declared length"), "{why}");
    // The total of all blobs is bounded as well.
    let total = RebuildLimits { max_total_raw: 10, ..Default::default() };
    assert!(matches!(run(&good(&d), &d.file("t.pmproj"), total), Err(ImportError::Rejected(_))));
}

#[test]
fn a_blob_that_does_not_match_its_hash_or_a_dangling_reference_is_refused() {
    let d = Dir::new();
    let src = hostile(&d, "tamper.pmproj", "SELECT 1;");
    let c = Connection::open(&src).unwrap();
    c.execute_batch("PRAGMA foreign_keys = OFF;").unwrap();
    let evil = zstd::encode_all(&b"not what was recorded"[..], 3).unwrap();
    let h: Vec<u8> = c.query_row("SELECT hash FROM blobs LIMIT 1", [], |r| r.get(0)).unwrap();
    c.execute("UPDATE blobs SET zstd_data = ?2, raw_len = 21 WHERE hash = ?1", (&h, &evil)).unwrap();
    drop(c);
    assert!(reject(&src, &d).contains("hash"));
    let why = reject(&hostile(&d, "dangling.pmproj", "DELETE FROM blobs;"), &d);
    assert!(why.contains("blobs"), "{why}");
    let why = reject(
        &hostile(
            &d,
            "fk.pmproj",
            "INSERT INTO ws_messages (exchange_id, ts_ms, from_client, opcode, len, payload, truncated, compressed) VALUES (99,1,1,1,0,x'',0,0);",
        ),
        &d,
    );
    assert!(why.contains("refer"), "{why}");
}

#[test]
fn values_of_the_wrong_type_length_or_content_are_refused() {
    let d = Dir::new();
    for (name, sql, needle) in [
        ("blob_in_int", "UPDATE exchanges SET port = x'01' WHERE id = 1;", "port"),
        ("text_in_int", "UPDATE exchanges SET ts_ms = 'now' WHERE id = 1;", "ts_ms"),
        ("bad_json", "UPDATE exchanges SET tags = '{nope' WHERE id = 1;", "tags"),
        ("long_text", "UPDATE exchanges SET host = hex(zeroblob(5000)) WHERE id = 1;", "host"),
        ("nul", "UPDATE exchanges SET method = 'GE' || char(0) || 'T' WHERE id = 1;", "method"),
        ("token", "UPDATE exchanges SET source = 'a b; DROP' WHERE id = 1;", "source"),
        ("short_hash", "UPDATE exchanges SET req_hash = x'0102' WHERE id = 1;", "hash"),
        (
            "bad_flag",
            "INSERT INTO ws_messages (exchange_id, ts_ms, from_client, opcode, len, payload, truncated, compressed) VALUES (1,1,7,1,0,x'',0,0);",
            "from_client",
        ),
        ("blob_setting", "UPDATE settings SET value = x'ff' WHERE key = 'roe';", "roe"),
    ] {
        let why = reject(&hostile(&d, &format!("{name}.pmproj"), sql), &d);
        assert!(why.contains(needle), "{name}: {why}");
    }
}

#[test]
fn another_projects_id_is_never_used_and_a_forged_origin_is_only_recorded() {
    let d = Dir::new();
    let src = hostile(&d, "id.pmproj", "UPDATE settings SET value = '../../etc/x' WHERE key = 'project_id';");
    let dest = d.file("o.pmproj");
    let rep = run(&src, &dest, RebuildLimits::default()).unwrap();
    assert_eq!(rep.original_project_id, None, "a path-like id is not even recorded");
    let s = Store::open(&dest).unwrap();
    assert_eq!(s.get_setting("project_id").unwrap().as_deref(), Some("bbbbbbbbbbbbbbbbbbbbbbbb"));
    assert_eq!(s.get_setting("imported_from").unwrap().as_deref(), Some("unknown"));
}

#[test]
fn the_source_audit_chain_is_checked_by_the_caller_and_kept_as_a_segment() {
    let d = Dir::new();
    let src = hostile(
        &d,
        "audit.pmproj",
        "INSERT INTO audit_log (seq, ts_ms, actor, action, detail, decision, prev_hash, hash, version)
         VALUES (1, 1, 'human:a', 'x', '{}', 'allow', zeroblob(32), x'1111111111111111111111111111111111111111111111111111111111111111', 1);",
    );
    // The caller's check can refuse the file.
    let refuse = |_: &SourceAudit| Err("the chain does not verify".to_string());
    let dest = d.file("r.pmproj");
    let opts = RebuildOptions {
        limits: RebuildLimits::default(),
        new_project_id: "bbbbbbbbbbbbbbbbbbbbbbbb",
        imported_by: "human:i",
        source_sha256: "ab",
        now_ms: 7,
        setting: &rule,
        audit: &refuse,
    };
    assert!(matches!(rebuild_project(&src, &dest, &opts), Err(ImportError::Rejected(w)) if w.contains("chain")));
    assert!(!dest.exists());
    // Accepted: the records are kept whole, beside an empty chain of the file's own.
    let seen: RefCell<Option<SourceAudit>> = RefCell::new(None);
    let keep = |a: &SourceAudit| {
        *seen.borrow_mut() = Some(a.clone());
        Ok(())
    };
    let opts = RebuildOptions { audit: &keep, ..opts };
    let rep = rebuild_project(&src, &dest, &opts).unwrap();
    assert_eq!((rep.segment, rep.audit_records), (1, 1));
    assert_eq!(seen.borrow().as_ref().unwrap().records.len(), 1);
    let s = Store::open(&dest).unwrap();
    assert!(s.last_audit().unwrap().is_none(), "the new file's own chain starts empty");
    let segs = s.imported_segments().unwrap();
    assert_eq!((segs.len(), segs[0].records, segs[0].source_sha256.as_str()), (1, 1, "ab"));
    let recs: Vec<AuditRecord> = s.imported_audit_records(1).unwrap();
    assert_eq!(recs[0].hash, vec![0x11; 32]);
    // Append-only like the log.
    let c = Connection::open(&dest).unwrap();
    assert!(c.execute("DELETE FROM imported_audit", []).is_err());
    assert!(c.execute("UPDATE imported_audit_segments SET head = ''", []).is_err());
    drop(c);
    drop(s);
    // Importing that file again carries the segment along.
    let snap = d.file("snap.pmproj");
    pm_store::snapshot(&dest, &snap).unwrap();
    let again = d.file("again.pmproj");
    let rep2 = rebuild_project(&snap, &again, &opts).unwrap();
    assert_eq!(rep2.carried_segments, vec![1]);
    assert_eq!(rep2.segment, 0, "no records of its own to add: the first import's chain was empty");
}

#[test]
fn the_size_limit_of_the_new_file_holds() {
    let d = Dir::new();
    let live = d.file("big-live.pmproj");
    {
        let mut s = Store::open(&live).unwrap();
        let mut x = 0x9E3779B97F4A7C15u64;
        let noise: Vec<u8> = (0..3_000_000)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                x as u8
            })
            .collect();
        s.insert_exchange(&exchange("t.test", &noise, None)).unwrap();
        s.checkpoint_truncate().unwrap();
    }
    let src = d.file("big.pmproj");
    pm_store::snapshot(&live, &src).unwrap();
    let tiny = RebuildLimits { max_dest_bytes: Some(1), ..Default::default() };
    let r = run(&src, &d.file("o.pmproj"), tiny);
    assert!(r.is_err(), "{r:?}");
    assert!(!d.file("o.pmproj").exists());
}

/// The invariants of the `project_import` fuzz target, on a fixed pseudo-random walk (so they run in every test run):
/// single bytes changed anywhere in a good file never panic, never write the source, leave no file when they are refused,
/// and when they are accepted give a file that passes the integrity check with every reference intact.
#[test]
fn bytes_changed_anywhere_in_a_good_file_are_refused_or_rebuilt_whole() {
    let d = Dir::new();
    let good_bytes = std::fs::read(good(&d)).unwrap();
    let src = d.file("fuzz-src.pmproj");
    let dest = d.file("fuzz-out.pmproj");
    let mut x = 0x2545F4914F6CDD1Du64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let (mut refused, mut accepted) = (0, 0);
    for round in 0..150 {
        let mut bytes = good_bytes.clone();
        // Half the rounds change the header and the schema page (the first pages), half anywhere.
        let span = if round % 2 == 0 { 8192.min(bytes.len()) } else { bytes.len() };
        for _ in 0..1 + next() % 4 {
            let at = (next() as usize) % span;
            bytes[at] = next() as u8;
        }
        std::fs::write(&src, &bytes).unwrap();
        let made = run(&src, &dest, RebuildLimits { max_file_bytes: 4 << 20, ..Default::default() });
        assert_eq!(std::fs::read(&src).unwrap(), bytes, "the source is never written");
        match made {
            Err(_) => {
                refused += 1;
                assert!(!dest.exists(), "round {round}: a refused import leaves no file");
                assert!(!Path::new(&format!("{}-wal", dest.display())).exists());
            }
            Ok(_) => {
                accepted += 1;
                let c = Connection::open(&dest).unwrap();
                let q: String = c.pragma_query_value(None, "integrity_check", |r| r.get(0)).unwrap();
                assert_eq!(q, "ok", "round {round}");
                let bad: i64 = c.query_row("SELECT count(*) FROM pragma_foreign_key_check", [], |r| r.get(0)).unwrap();
                assert_eq!(bad, 0, "round {round}");
                drop(c);
                let _ = std::fs::remove_file(&dest);
            }
        }
    }
    assert!(refused > 10, "the changes reach the checks: {refused} refused, {accepted} accepted");
}

/// F-24 residual closed (ADR-0023 step 9): SQLite's integrity check has no time bound of its own, so the rebuild has
/// one. A file that takes longer than the limit is rejected, whatever it is doing, and leaves nothing behind.
#[test]
fn a_rebuild_that_runs_past_its_time_limit_is_stopped_and_leaves_nothing() {
    let dir = Dir::new();
    let big = dir.file("big.pmproj");
    {
        let mut s = Store::open(&big).unwrap();
        let rows: Vec<NewExchange> = (0..6000)
            .map(|i| {
                let mut e = exchange("t.test", REQ, Some(RESP));
                e.path = format!("/p/{i}");
                e.request = format!("GET /p/{i} HTTP/1.1\r\nHost: t.test\r\nX-N: {}\r\n\r\n", "x".repeat(300 + i % 50))
                    .into_bytes();
                e
            })
            .collect();
        s.insert_exchanges(&rows).unwrap();
        s.checkpoint_truncate().unwrap();
    }
    let single = dir.file("single.pmproj");
    pm_store::snapshot(&big, &single).unwrap();
    let dest = dir.file("out.pmproj");
    let tight = RebuildLimits { max_time: std::time::Duration::from_millis(1), ..Default::default() };
    match run(&single, &dest, tight) {
        Err(ImportError::Rejected(why)) => assert!(why.contains("ran out of time"), "{why}"),
        other => panic!("expected the time limit to stop the rebuild, got {other:?}"),
    }
    assert!(!dest.exists(), "no file is left");
    assert!(!Path::new(&format!("{}-wal", dest.display())).exists());
    // With the default limit the same file is rebuilt: the limit is the only difference.
    let ok = run(&single, &dest, RebuildLimits::default()).unwrap();
    assert_eq!(ok.exchanges, 6000);
}

// ---- comments (ADR-0025 step 1) ------------------------------------------------------------------------------------

const COMMENTS_SQL: &str = "
    INSERT INTO comments (id, target_kind, target_id, issue_key, author_user, author_name, author_kind, author_role,
        audience, body, mentions, revision, created_ms, edited_ms, deleted_ms, deleted_by)
      VALUES (1,'exchange',1,'','u_alice','alice','human','tester','working','second text','[\"u_bob\"]',2,10,20,NULL,NULL),
             (2,'issue',0,'0123456789abcdef','u_bob','claude','agent','tester','working','','[]',1,11,NULL,12,'owner'),
             (3,'finding',1,'',NULL,'carol (imported)','human','viewer','all','shared','[]',1,13,NULL,NULL,NULL);
    INSERT INTO comment_revisions (comment_id, revision, body, audience, actor, ts_ms)
      VALUES (1,1,'first text','working','alice',10), (1,2,'second text','working','alice',20),
             (2,1,'was here','working','claude',11), (3,1,'shared','all','carol (imported)',13);";

#[test]
fn comments_are_rebuilt_with_cleared_authors_and_their_text_and_revisions() {
    let d = Dir::new();
    let dest = d.file("new.pmproj");
    let rep = run(&hostile(&d, "comments.pmproj", COMMENTS_SQL), &dest, RebuildLimits::default()).unwrap();
    assert!(
        rep.rows.contains(&("comments".to_string(), 3)) && rep.rows.contains(&("comment_revisions".to_string(), 4))
    );
    let c = Connection::open(&dest).unwrap();
    let text = |sql: &str| -> String { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    let count = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    // Nobody of the new server is the author, and nobody is notified.
    assert_eq!(count("SELECT count(*) FROM comments WHERE author_user IS NOT NULL"), 0);
    assert_eq!(count("SELECT count(*) FROM comments WHERE mentions <> '[]'"), 0);
    assert_eq!(text("SELECT author_name FROM comments WHERE id = 1"), "alice (imported)");
    assert_eq!(text("SELECT author_name FROM comments WHERE id = 3"), "carol (imported)", "not marked twice");
    assert_eq!(text("SELECT deleted_by FROM comments WHERE id = 2"), "owner (imported)");
    assert_eq!(text("SELECT actor FROM comment_revisions WHERE comment_id = 1 AND revision = 1"), "alice (imported)");
    // What is kept as written: the role, the audience, the text, the tombstone, the times, the revision chain.
    assert_eq!(text("SELECT author_role FROM comments WHERE id = 3"), "viewer");
    assert_eq!(text("SELECT audience FROM comments WHERE id = 1"), "working");
    assert_eq!(text("SELECT body FROM comments WHERE id = 1"), "second text");
    assert_eq!(text("SELECT body FROM comment_revisions WHERE comment_id = 1 AND revision = 1"), "first text");
    assert_eq!(count("SELECT deleted_ms FROM comments WHERE id = 2"), 12);
    assert_eq!(count("SELECT count(*) FROM comment_revisions"), 4);
    // The new file is a project like any other: the revision triggers are there.
    assert!(c.execute("DELETE FROM comment_revisions", []).is_err());
    assert!(c.execute("UPDATE comment_revisions SET body = 'x'", []).is_err());
}

#[test]
fn a_gap_in_a_revision_chain_an_over_long_body_a_bad_enum_and_bad_text_are_refused() {
    let d = Dir::new();
    let ignore = "PRAGMA ignore_check_constraints = ON;";
    for (name, extra, expect) in [
        ("gap", "DELETE FROM comment_revisions WHERE comment_id = 1 AND revision = 1;", "without a gap"),
        ("gap2", "UPDATE comment_revisions SET revision = 3 WHERE comment_id = 1 AND revision = 2;", "without a gap"),
        ("head", "UPDATE comments SET revision = 5 WHERE id = 1;", "says revision 5"),
        ("orphan", "INSERT INTO comment_revisions VALUES (99, 1, 'x', 'all', 'a', 1);", "does not have"),
        (
            "long",
            "UPDATE comments SET body = (SELECT replace(hex(zeroblob(5000)), '00', 'ab')) WHERE id = 3;",
            "over the limit",
        ),
        ("kind", "UPDATE comments SET target_kind = 'report' WHERE id = 3;", "constraint"),
        ("audience", "UPDATE comments SET audience = 'everyone' WHERE id = 3;", "constraint"),
        ("utf8", "UPDATE comments SET body = CAST(x'fffe41' AS TEXT) WHERE id = 3;", "UTF-8"),
        ("target", "UPDATE comments SET target_id = 0 WHERE id = 3;", "positive id"),
    ] {
        // A file made by someone who took the revision triggers off, edited, and put them back as they were: the schema is
        // the one this release makes, so only the content checks can refuse it.
        let p = hostile(&d, &format!("{name}.pmproj"), &format!("{ignore}{COMMENTS_SQL}"));
        let c = Connection::open(&p).unwrap();
        let triggers: Vec<(String, String)> = c
            .prepare("SELECT name, sql FROM sqlite_master WHERE type = 'trigger' AND tbl_name = 'comment_revisions'")
            .unwrap()
            .query_map([], |r| Ok((r.get(0)?, r.get(1)?)))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        for (t, _) in &triggers {
            c.execute_batch(&format!("DROP TRIGGER {t}")).unwrap();
        }
        c.execute_batch(&format!("PRAGMA foreign_keys = OFF; {ignore}{extra}")).unwrap();
        for (_, sql) in &triggers {
            c.execute_batch(sql).unwrap();
        }
        drop(c);
        let why = reject(&p, &d);
        assert!(why.contains(expect), "{name}: {why}");
    }
}

#[test]
fn a_file_whose_comments_lost_their_revisions_is_accepted() {
    // What an export without secrets looks like: the heads with a marker, no revisions.
    let d = Dir::new();
    let sql = "INSERT INTO comments (id, target_kind, target_id, author_name, author_kind, author_role, audience, body,
                   revision, created_ms) VALUES (1,'exchange',4,'alice','human','tester','working','[removed]',3,10);";
    let dest = d.file("new.pmproj");
    run(&hostile(&d, "scrubbed.pmproj", sql), &dest, RebuildLimits::default()).unwrap();
    let c = Connection::open(&dest).unwrap();
    let n: i64 = c.query_row("SELECT count(*) FROM comments WHERE revision = 3", [], |r| r.get(0)).unwrap();
    assert_eq!(n, 1);
}

// ---- assignments (ADR-0025 step 2) ---------------------------------------------------------------------------------

/// Two findings and two Organizer items exist in the file, and so do five assignments: two held, one in review, one
/// done, one of an Organizer item the file does not have.
const ASSIGNMENTS_SQL: &str = "
    INSERT INTO findings (id, title, vuln_class, severity, status, url, description, actor, created_ms, updated_ms)
      VALUES (1,'a','xss','low','suspected','http://x/','d','human:x',1,1), (2,'b','xss','low','suspected','http://y/','d','human:x',1,1);
    INSERT INTO organizer (id, exchange_id, status, note, actor, created_ms, updated_ms)
      VALUES (1,1,'new','','human:x',1,1), (2,2,'new','','human:x',1,1);
    INSERT INTO assignments (target_kind, target_id, assignee_user, assignee_name, state, assigned_by, assigned_ms, updated_ms)
      VALUES ('finding',1,'u_alice','alice','review','bob',10,20),
             ('finding',2,'u_bob','bob','done','alice',11,21),
             ('organizer',1,'u_alice','alice','in_progress','alice (imported)',12,22),
             ('organizer',2,NULL,'','open','bob',13,23),
             ('organizer',77,'u_alice','alice','open','bob',14,24);";

#[test]
fn assignments_are_rebuilt_unassigned_and_open_with_the_old_handle_as_a_label_and_orphans_are_left_out() {
    let d = Dir::new();
    let dest = d.file("new.pmproj");
    let rep = run(&hostile(&d, "assignments.pmproj", ASSIGNMENTS_SQL), &dest, RebuildLimits::default()).unwrap();
    assert!(rep.rows.contains(&("assignments".to_string(), 5)), "{:?}", rep.rows);
    assert!(rep.inert.iter().any(|i| i.contains("assignments")), "the report says what was done: {:?}", rep.inert);
    let c = Connection::open(&dest).unwrap();
    let count = |sql: &str| -> i64 { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    let text = |sql: &str| -> String { c.query_row(sql, [], |r| r.get(0)).unwrap() };
    // Nobody of the new server holds anything, and every item starts again at `open`.
    assert_eq!(count("SELECT count(*) FROM assignments WHERE assignee_user IS NOT NULL"), 0);
    assert_eq!(count("SELECT count(*) FROM assignments WHERE state <> 'open'"), 0);
    // The old handle is only a label, marked once; the file's own times are kept.
    let name = |kind: &str, id: i64, col: &str| {
        text(&format!("SELECT {col} FROM assignments WHERE target_kind = '{kind}' AND target_id = {id}"))
    };
    assert_eq!(name("finding", 1, "assignee_name"), "alice (imported)");
    assert_eq!(name("finding", 1, "assigned_by"), "bob (imported)");
    assert_eq!(name("organizer", 1, "assigned_by"), "alice (imported)");
    assert_eq!(name("organizer", 2, "assignee_name"), "");
    assert_eq!(count("SELECT assigned_ms FROM assignments WHERE target_kind = 'finding' AND target_id = 1"), 10);
    // An item the file does not have names nothing.
    assert_eq!(count("SELECT count(*) FROM assignments"), 4);
    assert_eq!(count("SELECT count(*) FROM assignments WHERE target_id = 77"), 0);
}

#[test]
fn a_bad_kind_id_or_text_in_an_assignment_is_refused() {
    let d = Dir::new();
    let ignore = "PRAGMA ignore_check_constraints = ON;";
    for (name, extra, expect) in [
        (
            "kind",
            "UPDATE assignments SET target_kind = 'exchange' WHERE target_id = 1 AND target_kind = 'finding';",
            "constraint",
        ),
        ("id", "UPDATE assignments SET target_id = 0 WHERE target_id = 2;", "where Id is expected"),
        (
            "long",
            "UPDATE assignments SET assignee_name = (SELECT replace(hex(zeroblob(200)), '00', 'ab')) WHERE target_id = 2;",
            "over the limit",
        ),
        ("utf8", "UPDATE assignments SET assigned_by = CAST(x'fffe41' AS TEXT) WHERE target_id = 2;", "UTF-8"),
        (
            "token",
            "UPDATE assignments SET assignee_user = 'u alice' WHERE target_id = 2 AND target_kind = 'finding';",
            "token",
        ),
    ] {
        let p = hostile(&d, &format!("{name}.pmproj"), &format!("{ignore}{ASSIGNMENTS_SQL}{extra}"));
        let why = reject(&p, &d);
        assert!(why.contains(expect), "{name}: {why}");
    }
}
