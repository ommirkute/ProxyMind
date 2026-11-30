//! ADR-0023 step 7: the capture upload, end to end. A tester's machine (a local project and the real client) replicates
//! its project to a project server (the real router on a real socket, real project files) with a `capture` token.
//!
//! The step's test, in this file:
//! * a corpus (invalid UTF-8, folded and duplicate headers, bare LF, HTTP/2 text form, chunked bodies, a 40 MB body,
//!   WebSocket messages, raw streams, what rules changed) reads back **byte for byte** from the server;
//! * a killed upload resumes without duplicates;
//! * a capture token cannot read, send or change anything;
//! * a record whose claimed path differs from its bytes is stored under the derived one;
//! * out-of-scope rows are dropped and counted;
//! * offline for an hour, then catch-up (and the background sync's backoff).
//!
//! Beyond it: limits (a record over its limit, a request over the batch limit, the token's rate, the project's quota), a
//! viewer's and an agent's token, damaged bodies, and the events teammates see.

mod multi;

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use multi::{Multi, TempDir, Who};
use pm_accounts::{CONSOLE, HostLimits, Role, User};
use pm_service::capture_frame::{
    CONTENT_TYPE, ChunkHeader, ExchangeHeader, MAGIC, StreamHeader, WsHeader, encode_frame,
};
use pm_service::capture_sync::{CaptureConfig, PushOptions, PushOutcome, clear_config, load_config, save_config};
use pm_service::pm_policy::{Policy, Roe};
use pm_service::pm_store::{
    CaptureKind, Change, HistoryFilter, NewChunk, NewExchange, NewStream, NewWsMessage, Store, StreamEnd,
};
use pm_service::{Delivery, Event, Service};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// What the server's project holds in scope. Another host is the tester's personal browsing.
const SERVER_ROE: &str =
    "version: 1\nscope:\n  include: [\"https://app.example.test:*/\", \"http://app.example.test:*/\"]\n";
/// The tester's machine knows the other host too, so the server's scope is what drops it.
const LOCAL_ROE: &str = "version: 1\nscope:\n  include: [\"https://app.example.test:*/\", \"http://app.example.test:*/\", \
                         \"https://other.example.org:*/\"]\n";
/// A machine whose own rules leave the personal browsing out.
const LOCAL_ROE_NARROW: &str =
    "version: 1\nscope:\n  include: [\"https://app.example.test:*/\", \"http://app.example.test:*/\"]\n";
const ACTOR: &str = "capture:laptop";

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

fn limits() -> HostLimits {
    HostLimits { max_open_projects: 8, idle_close_secs: 3600, ..Default::default() }
}

struct Rig {
    m: Multi,
    alice: User,
    project: String,
    token: String,
    server: Arc<Service>,
    local: Arc<Service>,
    /// The tester's home (`capture.json`) and the local project's folder.
    home: TempDir,
    dir: TempDir,
    cfg: CaptureConfig,
}

fn open_local(path: &Path, roe: &str) -> Arc<Service> {
    Arc::new(Service::new(Store::open(path).unwrap(), Policy::new(Roe::parse(roe).unwrap())).unwrap())
}

impl Rig {
    async fn start() -> Self {
        Self::with(limits(), LOCAL_ROE, true).await
    }

    async fn with(limits: HostLimits, local_roe: &str, in_scope_only: bool) -> Self {
        let m = Multi::start(limits).await;
        let alice = m.user("alice");
        let project = m.project_with("capture", &alice, SERVER_ROE);
        let token = m.capture_token(&alice, &project, "laptop");
        let server = m.service(&project).await;
        let (home, dir) = (TempDir::new("capture-home"), TempDir::new("capture-local"));
        let local = open_local(&dir.0.join("local.pmproj"), local_roe);
        let cfg = CaptureConfig {
            server: format!("http://127.0.0.1:{}", m.port),
            project: project.clone(),
            token: token.clone(),
            pin: None,
            in_scope_only,
            enabled: true,
            saved_at: 0,
        };
        Self { m, alice, project, token, server, local, home, dir, cfg }
    }

    fn url(&self, route: &str) -> String {
        format!("/api/v1/projects/{}{route}", self.project)
    }

    fn instance(&self) -> String {
        self.local.capture_instance().unwrap()
    }

    async fn push(&self) -> PushOutcome {
        self.local.capture_push(&self.cfg, &PushOptions::default()).await.unwrap()
    }

    fn server_exchanges(&self) -> i64 {
        self.server.store_handle().read(|s| s.count_exchanges()).unwrap()
    }

    /// The row an uploaded local record became on the server.
    fn row_of(&self, kind: CaptureKind, local_id: i64) -> Option<Option<i64>> {
        let inst = self.instance();
        self.server.store_handle().read(|s| s.capture_origin(ACTOR, &inst, kind, local_id)).unwrap()
    }

    async fn post(&self, body: &[u8]) -> Posted {
        post_raw(self.m.port, &self.token, &self.url("/capture"), Some(CONTENT_TYPE), body, None).await
    }
}

// ---- raw HTTP --------------------------------------------------------------------------------------------------------

struct Posted {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Posted {
    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(&self.body)))
    }

    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
}

async fn post_raw(
    port: u16,
    token: &str,
    path: &str,
    content_type: Option<&str>,
    body: &[u8],
    declared: Option<usize>,
) -> Posted {
    let mut req = format!("POST {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n");
    req.push_str(&format!("Authorization: Bearer {token}\r\n"));
    if let Some(ct) = content_type {
        req.push_str(&format!("Content-Type: {ct}\r\n"));
    }
    req.push_str(&format!("Content-Length: {}\r\n\r\n", declared.unwrap_or(body.len())));
    let mut s = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    // The server may answer (and close) before it has read everything: that is not an error here.
    let _ = s.write_all(body).await;
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(120), s.read_to_end(&mut buf)).await;
    let split = buf.windows(4).position(|w| w == b"\r\n\r\n").map_or(buf.len(), |i| i + 4);
    let head = String::from_utf8_lossy(&buf[..split]).to_string();
    let status = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    let headers = head
        .lines()
        .skip(1)
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let mut body = buf[split..].to_vec();
    // The answers are small and `Content-Length` framed or chunked: take the JSON out of a chunked body if need be.
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        body = dechunk(&body);
    }
    Posted { status, headers, body }
}

fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = data.windows(2).position(|w| w == b"\r\n") {
        let size = usize::from_str_radix(std::str::from_utf8(&data[..eol]).unwrap().trim(), 16).unwrap_or(0);
        data = &data[eol + 2..];
        if size == 0 || data.len() < size {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = data.get(size + 2..).unwrap_or_default();
    }
    out
}

// ---- frames ----------------------------------------------------------------------------------------------------------

fn body_of(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    for f in frames {
        v.extend_from_slice(f);
    }
    v
}

fn header(instance: &str, id: i64) -> ExchangeHeader {
    ExchangeHeader {
        instance: instance.into(),
        local_id: id,
        ts_ms: now_ms(),
        source: "proxy".into(),
        scheme: "https".into(),
        host: "app.example.test".into(),
        port: 443,
        method: "GET".into(),
        path: format!("/p{id}"),
        status: Some(200),
        ..Default::default()
    }
}

fn simple(instance: &str, id: i64) -> Vec<u8> {
    let req = format!("GET /p{id} HTTP/1.1\r\nHost: app.example.test\r\n\r\n");
    encode_frame(
        "exchange",
        &header(instance, id),
        &[Some(req.as_bytes()), Some(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok"), None, None],
    )
    .unwrap()
}

const INSTANCE: &str = "pmi-test-instance-0001";

// ---- the corpus ------------------------------------------------------------------------------------------------------

fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + i / 251) % 251) as u8).collect()
}

/// One recorded exchange as the proxy would have written it: the columns say what the bytes say.
fn recorded(i: usize, port: u16, method: &str, path: &str, request: Vec<u8>, response: Option<Vec<u8>>) -> NewExchange {
    let status = response.as_ref().and_then(|r| {
        std::str::from_utf8(r.get(..24.min(r.len()))?.split(|b| *b == b'\r' || *b == b'\n').next()?)
            .ok()?
            .split(' ')
            .nth(1)?
            .parse()
            .ok()
    });
    NewExchange {
        ts_ms: now_ms() - 7_200_000 + i as i64,
        duration_ms: Some(12),
        source: "proxy".into(),
        actor_id: "human:local".into(),
        scheme: "https".into(),
        host: "app.example.test".into(),
        port,
        method: method.into(),
        path: path.into(),
        status,
        request,
        response,
        client_addr: Some("192.0.2.10".into()),
        ..Default::default()
    }
}

struct Seeded {
    exchanges: Vec<(&'static str, i64)>,
    ws_exchange: i64,
    ws: Vec<i64>,
    streams: Vec<i64>,
}

fn seed_corpus(local: &Service) -> Seeded {
    let h = "Host: app.example.test";
    let mut rows: Vec<(&'static str, NewExchange)> = Vec::new();
    let mut add = |name: &'static str, e: NewExchange| rows.push((name, e));
    add(
        "invalid UTF-8 in a header, the query and the body",
        recorded(
            1,
            443,
            "GET",
            "/a?x=%ff",
            b"GET /a?x=%ff HTTP/1.1\r\nHost: app.example.test\r\nX-Bin: \xff\xfe\x80\r\nCookie: a=\xc3\x28\r\n\r\n".to_vec(),
            Some(b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: 6\r\n\r\n\x00\xff\xfe\x01\xc0\xaf".to_vec()),
        ),
    );
    add(
        "folded and duplicate headers",
        recorded(
            2,
            443,
            "GET",
            "/fold",
            b"GET /fold HTTP/1.1\r\nHost: app.example.test\r\nX-Folded: one\r\n  two\r\nCookie: a=1\r\nCookie: b=2\r\nX-Dup: 1\r\nX-Dup: 2\r\n\r\n".to_vec(),
            Some(b"HTTP/1.1 200 OK\r\nSet-Cookie: a=1\r\nSet-Cookie: b=2\r\nX-Folded: x\r\n\ty\r\nContent-Length: 0\r\n\r\n".to_vec()),
        ),
    );
    add(
        "bare LF line endings",
        recorded(
            3,
            443,
            "GET",
            "/lf",
            b"GET /lf HTTP/1.1\nHost: app.example.test\nAccept: */*\n\n".to_vec(),
            Some(b"HTTP/1.1 204 No Content\nX: y\n\n".to_vec()),
        ),
    );
    add(
        "HTTP/2 text form on another port",
        recorded(
            4,
            8443,
            "POST",
            "/h2/api",
            b"POST /h2/api HTTP/2\r\nhost: app.example.test:8443\r\ncontent-type: application/json\r\ncontent-length: 7\r\n\r\n{\"a\":1}".to_vec(),
            Some(b"HTTP/2 201\r\ncontent-type: application/json\r\n\r\n{\"ok\":1}".to_vec()),
        ),
    );
    add(
        "chunked bodies, with a trailer",
        recorded(
            5,
            443,
            "POST",
            "/chunked",
            b"POST /chunked HTTP/1.1\r\nHost: app.example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n".to_vec(),
            Some(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\nX-T: 1\r\n\r\n".to_vec()),
        ),
    );
    let mut big = format!("POST /big HTTP/1.1\r\n{h}\r\nContent-Length: {}\r\n\r\n", 40 << 20).into_bytes();
    big.extend_from_slice(&pattern(40 << 20));
    add(
        "a 40 MB body",
        recorded(6, 443, "POST", "/big", big, Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec())),
    );
    let mut changed = recorded(
        7,
        443,
        "GET",
        "/changed",
        b"GET /changed HTTP/1.1\r\nHost: app.example.test\r\nX-Rule: applied\r\n\r\n".to_vec(),
        Some(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nserver".to_vec()),
    );
    changed.request_original = Some(b"GET /changed HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec());
    changed.response_delivered = Some(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nedited".to_vec());
    changed.changes =
        vec![Change { phase: "request".into(), by: "rule".into(), name: "add header".into(), note: None }];
    add("changed by a rule and an edit", changed);
    let mut failed =
        recorded(8, 443, "GET", "/down", b"GET /down HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(), None);
    failed.error = Some("connection refused".into());
    add("no response", failed);
    add(
        "a WebSocket upgrade",
        recorded(
            9,
            443,
            "GET",
            "/ws",
            b"GET /ws HTTP/1.1\r\nHost: app.example.test\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: x\r\n\r\n".to_vec(),
            Some(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n".to_vec()),
        ),
    );
    let mut exchanges = Vec::new();
    let mut ws_exchange = 0;
    for (name, e) in rows {
        let id = local.store_handle().write(|s| s.insert_exchange(&e)).unwrap();
        if name == "a WebSocket upgrade" {
            ws_exchange = id;
        }
        exchanges.push((name, id));
    }
    let mut ws = Vec::new();
    for (from_client, opcode, len, payload, truncated, compressed) in [
        (true, 1u8, 5u64, b"hello".to_vec(), false, false),
        (false, 2, 4, vec![0xff, 0xfe, 0x00, 0x80], false, false),
        (false, 2, 1_000_000, vec![7u8; 10], true, false),
        (true, 1, 30, b"\x4a\xcd\xc9\xc9\x07\x00".to_vec(), false, true),
    ] {
        let m = NewWsMessage {
            exchange_id: ws_exchange,
            ts_ms: now_ms() - 7_000_000,
            from_client,
            opcode,
            len,
            payload,
            truncated,
            compressed,
        };
        ws.push(local.store_handle().write(|s| s.insert_ws_message(&m)).unwrap());
    }
    let mut streams = Vec::new();
    for (port, truncated, chunks) in [
        (
            5432u16,
            false,
            vec![
                NewChunk {
                    ts_ms: now_ms() - 6_000_000,
                    to_server: true,
                    len: 8,
                    data: vec![0, 0, 0, 8, 4, 210, 22, 47],
                },
                NewChunk { ts_ms: now_ms() - 5_999_000, to_server: false, len: 1, data: b"N".to_vec() },
                NewChunk { ts_ms: now_ms() - 5_998_000, to_server: true, len: 3, data: vec![0xff, 0x00, 0xfe] },
            ],
        ),
        (
            6379,
            true,
            vec![NewChunk { ts_ms: now_ms() - 5_000_000, to_server: false, len: 100, data: b"+PONG\r\n".to_vec() }],
        ),
    ] {
        let s = NewStream {
            start_ms: now_ms() - 6_000_000,
            host: "app.example.test".into(),
            port,
            client_addr: Some("192.0.2.10".into()),
            tls: true,
            sni: Some("app.example.test".into()),
            alpn: Some("postgresql".into()),
            source: "proxy".into(),
            actor_id: "human:local".into(),
            replay_of: None,
        };
        let end = StreamEnd {
            end_ms: now_ms() - 5_900_000,
            bytes_to_server: 11,
            bytes_to_client: 1,
            truncated,
            ended: "client_closed".into(),
            error: None,
        };
        streams.push(local.store_handle().write(|st| st.record_stream(&s, chunks, end)).unwrap());
    }
    Seeded { exchanges, ws_exchange, ws, streams }
}

fn assert_same(rig: &Rig, seeded: &Seeded) {
    let inst = rig.instance();
    for (name, id) in &seeded.exchanges {
        let l = rig.local.store_handle().read(|s| s.get_exchange(*id)).unwrap().unwrap();
        let row = rig
            .row_of(CaptureKind::Exchange, *id)
            .unwrap_or_else(|| panic!("{name}: never handled"))
            .unwrap_or_else(|| panic!("{name}: dropped"));
        let r = rig.server.store_handle().read(|s| s.get_exchange(row)).unwrap().unwrap();
        assert!(r.request == l.request, "{name}: the request is not byte for byte the same");
        assert!(r.response == l.response, "{name}: the response is not byte for byte the same");
        assert!(r.request_original == l.request_original, "{name}: request_original");
        assert!(r.response_delivered == l.response_delivered, "{name}: response_delivered");
        assert_eq!(r.changes, l.changes, "{name}: changes");
        let (a, b) = (&r.summary, &l.summary);
        // The columns were worked out from the bytes, and they are what the recorder wrote.
        assert_eq!(
            (&a.host, a.port, &a.method, &a.path, a.status),
            (&b.host, b.port, &b.method, &b.path, b.status),
            "{name}"
        );
        assert_eq!(
            (&a.scheme, a.ts_ms, a.duration_ms, &a.error),
            (&b.scheme, b.ts_ms, b.duration_ms, &b.error),
            "{name}"
        );
        // What only the server may say.
        assert_eq!(a.source, "capture", "{name}");
        assert_eq!(a.actor_id, ACTOR, "{name}");
        assert_eq!(a.client_addr.as_deref(), Some("127.0.0.1"), "{name}: the uploader's address, not the claimed one");
    }
    // WebSocket messages, each at the exchange it came with.
    let (ws_local, ws_row) =
        (seeded.ws_exchange, rig.row_of(CaptureKind::Exchange, seeded.ws_exchange).unwrap().unwrap());
    let lm = rig.local.store_handle().read(|s| s.ws_messages(ws_local, None, 100)).unwrap();
    let rm = rig.server.store_handle().read(|s| s.ws_messages(ws_row, None, 100)).unwrap();
    assert_eq!(lm.len(), seeded.ws.len());
    assert_eq!(rm.len(), lm.len(), "every WebSocket message arrived once");
    for (l, r) in lm.iter().zip(&rm) {
        assert!(l.payload == r.payload, "WebSocket payload");
        assert_eq!(
            (l.ts_ms, l.from_client, l.opcode, l.len, l.truncated, l.compressed),
            (r.ts_ms, r.from_client, r.opcode, r.len, r.truncated, r.compressed)
        );
    }
    for id in &seeded.streams {
        let l = rig.local.store_handle().read(|s| s.get_stream(*id)).unwrap().unwrap();
        let row = rig.row_of(CaptureKind::Stream, *id).expect("handled").expect("stored");
        let r = rig.server.store_handle().read(|s| s.get_stream(row)).unwrap().unwrap();
        assert_eq!((&r.host, r.port, r.tls, &r.sni, &r.alpn), (&l.host, l.port, l.tls, &l.sni, &l.alpn));
        assert_eq!((r.start_ms, r.end_ms, r.truncated, &r.ended), (l.start_ms, l.end_ms, l.truncated, &l.ended));
        assert_eq!((r.bytes_to_server, r.bytes_to_client, r.chunks), (l.bytes_to_server, l.bytes_to_client, l.chunks));
        assert_eq!((r.source.as_str(), r.actor_id.as_str()), ("capture", ACTOR));
        let lc = rig.local.store_handle().read(|s| s.stream_chunks(*id, None, 5000, None)).unwrap();
        let rc = rig.server.store_handle().read(|s| s.stream_chunks(row, None, 5000, None)).unwrap();
        assert_eq!(lc.len(), rc.len());
        for (a, b) in lc.iter().zip(&rc) {
            assert!(a.data == b.data, "stream chunk bytes");
            assert_eq!((a.ts_ms, a.to_server, a.len), (b.ts_ms, b.to_server, b.len));
        }
    }
    assert!(!inst.is_empty());
}

// ---- tests -----------------------------------------------------------------------------------------------------------

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_corpus_reads_back_byte_for_byte_from_the_server() {
    let rig = Rig::start().await;
    let seeded = seed_corpus(&rig.local);
    let before = rig.local.capture_sync_status_in(Some(&rig.home.0));
    assert!(!before.configured, "nothing is set up yet");
    save_config(&rig.home.0, &rig.cfg).unwrap();
    let before = rig.local.capture_sync_status_in(Some(&rig.home.0));
    assert!(
        before.configured && before.queue.exchanges == 9 && before.queue.ws_messages == 4 && before.queue.streams == 2
    );
    let o = rig.push().await;
    assert_eq!(o.error, None, "{o:?}");
    // 9 exchanges + 4 messages + 2 streams, none refused, none corrected: the columns the server worked out from the
    // bytes are the ones the recorder wrote.
    assert_eq!((o.stored, o.duplicates, o.server_dropped, o.rejected, o.corrected), (15, 0, 0, 0, 0), "{o:?}");
    assert_eq!(o.skipped_out_of_scope, 0);
    assert_eq!(o.queue.exchanges + o.queue.ws_messages + o.queue.streams, 0);
    assert!(o.batches >= 2, "the 40 MB exchange goes in a request of its own");
    assert_same(&rig, &seeded);
    // The server counts what it holds, and the sync says where it stands.
    assert_eq!(rig.server_exchanges(), 9);
    let status = rig.local.capture_sync_status_in(Some(&rig.home.0));
    assert_eq!(status.state.uploaded, 15);
    assert_eq!((status.state.exchange, status.state.ws_message, status.state.stream), (9, 4, 2));
    assert!(status.state.last_ok_ms.is_some() && status.state.last_error.is_none());
    // Pushing again sends nothing and changes nothing.
    let again = rig.push().await;
    assert_eq!((again.batches, again.stored, again.duplicates), (0, 0, 0), "{again:?}");
    assert_eq!(rig.server_exchanges(), 9);
    // The owner sees who uploaded, and what happened to it.
    let owner = rig.m.session_of(&rig.alice);
    let (status, text) = rig.m.call(&owner, "GET", &rig.url("/capture"), None).await;
    assert_eq!(status, 200, "{text}");
    let info: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(info["settings"]["in_scope_only"], true);
    let source = &info["sources"][0];
    assert_eq!(
        (source["actor"].as_str(), source["stored"].as_u64(), source["rejected"].as_u64()),
        (Some(ACTOR), Some(15), Some(0))
    );
    assert_eq!(source["acked_through"], json!({ "exchange": 9, "ws_message": 4, "stream": 2 }));
    assert_eq!(source["last_addr"], "127.0.0.1");
}

/// A TCP forwarder that lets `cut_after` bytes of the client's request through, and then drops the connection: a laptop
/// that lost its network in the middle of an upload.
async fn cutting_proxy(target: u16, cut_after: usize) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut c, _)) = l.accept().await {
            tokio::spawn(async move {
                let Ok(mut up) = TcpStream::connect(("127.0.0.1", target)).await else { return };
                let (mut buf, mut sent) = (vec![0u8; 8192], 0usize);
                while sent < cut_after {
                    let want = buf.len().min(cut_after - sent);
                    let n = c.read(&mut buf[..want]).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    if up.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                    sent += n;
                }
                let _ = up.flush().await;
                tokio::time::sleep(Duration::from_millis(300)).await;
            });
        }
    });
    port
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_killed_upload_resumes_without_duplicates() {
    let rig = Rig::start().await;
    // 30 exchanges of about 1 KB each: one request of about 33 KB.
    let mut ids = Vec::new();
    for i in 1..=30usize {
        let mut req =
            format!("POST /item/{i} HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 1000\r\n\r\n").into_bytes();
        req.extend_from_slice(&pattern(1000 + i));
        let e = recorded(
            i,
            443,
            "POST",
            &format!("/item/{i}"),
            req,
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
        );
        ids.push(rig.local.store_handle().write(|s| s.insert_exchange(&e)).unwrap());
    }
    // The connection dies a third of the way in.
    let proxy = cutting_proxy(rig.m.port, 12_000).await;
    let cut = CaptureConfig { server: format!("http://127.0.0.1:{proxy}"), ..rig.cfg.clone() };
    let o = rig.local.capture_push(&cut, &PushOptions::default()).await.unwrap();
    assert!(o.error.is_some(), "the client saw no answer: {o:?}");
    // The server kept the records that came whole, once each.
    let mut last = -1;
    for _ in 0..40 {
        tokio::time::sleep(Duration::from_millis(250)).await;
        let n = rig.server_exchanges();
        if n > 0 && n == last {
            break;
        }
        last = n;
    }
    let kept = rig.server_exchanges();
    assert!(kept > 0 && kept < 30, "some records were committed, not all: {kept}");
    // The client did not move its cursor: it did not hear the server.
    let st = rig.local.capture_sync_status_in(Some(&{
        save_config(&rig.home.0, &cut).unwrap();
        rig.home.0.clone()
    }));
    assert_eq!(st.state.exchange, 0);
    assert!(st.state.last_error.is_some());
    assert_eq!(st.queue.exchanges, 30);
    // The next push starts at the cursor and the server skips what it has.
    let o = rig.push().await;
    assert_eq!(o.error, None, "{o:?}");
    assert_eq!(o.duplicates, kept as u64, "what was committed before the cut is recognised, not inserted again");
    assert_eq!(o.stored, 30 - kept as u64);
    assert_eq!(rig.server_exchanges(), 30);
    let paths: Vec<String> = rig
        .server
        .store_handle()
        .read(|s| s.search_exchanges(&HistoryFilter { limit: Some(500), ..Default::default() }))
        .unwrap()
        .into_iter()
        .map(|e| e.path)
        .collect();
    let mut unique = paths.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), 30, "no path twice: {paths:?}");
    for id in ids {
        assert!(rig.row_of(CaptureKind::Exchange, id).flatten().is_some());
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_whose_claimed_summary_differs_from_its_bytes_is_stored_under_the_derived_one() {
    let rig = Rig::start().await;
    let real = b"GET /real?q=1 HTTP/1.1\r\nHost: app.example.test\r\n\r\n";
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    // The client claims another method, path, host, port, status, source, address and a time a day ahead.
    let lie = ExchangeHeader {
        instance: INSTANCE.into(),
        local_id: 1,
        ts_ms: now_ms() + 86_400_000,
        duration_ms: Some(5),
        source: "proxy".into(),
        client_addr: Some("10.1.2.3".into()),
        scheme: "https".into(),
        host: "other.example.org".into(),
        port: 8443,
        method: "DELETE".into(),
        path: "/claimed".into(),
        status: Some(500),
        ..Default::default()
    };
    // Another claims the in-scope host for bytes that say the personal one: the derived host decides the scope.
    let personal = b"GET /secret HTTP/1.1\r\nHost: other.example.org\r\n\r\n";
    let hidden = ExchangeHeader { local_id: 2, host: "app.example.test".into(), path: "/secret".into(), ..lie.clone() };
    // And bytes that are not HTTP at all, claiming the in-scope host: stored with a note, under the claimed host.
    let junk = ExchangeHeader { local_id: 3, ts_ms: now_ms(), ..lie.clone() };
    let junk = ExchangeHeader { host: "app.example.test".into(), ..junk };
    let frames = [
        encode_frame("exchange", &lie, &[Some(real), Some(resp), None, None]).unwrap(),
        encode_frame("exchange", &hidden, &[Some(personal), Some(resp), None, None]).unwrap(),
        encode_frame("exchange", &junk, &[Some(b"\x16\x03\x01 not http at all"), None, None, None]).unwrap(),
    ];
    let p = rig.post(&body_of(&frames)).await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    let r = p.json();
    assert_eq!(
        (r["stored"].as_u64(), r["dropped_out_of_scope"].as_u64(), r["rejected"].as_u64()),
        (Some(2), Some(1), Some(0)),
        "{r}"
    );
    assert_eq!(r["corrected"], 2, "the lie and the junk differ from what the bytes say: {r}");
    assert_eq!(r["clamped_times"], 1, "the day-ahead time of the one that was stored is moved into the window: {r}");
    assert_eq!(r["complete"], true);
    assert_eq!(r["acked_through"][INSTANCE]["exchange"], 3);
    // The row: what the bytes say, the server's stamps, the time clamped.
    let id = rig
        .server
        .store_handle()
        .read(|s| s.capture_origin(ACTOR, INSTANCE, CaptureKind::Exchange, 1))
        .unwrap()
        .unwrap()
        .unwrap();
    let e = rig.server.store_handle().read(|s| s.get_exchange(id)).unwrap().unwrap();
    let s = &e.summary;
    assert_eq!(
        (s.method.as_str(), s.path.as_str(), s.host.as_str(), s.port, s.status),
        ("GET", "/real?q=1", "app.example.test", 443, Some(200))
    );
    assert_eq!(
        (s.source.as_str(), s.actor_id.as_str(), s.client_addr.as_deref()),
        ("capture", ACTOR, Some("127.0.0.1"))
    );
    assert!(s.ts_ms <= now_ms() + 5 * 60_000 + 1000, "a time in the future is clamped: {}", s.ts_ms);
    assert_eq!(e.request, real.to_vec());
    // The one the bytes put out of scope was dropped, whatever the claim said, and is not in the history.
    assert_eq!(
        rig.server.store_handle().read(|s| s.capture_origin(ACTOR, INSTANCE, CaptureKind::Exchange, 2)).unwrap(),
        Some(None)
    );
    // The junk is stored with an error note, the bytes untouched.
    let id = rig
        .server
        .store_handle()
        .read(|s| s.capture_origin(ACTOR, INSTANCE, CaptureKind::Exchange, 3))
        .unwrap()
        .unwrap()
        .unwrap();
    let e = rig.server.store_handle().read(|s| s.get_exchange(id)).unwrap().unwrap();
    assert_eq!(e.request, b"\x16\x03\x01 not http at all".to_vec());
    assert!(e.summary.error.as_deref().unwrap_or("").contains("do not parse as HTTP"), "{:?}", e.summary.error);
    assert_eq!(e.summary.method, "?");
    assert_eq!(rig.server_exchanges(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn out_of_scope_rows_are_dropped_and_counted_and_the_owner_decides_the_setting() {
    // The tester's machine sends everything it recorded; the server's scope drops the personal browsing.
    let rig = Rig::with(limits(), LOCAL_ROE, false).await;
    let mut other = Vec::new();
    for host in ["app.example.test", "other.example.org", "other.example.org"] {
        let req = format!("GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
        let mut e = recorded(1, 443, "GET", "/x", req, Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()));
        e.host = host.into();
        other.push(rig.local.store_handle().write(|s| s.insert_exchange(&e)).unwrap());
    }
    // A message on the personal exchange, and a stream to the personal host.
    let personal = other[1];
    rig.local
        .store_handle()
        .write(|s| {
            s.insert_ws_message(&NewWsMessage {
                exchange_id: personal,
                ts_ms: now_ms(),
                from_client: true,
                opcode: 1,
                len: 2,
                payload: b"hi".to_vec(),
                truncated: false,
                compressed: false,
            })
        })
        .unwrap();
    rig.local
        .store_handle()
        .write(|s| {
            s.record_stream(
                &NewStream {
                    start_ms: now_ms(),
                    host: "other.example.org".into(),
                    port: 443,
                    tls: true,
                    source: "proxy".into(),
                    actor_id: "human:local".into(),
                    ..Default::default()
                },
                vec![NewChunk { ts_ms: now_ms(), to_server: true, len: 1, data: vec![1] }],
                StreamEnd { end_ms: now_ms(), bytes_to_server: 1, ended: "client_closed".into(), ..Default::default() },
            )
        })
        .unwrap();
    let o = rig.push().await;
    assert_eq!(o.error, None, "{o:?}");
    // One exchange stored; two exchanges, the message and the stream dropped and counted.
    assert_eq!((o.stored, o.server_dropped, o.rejected), (1, 4, 0), "{o:?}");
    assert_eq!(rig.server_exchanges(), 1);
    let hits = rig.server.store_handle().read(|s| s.list_exchanges(50, Some("other.example.org"))).unwrap();
    assert!(hits.is_empty(), "the personal browsing is not stored");
    assert_eq!(rig.server.store_handle().read(|s| s.count_streams()).unwrap(), 0);
    // The counts are on the server too, where the owner can see them.
    let owner = rig.m.session_of(&rig.alice);
    let (_, text) = rig.m.call(&owner, "GET", &rig.url("/capture"), None).await;
    let info: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(info["sources"][0]["dropped_out_of_scope"], 4, "{text}");
    // Dropped is dropped: the same rows sent again are recognised and counted as the duplicates they are.
    let dup = rig.post(&body_of(&[simple(&rig.instance(), 1)])).await.json();
    assert_eq!(dup["duplicates"], 1, "{dup}");
    // The owner may keep everything instead (the project's own setting), and then the next rows are stored.
    let (status, text) =
        rig.m.call(&owner, "PUT", &rig.url("/capture"), Some(&json!({ "in_scope_only": false }))).await;
    assert_eq!(status, 200, "{text}");
    let req = b"GET /y HTTP/1.1\r\nHost: other.example.org\r\n\r\n";
    let h = ExchangeHeader { host: "other.example.org".into(), path: "/y".into(), ..header(INSTANCE, 77) };
    let r = rig.post(&body_of(&[encode_frame("exchange", &h, &[Some(req), None, None, None]).unwrap()])).await.json();
    assert_eq!((r["stored"].as_u64(), r["dropped_out_of_scope"].as_u64()), (Some(1), Some(0)), "{r}");
    // A tester cannot change that setting, nor a token.
    let tess = rig.m.user("tess");
    rig.m.member(&rig.project, &rig.alice, &tess, Role::Tester);
    let (status, _) = rig
        .m
        .call(&rig.m.session_of(&tess), "PUT", &rig.url("/capture"), Some(&json!({ "in_scope_only": true })))
        .await;
    assert_eq!(status, 403);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_client_leaves_out_what_its_own_scope_calls_out_when_asked_to() {
    let rig = Rig::with(limits(), LOCAL_ROE_NARROW, true).await;
    for host in ["app.example.test", "other.example.org"] {
        let req = format!("GET /x HTTP/1.1\r\nHost: {host}\r\n\r\n").into_bytes();
        let mut e = recorded(1, 443, "GET", "/x", req, Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()));
        e.host = host.into();
        rig.local.store_handle().write(|s| s.insert_exchange(&e)).unwrap();
    }
    let o = rig.push().await;
    assert_eq!((o.stored, o.skipped_out_of_scope, o.server_dropped), (1, 1, 0), "{o:?}");
    // The personal row never left the machine: the server was not even told about it.
    assert_eq!(rig.row_of(CaptureKind::Exchange, 2), None);
    assert_eq!(rig.server_exchanges(), 1);
    assert_eq!(rig.local.capture_sync_status_in(Some(&rig.home.0)).queue.exchanges, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_capture_token_cannot_read_send_or_change_anything() {
    let rig = Rig::start().await;
    // Something to read, and the rules to leave alone.
    rig.server
        .store_handle()
        .write(|s| {
            s.insert_exchange(&recorded(
                1,
                443,
                "GET",
                "/secret",
                b"GET /secret HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec(),
                None,
            ))
        })
        .unwrap();
    let roe_before = rig.server.store_handle().read(|s| s.get_setting("roe")).unwrap();
    let who = Who::Token(rig.token.clone());
    let attempts: [(&str, &str, Option<Value>); 16] = [
        ("GET", "/exchanges", None),
        ("GET", "/exchanges/1", None),
        ("POST", "/search", Some(json!({ "query": "secret" }))),
        ("GET", "/findings", None),
        ("GET", "/status", None),
        ("GET", "/events", None),
        ("GET", "/roe", None),
        ("PUT", "/roe", Some(json!({ "text": "version: 1" }))),
        (
            "POST",
            "/replay",
            Some(json!({ "scheme": "http", "host": "127.0.0.1", "port": 9, "raw": "GET / HTTP/1.1\r\n\r\n" })),
        ),
        ("POST", "/mcp", Some(json!({ "jsonrpc": "2.0", "id": 1, "method": "tools/list" }))),
        ("GET", "/capture", None),
        ("PUT", "/capture", Some(json!({ "in_scope_only": false }))),
        ("GET", "/tokens", None),
        ("POST", "/tokens", Some(json!({ "kind": "agent", "name": "mine" }))),
        ("GET", "/auth/members", None),
        ("DELETE", "/project", Some(json!({ "confirm_name": "capture" }))),
    ];
    for (method, route, body) in &attempts {
        for path in [rig.url(route), format!("/api/v1{route}")] {
            let (status, text) = rig.m.call(&who, method, &path, body.as_ref()).await;
            assert_eq!(status, 403, "{method} {path}: {text}");
            assert!(!text.contains("secret"), "{method} {path} showed history: {text}");
        }
    }
    let (status, _) = rig.m.call(&who, "GET", "/api/v1/projects", None).await;
    assert_eq!(status, 403, "not even the list of projects");
    // It can do the two things it is for.
    let (status, text) = rig.m.call(&who, "GET", &rig.url("/capture/cursor"), None).await;
    assert_eq!(status, 200, "{text}");
    let cursor: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(cursor["actor"], ACTOR);
    assert_eq!(rig.post(&body_of(&[simple(INSTANCE, 1)])).await.status, 200);
    // Nothing else changed: the rules are the rules, and the one row that was already there is still the only history.
    assert_eq!(rig.server.store_handle().read(|s| s.get_setting("roe")).unwrap(), roe_before);
    assert_eq!(rig.server_exchanges(), 2);
    // It cannot reach another project: the one 404, whatever it asks.
    let other = rig.m.project_with("other", &rig.alice, SERVER_ROE);
    let to = format!("/api/v1/projects/{other}/capture");
    let p = post_raw(rig.m.port, &rig.token, &to, Some(CONTENT_TYPE), &body_of(&[simple(INSTANCE, 2)]), None).await;
    assert_eq!(p.status, 404, "{}", String::from_utf8_lossy(&p.body));
    assert_eq!(rig.m.service(&other).await.store_handle().read(|s| s.count_exchanges()).unwrap(), 0);
    // Other tokens may not upload at all: an agent's is not what a tester recorded, a viewer's capture token reads as a viewer.
    let agent = rig.m.token(&rig.alice, &rig.project, "agent", Role::Tester);
    let p =
        post_raw(rig.m.port, &agent, &rig.url("/capture"), Some(CONTENT_TYPE), &body_of(&[simple(INSTANCE, 3)]), None)
            .await;
    assert_eq!(p.status, 403, "an agent token may not upload captures");
    let vic = rig.m.user("vic");
    rig.m.member(&rig.project, &rig.alice, &vic, Role::Viewer);
    let weak = rig.m.capture_token(&vic, &rig.project, "vic-laptop");
    let p =
        post_raw(rig.m.port, &weak, &rig.url("/capture"), Some(CONTENT_TYPE), &body_of(&[simple(INSTANCE, 4)]), None)
            .await;
    assert_eq!(p.status, 403, "a viewer's capture token cannot store anything");
    assert_eq!(rig.server_exchanges(), 2);
    // A revoked token stops at once.
    let t = rig.m.accounts.list_tokens(&rig.project, None).unwrap().into_iter().find(|t| t.name == "laptop").unwrap();
    rig.m.accounts.revoke_token(CONSOLE, &t.id).unwrap();
    let p = rig.post(&body_of(&[simple(INSTANCE, 5)])).await;
    assert_eq!(p.status, 401);
    assert_eq!(rig.server_exchanges(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn offline_for_an_hour_then_catch_up() {
    let rig = Rig::start().await;
    let hour_ago = now_ms() - 3_600_000;
    let mut ids = Vec::new();
    for i in 0..20usize {
        let req = format!("GET /offline/{i} HTTP/1.1\r\nHost: app.example.test\r\n\r\n").into_bytes();
        let mut e = recorded(
            i,
            443,
            "GET",
            &format!("/offline/{i}"),
            req,
            Some(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
        );
        e.ts_ms = hour_ago + (i as i64) * 1000;
        ids.push(rig.local.store_handle().write(|s| s.insert_exchange(&e)).unwrap());
    }
    // The server is not there: a port nothing listens on.
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    let away = CaptureConfig { server: format!("http://127.0.0.1:{dead}"), ..rig.cfg.clone() };
    save_config(&rig.home.0, &away).unwrap();
    let o = rig.local.capture_push(&away, &PushOptions::default()).await.unwrap();
    assert!(o.error.as_deref().unwrap_or("").contains("cannot reach the server"), "{o:?}");
    assert_eq!(o.stored, 0);
    let st = rig.local.capture_sync_status_in(Some(&rig.home.0));
    assert_eq!((st.queue.exchanges, st.state.exchange), (20, 0), "everything is still waiting, in the local project");
    assert!(st.state.last_error.is_some() && st.state.last_error_ms.is_some());
    assert_eq!(rig.server_exchanges(), 0);
    // The process is restarted meanwhile: the local project is the buffer, nothing else is needed.
    let path = rig.dir.0.join("local.pmproj");
    drop(rig.local.clone());
    let local = {
        let svc = open_local(&path, LOCAL_ROE);
        assert_eq!(svc.capture_sync_status_in(Some(&rig.home.0)).queue.exchanges, 20);
        svc
    };
    // Back online: one push catches up, with the recorded times kept (an hour old is inside the window).
    save_config(&rig.home.0, &rig.cfg).unwrap();
    let o = local.capture_push(&rig.cfg, &PushOptions::default()).await.unwrap();
    assert_eq!(o.error, None, "{o:?}");
    assert_eq!((o.stored, o.duplicates, o.rejected), (20, 0, 0));
    for (i, id) in ids.iter().enumerate() {
        let inst = local.capture_instance().unwrap();
        let row = rig
            .server
            .store_handle()
            .read(|s| s.capture_origin(ACTOR, &inst, CaptureKind::Exchange, *id))
            .unwrap()
            .unwrap()
            .unwrap();
        let e = rig.server.store_handle().read(|s| s.get_exchange(row)).unwrap().unwrap();
        assert_eq!(e.summary.ts_ms, hour_ago + (i as i64) * 1000, "the time it was recorded, not the time it arrived");
    }
    let st = local.capture_sync_status_in(Some(&rig.home.0));
    assert_eq!((st.queue.exchanges, st.state.last_error), (0, None));
    // And what comes next goes the same way, incrementally.
    let req = b"GET /later HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec();
    local.store_handle().write(|s| s.insert_exchange(&recorded(99, 443, "GET", "/later", req, None))).unwrap();
    let o = local.capture_push(&rig.cfg, &PushOptions::default()).await.unwrap();
    assert_eq!((o.stored, o.duplicates), (1, 0), "{o:?}");
    assert_eq!(rig.server_exchanges(), 21);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_background_sync_pushes_new_rows_and_backs_off_while_the_server_is_away() {
    let rig = Rig::start().await;
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    save_config(&rig.home.0, &CaptureConfig { server: format!("http://127.0.0.1:{dead}"), ..rig.cfg.clone() }).unwrap();
    let cancel = pm_service::CancelToken::new();
    let task = rig.local.spawn_capture_sync(rig.home.0.clone(), cancel.clone()).expect("a local project runs the sync");
    for i in 0..5usize {
        let req = format!("GET /bg/{i} HTTP/1.1\r\nHost: app.example.test\r\n\r\n").into_bytes();
        rig.local
            .store_handle()
            .write(|s| s.insert_exchange(&recorded(i, 443, "GET", &format!("/bg/{i}"), req, None)))
            .unwrap();
    }
    // The server is away: the task notes the error and keeps the rows.
    let mut errored = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if rig.local.capture_sync_status_in(Some(&rig.home.0)).state.last_error.is_some() {
            errored = true;
            break;
        }
    }
    assert!(errored, "the sync did not report the server being away");
    assert_eq!(rig.server_exchanges(), 0);
    assert_eq!(rig.local.capture_sync_status_in(Some(&rig.home.0)).queue.exchanges, 5);
    // The server is back (the configuration is read again each time): the rows arrive without anyone doing anything.
    save_config(&rig.home.0, &rig.cfg).unwrap();
    let mut arrived = false;
    for _ in 0..120 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if rig.server_exchanges() == 5 {
            arrived = true;
            break;
        }
    }
    assert!(arrived, "the rows did not catch up: {}", rig.server_exchanges());
    // New rows follow, a moment after they are recorded.
    let req = b"GET /bg/new HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec();
    rig.local.store_handle().write(|s| s.insert_exchange(&recorded(50, 443, "GET", "/bg/new", req, None))).unwrap();
    let mut followed = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(500)).await;
        if rig.server_exchanges() == 6 {
            followed = true;
            break;
        }
    }
    assert!(followed, "a new row was not pushed");
    // The client records the answer a moment after the server has the row.
    let mut st = rig.local.capture_sync_status_in(Some(&rig.home.0));
    for _ in 0..40 {
        if st.queue.exchanges == 0 && st.state.last_error.is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
        st = rig.local.capture_sync_status_in(Some(&rig.home.0));
    }
    assert_eq!((st.queue.exchanges, st.state.last_error), (0, None));
    // Switched off, it sends nothing; the configuration can be forgotten.
    save_config(&rig.home.0, &CaptureConfig { enabled: false, ..rig.cfg.clone() }).unwrap();
    let req = b"GET /bg/off HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec();
    rig.local.store_handle().write(|s| s.insert_exchange(&recorded(51, 443, "GET", "/bg/off", req, None))).unwrap();
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_eq!(rig.server_exchanges(), 6, "off means off");
    assert!(clear_config(&rig.home.0).unwrap());
    assert!(!clear_config(&rig.home.0).unwrap());
    assert!(load_config(&rig.home.0).unwrap().is_none());
    cancel.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await.expect("the task ends with its token");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_over_its_limit_is_refused_whole_and_reported() {
    let rig = Rig::with(HostLimits { max_capture_record: 50_000, ..limits() }, LOCAL_ROE, true).await;
    // One record of 100 KB (over the record limit) between two small ones: refused whole, reported, the others stored.
    let mut big_req = b"POST /big HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 100000\r\n\r\n".to_vec();
    big_req.extend_from_slice(&pattern(100_000));
    let big = encode_frame("exchange", &header(INSTANCE, 2), &[Some(&big_req), None, None, None]).unwrap();
    let p = rig.post(&body_of(&[simple(INSTANCE, 1), big, simple(INSTANCE, 3)])).await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    let r = p.json();
    assert_eq!((r["stored"].as_u64(), r["rejected"].as_u64()), (Some(2), Some(1)), "{r}");
    assert!(r["rejections"][0]["reason"].as_str().unwrap().contains("refused whole, not cut"), "{r}");
    assert_eq!(r["rejections"][0]["local_id"], 2);
    // The refusal is final: the uploader's cursor moves past it (it is acknowledged, never stored).
    assert_eq!(r["acked_through"][INSTANCE]["exchange"], 3);
    assert_eq!(rig.server_exchanges(), 2);
    assert!(rig.server.store_handle().read(|s| s.list_exchanges(10, None)).unwrap().iter().all(|e| e.path != "/big"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_over_the_batch_limit_is_cut_at_the_record_that_goes_over_it() {
    let rig = Rig::with(HostLimits { max_capture_batch: 10_000, ..limits() }, LOCAL_ROE, true).await;
    // Several records over the batch limit: the request is cut at the record that goes over it, with a 413; the ones
    // before it stay.
    let mut frames = Vec::new();
    for id in 10..14 {
        let mut req =
            format!("POST /b{id} HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 4000\r\n\r\n").into_bytes();
        req.extend_from_slice(&pattern(4000));
        frames.push(encode_frame("exchange", &header(INSTANCE, id), &[Some(&req), None, None, None]).unwrap());
    }
    let p = rig.post(&body_of(&frames)).await;
    assert_eq!(p.status, 413, "{}", String::from_utf8_lossy(&p.body));
    let r = p.json();
    assert_eq!(r["code"], "capture_batch_too_large");
    assert_eq!(r["complete"], false);
    let stored = r["stored"].as_u64().unwrap();
    assert!((1..4).contains(&stored), "the records within the limit were stored: {r}");
    // A single record bigger than the batch limit (but within the record limit) is fine on its own.
    let mut one = b"POST /one HTTP/1.1\r\nHost: app.example.test\r\nContent-Length: 20000\r\n\r\n".to_vec();
    one.extend_from_slice(&pattern(20_000));
    let p = rig
        .post(&body_of(&[encode_frame("exchange", &header(INSTANCE, 20), &[Some(&one), None, None, None]).unwrap()]))
        .await;
    assert_eq!(p.status, 200);
    assert_eq!(p.json()["stored"], 1);
    // A declared length far beyond a record is refused before it is read.
    let p = post_raw(rig.m.port, &rig.token, &rig.url("/capture"), Some(CONTENT_TYPE), b"", Some(1 << 30)).await;
    assert_eq!(p.status, 413);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_token_has_a_rate_and_past_it_the_upload_stops_with_a_retry_time() {
    let rig = Rig::with(HostLimits { capture_records_per_min: 5, ..limits() }, LOCAL_ROE, true).await;
    let frames: Vec<Vec<u8>> = (1..=20).map(|i| simple(INSTANCE, i)).collect();
    let p = rig.post(&body_of(&frames)).await;
    assert_eq!(p.status, 429, "{}", String::from_utf8_lossy(&p.body));
    let retry: u64 = p.header("retry-after").expect("a retry time").parse().unwrap();
    assert!(retry >= 1);
    let r = p.json();
    assert_eq!(r["code"], "capture_rate_limited");
    assert_eq!((r["stored"].as_u64(), r["complete"].as_bool()), (Some(5), Some(false)), "{r}");
    assert_eq!(r["stopped"], "rate_limited");
    // What was stored stays; the cursor says how far the server got, so the client resumes after it.
    assert_eq!(r["acked_through"][INSTANCE]["exchange"], 5);
    assert_eq!(rig.server_exchanges(), 5);
    // The next request, at once, gets nothing through.
    let p = rig.post(&body_of(&[simple(INSTANCE, 6)])).await;
    assert_eq!(p.status, 429);
    assert_eq!(rig.server_exchanges(), 5);
    // The client backs off: it reads the answer as a failure that waiting mends (not a fatal one), with the time, and
    // its rows stay queued in the local project.
    for i in 0..3usize {
        let req = format!("GET /rate/{i} HTTP/1.1\r\nHost: app.example.test\r\n\r\n").into_bytes();
        rig.local
            .store_handle()
            .write(|s| s.insert_exchange(&recorded(i, 443, "GET", &format!("/rate/{i}"), req, None)))
            .unwrap();
    }
    let o = rig.push().await;
    assert!(o.error.as_deref().unwrap_or("").contains("rate limit"), "{o:?}");
    assert!(o.retry_after_secs.is_some_and(|s| s >= 1) && !o.fatal, "{o:?}");
    assert_eq!((o.stored, o.queue.exchanges), (0, 3));
    assert_eq!(rig.server_exchanges(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_project_answers_507_and_the_client_stops_asking() {
    let rig = Rig::start().await;
    // Fill the project until 10% of it is room, as the lifecycle test does.
    for i in 0..8usize {
        let mut req = b"POST /pad HTTP/1.1\r\nHost: app.example.test\r\n\r\n".to_vec();
        req.extend((0..300_000usize).map(|k| ((k * (i + 3)) % 253) as u8 ^ (k >> 8) as u8));
        rig.server.store_handle().write(|s| s.insert_exchange(&recorded(i, 443, "POST", "/pad", req, None))).unwrap();
    }
    let used = rig.server.storage_used().unwrap();
    let quota = used + used / 10;
    rig.m.accounts.set_project_max_bytes(CONSOLE, &rig.project, i64::try_from(quota).unwrap()).unwrap();
    rig.m.host.check_storage().await;
    // The tester's rows are noise, so they do not compress away.
    for i in 0..60usize {
        let mut req = format!("POST /cap/{i} HTTP/1.1\r\nHost: app.example.test\r\n\r\n").into_bytes();
        req.extend((0..40_000usize).map(|k| ((k * (i + 11)) % 251) as u8 ^ (k >> 7) as u8 ^ (i as u8)));
        rig.local
            .store_handle()
            .write(|s| s.insert_exchange(&recorded(i, 443, "POST", &format!("/cap/{i}"), req, None)))
            .unwrap();
    }
    let o = rig.push().await;
    assert!(o.fatal, "a full project will not mend by asking again soon: {o:?}");
    assert!(o.error.as_deref().unwrap_or("").contains("full"), "{o:?}");
    assert!(o.queue.exchanges > 0, "what did not fit is still waiting locally");
    assert!(rig.server.storage_used().unwrap() <= quota, "the file stays within its quota");
    // Reading still works, and the owner may raise the quota: the rest catches up.
    let owner = rig.m.session_of(&rig.alice);
    let (status, _) = rig.m.call(&owner, "GET", &rig.url("/exchanges"), None).await;
    assert_eq!(status, 200);
    let admin = rig.m.session_of(&rig.m.admin);
    let (status, text) = rig
        .m
        .call(
            &admin,
            "PUT",
            &format!("/api/v1/admin/projects/{}/quota", rig.project),
            Some(&json!({ "max_bytes": 1u64 << 30 })),
        )
        .await;
    assert_eq!(status, 200, "{text}");
    let o = rig.push().await;
    assert_eq!(o.error, None, "{o:?}");
    assert_eq!(o.queue.exchanges, 0);
    assert_eq!(rig.server_exchanges(), 8 + 60);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn bodies_that_are_not_what_they_say_are_refused_and_what_is_whole_is_kept() {
    let rig = Rig::start().await;
    // Not a capture body.
    let p = post_raw(rig.m.port, &rig.token, &rig.url("/capture"), Some("application/json"), b"{}", None).await;
    assert_eq!(p.status, 415);
    let p = post_raw(rig.m.port, &rig.token, &rig.url("/capture"), None, b"x", None).await;
    assert_eq!(p.status, 415);
    // Bad magic.
    let p = rig.post(b"NOTMAGIC and then some").await;
    assert_eq!(p.status, 400);
    assert_eq!(p.json()["code"], "bad_capture_body");
    // An empty upload is a valid upload of nothing.
    let p = rig.post(MAGIC).await;
    assert_eq!((p.status, p.json()["complete"].as_bool()), (200, Some(true)));
    // A body cut in the middle of a record keeps the whole records before it.
    let mut cut = body_of(&[simple(INSTANCE, 1), simple(INSTANCE, 2), simple(INSTANCE, 3)]);
    cut.truncate(cut.len() - 20);
    let p = rig.post(&cut).await;
    assert_eq!(p.status, 400);
    let r = p.json();
    assert_eq!((r["stored"].as_u64(), r["code"].as_str()), (Some(2), Some("bad_capture_body")), "{r}");
    assert_eq!(r["acked_through"][INSTANCE]["exchange"], 2);
    // An unknown kind, a header that cannot be read, a bad instance and a message of an exchange never sent are refused
    // one by one, and the records around them are stored.
    let weird = encode_frame("telemetry", &json!({ "instance": INSTANCE, "local_id": 4 }), &[Some(b"zz")]).unwrap();
    let no_instance =
        encode_frame("exchange", &json!({ "local_id": 5 }), &[Some(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")]).unwrap();
    let short = encode_frame(
        "exchange",
        &json!({ "instance": "x", "local_id": 6 }),
        &[Some(b"GET / HTTP/1.1\r\nHost: a\r\n\r\n")],
    )
    .unwrap();
    let orphan = encode_frame(
        "ws_message",
        &WsHeader {
            instance: INSTANCE.into(),
            local_id: 1,
            exchange_local_id: 999,
            ts_ms: now_ms(),
            opcode: 1,
            len: 1,
            ..Default::default()
        },
        &[Some(b"x")],
    )
    .unwrap();
    let no_scheme = encode_frame(
        "exchange",
        &ExchangeHeader { scheme: "ftp".into(), ..header(INSTANCE, 7) },
        &[Some(b"GET / HTTP/1.1\r\nHost: app.example.test\r\n\r\n")],
    )
    .unwrap();
    let p = rig
        .post(&body_of(&[weird, simple(INSTANCE, 8), no_instance, short, orphan, no_scheme, simple(INSTANCE, 9)]))
        .await;
    assert_eq!(p.status, 200, "{}", String::from_utf8_lossy(&p.body));
    let r = p.json();
    assert_eq!((r["stored"].as_u64(), r["rejected"].as_u64()), (Some(2), Some(5)), "{r}");
    assert_eq!(rig.server_exchanges(), 4, "two before, two now");
    let reasons: String = r["rejections"]
        .as_array()
        .unwrap()
        .iter()
        .map(|x| x["reason"].as_str().unwrap().to_string())
        .collect::<Vec<_>>()
        .join("|");
    for want in ["unknown record kind", "cannot be read", "instance id", "never uploaded", "scheme"] {
        assert!(reasons.contains(want), "{want:?} not in {reasons}");
    }
    // Two records with the same local id from one uploader: the second is a duplicate, not a second row.
    let p = rig.post(&body_of(&[simple(INSTANCE, 8), simple(INSTANCE, 8)])).await;
    assert_eq!(p.json()["duplicates"], 2);
    assert_eq!(rig.server_exchanges(), 4);
    // The same local id from another instance is another record.
    let p = rig.post(&body_of(&[simple("pmi-test-instance-0002", 8)])).await;
    assert_eq!(p.json()["stored"], 1);
    // And a record is the token's: another capture token with the same instance and id is not a duplicate of it.
    let second = rig.m.capture_token(&rig.alice, &rig.project, "desktop");
    let p =
        post_raw(rig.m.port, &second, &rig.url("/capture"), Some(CONTENT_TYPE), &body_of(&[simple(INSTANCE, 8)]), None)
            .await;
    assert_eq!(p.json()["stored"], 1);
    assert_eq!(rig.server_exchanges(), 6);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn teammates_see_uploaded_rows_as_events_and_the_cursor_says_where_a_token_stands() {
    let rig = Rig::start().await;
    let mut events = rig.server.subscribe();
    let p = rig.post(&body_of(&[simple(INSTANCE, 1), simple(INSTANCE, 2), simple(INSTANCE, 3)])).await;
    assert_eq!(p.status, 200);
    let mut seen = 0;
    while let Ok(Some(d)) = tokio::time::timeout(Duration::from_secs(2), events.recv()).await {
        if let Delivery::Event(p) = d
            && let Event::ExchangeRecorded { host, .. } = p.event
        {
            assert_eq!(host, "app.example.test");
            seen += 1;
            if seen == 3 {
                break;
            }
        }
    }
    assert_eq!(seen, 3, "an `exchanges` event is published for each row after the batch commits");
    // The cursor, as the token reads it.
    let who = Who::Token(rig.token.clone());
    let (status, text) = rig.m.call(&who, "GET", &rig.url(&format!("/capture/cursor?instance={INSTANCE}")), None).await;
    assert_eq!(status, 200, "{text}");
    let v: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(v["instances"][INSTANCE], json!({ "exchange": 3, "ws_message": 0, "stream": 0 }));
    // An instance it never used is zero, not an error; a malformed one is an error.
    let (_, text) = rig.m.call(&who, "GET", &rig.url("/capture/cursor?instance=pmi-never-used-0000"), None).await;
    assert_eq!(serde_json::from_str::<Value>(&text).unwrap()["instances"]["pmi-never-used-0000"]["exchange"], 0);
    let (status, _) = rig.m.call(&who, "GET", &rig.url("/capture/cursor?instance=x"), None).await;
    assert_eq!(status, 400);
    // A stream and a WebSocket message through the frames, read back through the history API by a person.
    let sh = StreamHeader {
        instance: INSTANCE.into(),
        local_id: 1,
        start_ms: now_ms(),
        end_ms: Some(now_ms()),
        host: "app.example.test".into(),
        port: 5432,
        tls: true,
        bytes_to_server: 3,
        ended: "client_closed".into(),
        chunks: vec![ChunkHeader { ts_ms: now_ms(), to_server: true, len: 3, stored_len: 3 }],
        ..Default::default()
    };
    let stream = encode_frame("stream", &sh, &[Some(&[0xde, 0xad, 0xbe])]).unwrap();
    let p = rig.post(&body_of(&[stream])).await;
    assert_eq!(p.json()["stored"], 1);
    let owner = rig.m.session_of(&rig.alice);
    let (status, text) = rig.m.call(&owner, "GET", &rig.url("/streams"), None).await;
    assert_eq!(status, 200, "{text}");
    assert!(text.contains("app.example.test") && text.contains(ACTOR), "{text}");
}

// ---- F-35: the wire instance names the machine as well as the project ------------------------------------------------

const EXCHANGE_OK: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";

/// `ids` of `tag` rows in a local project: the same local ids and different content in two copies of a project file.
fn add_rows(svc: &Arc<Service>, tag: &str, ids: std::ops::RangeInclusive<usize>) {
    for i in ids {
        let req = format!("GET /{tag}/{i} HTTP/1.1\r\nHost: app.example.test\r\n\r\n").into_bytes();
        let e = recorded(i, 443, "GET", &format!("/{tag}/{i}"), req, Some(EXCHANGE_OK.to_vec()));
        svc.store_handle().write(|s| s.insert_exchange(&e)).unwrap();
    }
}

/// A copy of the project file (the same project instance id, its own rows) opened by another service.
fn copy_of(name: &str, project_instance: &str) -> (Arc<Service>, TempDir) {
    let dir = TempDir::new(name);
    let svc = open_local(&dir.0.join("copy.pmproj"), LOCAL_ROE);
    svc.store_handle().write(|s| s.set_setting("capture_instance", project_instance)).unwrap();
    (svc, dir)
}

#[cfg(unix)]
fn mode_of(p: &Path) -> u32 {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_copies_of_one_project_file_on_two_machines_both_upload_fully() {
    let rig = Rig::start().await;
    rig.local.use_capture_home(&rig.home.0);
    add_rows(&rig.local, "a", 1..=5);
    let a = rig.instance();
    let (project_instance, machine_a) = a.split_once('_').expect("a home gives the instance a machine id");
    // The same project file copied to a second machine: same project instance, same local ids, other rows.
    let home_b = TempDir::new("capture-home-b");
    let (copy, _dir) = copy_of("capture-local-b", project_instance);
    copy.use_capture_home(&home_b.0);
    add_rows(&copy, "b", 1..=5);
    let b = copy.capture_instance().unwrap();
    assert_ne!(a, b, "a copy on another machine is another origin");
    assert!(b.starts_with(&format!("{project_instance}_")) && !b.ends_with(machine_a));
    // Same token on both machines: every row of both copies is stored.
    let (oa, ob) = (rig.push().await, copy.capture_push(&rig.cfg, &PushOptions::default()).await.unwrap());
    assert_eq!((oa.error, oa.stored, oa.duplicates), (None, 5, 0));
    assert_eq!(
        (ob.error, ob.stored, ob.duplicates),
        (None, 5, 0),
        "the second copy's rows are not taken for duplicates"
    );
    assert_eq!(rig.server_exchanges(), 10);
    // The machine id is made once, 0600, beside capture.json (not in the project file), and is stable.
    let file = pm_service::capture_sync::machine_id_path(&rig.home.0);
    assert_eq!(std::fs::read_to_string(&file).unwrap().trim(), machine_a);
    #[cfg(unix)]
    assert_eq!(mode_of(&file), 0o600);
    assert_eq!(rig.instance(), a);
    // It names the machine, not the setup: clearing capture.json keeps it.
    save_config(&rig.home.0, &rig.cfg).unwrap();
    pm_service::capture_sync::clear_config(&rig.home.0).unwrap();
    assert_eq!(pm_service::capture_sync::machine_id(&rig.home.0).unwrap(), machine_a);
    // A damaged file is reported, never silently replaced (the next upload would start a new origin).
    std::fs::write(&file, "not an id").unwrap();
    assert!(rig.local.capture_instance().is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn without_a_machine_id_two_copies_under_one_token_still_collide() {
    // The control for the test above: an embedded service with no home folder keeps the plain project instance, which
    // is what every upload used before F-35 was fixed. Two copies then share an origin and the second loses its rows.
    let rig = Rig::start().await;
    add_rows(&rig.local, "a", 1..=5);
    let project_instance = rig.instance();
    assert!(!project_instance.contains('_'));
    let (copy, _dir) = copy_of("capture-local-c", &project_instance);
    add_rows(&copy, "b", 1..=5);
    assert_eq!(rig.push().await.stored, 5);
    let o = copy.capture_push(&rig.cfg, &PushOptions::default()).await.unwrap();
    assert_eq!((o.stored, o.duplicates), (0, 5));
    assert_eq!(rig.server_exchanges(), 5);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_upload_resumed_after_the_upgrade_does_not_duplicate_and_a_second_machine_starts_clean() {
    let rig = Rig::start().await;
    // Before the upgrade: uploads went under the plain project instance.
    add_rows(&rig.local, "u", 1..=5);
    let legacy = rig.instance();
    assert!(!legacy.contains('_'));
    assert_eq!(rig.push().await.stored, 5);
    let old_row = rig.row_of(CaptureKind::Exchange, 3).expect("handled").expect("stored");
    // After the upgrade the same project file runs with a home folder. Its cursor is lost (a crash after the server
    // had answered, a restored backup): it sends from the start, with two new rows at the end.
    let (again, _dir) = copy_of("capture-local-d", &legacy);
    add_rows(&again, "u", 1..=5);
    add_rows(&again, "new", 6..=7);
    again.use_capture_home(&rig.home.0);
    let wire = again.capture_instance().unwrap();
    assert!(wire.starts_with(&format!("{legacy}_")));
    let o = again.capture_push(&rig.cfg, &PushOptions::default()).await.unwrap();
    assert_eq!(
        (o.error, o.stored, o.duplicates),
        (None, 2, 5),
        "what was uploaded before is recognised, not sent again"
    );
    assert_eq!(rig.server_exchanges(), 7);
    // The old instance's history moved to the new one (one origin per machine; the old name is gone).
    let (row, gone) = rig
        .server
        .store_handle()
        .read(|s| {
            Ok::<_, anyhow::Error>((
                s.capture_origin(ACTOR, &wire, CaptureKind::Exchange, 3)?,
                s.capture_origin(ACTOR, &legacy, CaptureKind::Exchange, 3)?,
            ))
        })
        .unwrap();
    assert_eq!((row, gone), (Some(Some(old_row)), None));
    let marks = rig.server.store_handle().read(|s| s.capture_marks(Some(ACTOR), None)).unwrap();
    assert!(marks.iter().all(|m| m.instance == wire), "{marks:?}");
    // A copy of the project file on a second machine, with the same token, finds nothing to claim: it starts clean and
    // stores everything it has (none of it is taken for one of the first machine's rows).
    let home_b = TempDir::new("capture-home-e");
    let (other, _dir2) = copy_of("capture-local-e", &legacy);
    add_rows(&other, "other", 1..=3);
    other.use_capture_home(&home_b.0);
    let o = other.capture_push(&rig.cfg, &PushOptions::default()).await.unwrap();
    assert_eq!((o.error, o.stored, o.duplicates), (None, 3, 0));
    assert_eq!(rig.server_exchanges(), 10);
}
