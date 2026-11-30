//! `Store::capture_commit` (ADR-0023 step 7): what a project server keeps of an upload, and how a retry is recognised.

use pm_store::{
    CaptureBody, CaptureKind, CaptureRecord, CaptureResult, NewChunk, NewExchange, NewStream, NewWsMessage, Store,
    StreamEnd,
};

const A: &str = "capture:laptop";

fn exchange(path: &str) -> NewExchange {
    NewExchange {
        ts_ms: 1,
        source: "capture".into(),
        actor_id: A.into(),
        scheme: "https".into(),
        host: "app.test".into(),
        port: 443,
        method: "GET".into(),
        path: path.into(),
        status: Some(200),
        request: format!("GET {path} HTTP/1.1\r\nHost: app.test\r\n\r\n\u{0}\u{ff}").into_bytes(),
        response: Some(b"HTTP/1.1 200 OK\r\n\r\n\xff\xfe".to_vec()),
        ..Default::default()
    }
}

fn rec(instance: &str, id: i64, body: CaptureBody) -> CaptureRecord {
    CaptureRecord { instance: instance.into(), local_id: id, body, corrected: false }
}

fn ws(payload: &[u8]) -> NewWsMessage {
    NewWsMessage {
        exchange_id: 0,
        ts_ms: 2,
        from_client: true,
        opcode: 2,
        len: payload.len() as u64,
        payload: payload.to_vec(),
        truncated: false,
        compressed: false,
    }
}

fn stream() -> (NewStream, Vec<NewChunk>, StreamEnd) {
    (
        NewStream {
            start_ms: 1,
            host: "app.test".into(),
            port: 5432,
            tls: true,
            source: "capture".into(),
            actor_id: A.into(),
            ..Default::default()
        },
        vec![NewChunk { ts_ms: 2, to_server: true, len: 3, data: vec![0, 255, 1] }],
        StreamEnd { end_ms: 3, bytes_to_server: 3, ended: "client_closed".into(), ..Default::default() },
    )
}

#[test]
fn a_batch_is_stored_once_and_a_retry_inserts_nothing() {
    let mut s = Store::open_in_memory().unwrap();
    let (st, chunks, end) = stream();
    let batch = vec![
        rec("i1", 1, CaptureBody::Exchange(Box::new(exchange("/a")))),
        rec("i1", 2, CaptureBody::Exchange(Box::new(exchange("/b")))),
        rec("i1", 1, CaptureBody::WsMessage { exchange_local_id: 2, message: ws(b"\xff\x00") }),
        rec("i1", 1, CaptureBody::Stream { stream: st, chunks, end }),
    ];
    let first = s.capture_commit(A, &batch, 1000, Some("203.0.113.9")).unwrap();
    assert!(matches!(
        first.as_slice(),
        [CaptureResult::Stored(_), CaptureResult::Stored(_), CaptureResult::Stored(_), CaptureResult::Stored(_)]
    ));
    assert_eq!(s.count_exchanges().unwrap(), 2);
    // Sent again (a retry after a timeout): every record is a duplicate of the row it became.
    let again = s.capture_commit(A, &batch, 2000, Some("203.0.113.9")).unwrap();
    for (a, b) in first.iter().zip(&again) {
        let CaptureResult::Stored(id) = a else { panic!() };
        assert_eq!(*b, CaptureResult::Duplicate(Some(*id)));
    }
    assert_eq!(s.count_exchanges().unwrap(), 2);
    assert_eq!(s.count_streams().unwrap(), 1);
    let CaptureResult::Stored(b_id) = first[1] else { panic!() };
    assert_eq!(s.ws_message_count(b_id).unwrap(), 1, "the message went to the exchange its local id named");
    // The bytes are the bytes.
    let e = s.get_exchange(b_id).unwrap().unwrap();
    assert_eq!(e.request, exchange("/b").request);
    assert_eq!(e.response, exchange("/b").response);
    // The marks: where the uploader is, what happened.
    let marks = s.capture_marks(Some(A), Some("i1")).unwrap();
    let get = |k: CaptureKind| marks.iter().find(|m| m.kind == k).unwrap();
    assert_eq!(
        (get(CaptureKind::Exchange).high, get(CaptureKind::Exchange).stored, get(CaptureKind::Exchange).duplicates),
        (2, 2, 2)
    );
    assert_eq!((get(CaptureKind::WsMessage).high, get(CaptureKind::Stream).high), (1, 1));
    assert_eq!((get(CaptureKind::Exchange).first_at, get(CaptureKind::Exchange).last_at), (1000, 2000));
    assert_eq!(get(CaptureKind::Exchange).last_addr.as_deref(), Some("203.0.113.9"));
    // Another token, or another instance, with the same ids is another uploader.
    let other = s.capture_commit("capture:desktop", &batch[..1], 3000, None).unwrap();
    assert!(matches!(other[0], CaptureResult::Stored(_)));
    let inst =
        s.capture_commit(A, &[rec("i2", 1, CaptureBody::Exchange(Box::new(exchange("/c"))))], 3000, None).unwrap();
    assert!(matches!(inst[0], CaptureResult::Stored(_)));
    assert_eq!(s.count_exchanges().unwrap(), 4);
}

#[test]
fn dropped_and_refused_records_are_remembered_or_counted_without_a_row() {
    let mut s = Store::open_in_memory().unwrap();
    let r = s
        .capture_commit(
            A,
            &[
                rec("i1", 5, CaptureBody::Dropped(CaptureKind::Exchange)),
                rec("i1", 1, CaptureBody::WsMessage { exchange_local_id: 5, message: ws(b"x") }),
                rec("i1", 2, CaptureBody::WsMessage { exchange_local_id: 404, message: ws(b"y") }),
                rec("i1", 3, CaptureBody::Rejected(CaptureKind::Stream)),
            ],
            10,
            None,
        )
        .unwrap();
    assert_eq!(r, [CaptureResult::Dropped, CaptureResult::Dropped, CaptureResult::Rejected, CaptureResult::Rejected]);
    assert_eq!(s.count_exchanges().unwrap(), 0);
    // A dropped record is handled once: sent again it is a duplicate, with no row.
    assert_eq!(s.capture_origin(A, "i1", CaptureKind::Exchange, 5).unwrap(), Some(None));
    let again = s.capture_commit(A, &[rec("i1", 5, CaptureBody::Dropped(CaptureKind::Exchange))], 11, None).unwrap();
    assert_eq!(again, [CaptureResult::Duplicate(None)]);
    // A refused record or an orphaned message leaves no origin (nothing to resume), but the high-water mark moves past
    // a refused one: the uploader's cursor may go on.
    assert_eq!(s.capture_origin(A, "i1", CaptureKind::Stream, 3).unwrap(), None);
    assert_eq!(s.capture_origin(A, "i1", CaptureKind::WsMessage, 2).unwrap(), None);
    let marks = s.capture_marks(Some(A), None).unwrap();
    let get = |k: CaptureKind| marks.iter().find(|m| m.kind == k).unwrap();
    assert_eq!((get(CaptureKind::Stream).high, get(CaptureKind::Stream).rejected), (3, 1));
    assert_eq!((get(CaptureKind::WsMessage).dropped, get(CaptureKind::WsMessage).rejected), (1, 1));
    assert_eq!((get(CaptureKind::Exchange).dropped, get(CaptureKind::Exchange).duplicates), (1, 1));
}

#[test]
fn a_batch_that_cannot_be_stored_leaves_nothing_behind() {
    let mut s = Store::open_in_memory().unwrap();
    // The batch's third record cannot be stored: the limit is a few pages, the record is far larger.
    let used = s.page_stats().unwrap().used_bytes();
    s.set_max_bytes(Some(used + 64 * 1024)).unwrap();
    let mut big = exchange("/big");
    big.request = (0..2_000_000u32).map(|i| (i.wrapping_mul(2654435761) >> 13) as u8).collect();
    let batch = vec![
        rec("i1", 1, CaptureBody::Exchange(Box::new(exchange("/a")))),
        rec("i1", 2, CaptureBody::Exchange(Box::new(exchange("/b")))),
        rec("i1", 3, CaptureBody::Exchange(Box::new(big))),
    ];
    let err = s.capture_commit(A, &batch, 1, None).unwrap_err();
    assert!(pm_store::is_storage_full(&err), "{err:#}");
    assert_eq!(s.count_exchanges().unwrap(), 0, "the batch is one transaction");
    assert_eq!(s.capture_origin(A, "i1", CaptureKind::Exchange, 1).unwrap(), None);
    assert!(s.capture_marks(None, None).unwrap().is_empty());
}

#[test]
fn the_uploaders_side_reads_what_is_past_its_cursors() {
    let mut s = Store::open_in_memory().unwrap();
    let a = s.insert_exchange(&exchange("/a")).unwrap();
    let b = s.insert_exchange(&exchange("/b")).unwrap();
    let c = s.insert_exchange(&exchange("/c")).unwrap();
    // Exchanges with and without a response, all of them.
    let mut nr = exchange("/nr");
    nr.response = None;
    let d = s.insert_exchange(&nr).unwrap();
    assert_eq!(s.capture_exchange_ids_after(0, 10).unwrap(), [a, b, c, d]);
    assert_eq!(s.capture_exchange_ids_after(b, 1).unwrap(), [c]);
    // WebSocket messages stop at the first one whose exchange has not gone yet.
    let m1 = s.insert_ws_message(&NewWsMessage { exchange_id: a, ..ws(b"1") }).unwrap();
    let m2 = s.insert_ws_message(&NewWsMessage { exchange_id: c, ..ws(b"2") }).unwrap();
    let m3 = s.insert_ws_message(&NewWsMessage { exchange_id: b, ..ws(b"3") }).unwrap();
    let ids =
        |through: i64| -> Vec<i64> { s.capture_ws_after(0, through, 10).unwrap().into_iter().map(|m| m.id).collect() };
    assert_eq!(ids(a), [m1], "the message of c waits, and m3 behind it waits too: a cursor must not skip a message");
    assert_eq!(ids(c), [m1, m2, m3]);
    assert_eq!(s.capture_ws_after(m1, c, 10).unwrap().len(), 2);
    // Streams stop at one that is still open, unless it is old.
    let (st, chunks, end) = stream();
    let s1 = s.record_stream(&st, chunks, end).unwrap();
    let mut ids = std::collections::HashMap::new();
    let open = s
        .apply_stream_ops(
            &mut ids,
            vec![pm_store::StreamOp::Open(
                1,
                NewStream {
                    start_ms: 1_000,
                    host: "x".into(),
                    port: 1,
                    source: "proxy".into(),
                    actor_id: "human:local".into(),
                    ..Default::default()
                },
            )],
        )
        .unwrap()[0];
    let (st2, chunks2, end2) = stream();
    let s3 = s.record_stream(&st2, chunks2, end2).unwrap();
    let got = |cutoff: i64| -> Vec<i64> {
        s.capture_streams_after(0, cutoff, 10).unwrap().into_iter().map(|r| r.id).collect()
    };
    assert_eq!(got(0), [s1], "an open stream holds back what follows it");
    assert_eq!(got(10_000), [s1, open, s3], "one that never ended, long ago, goes as it is");
    assert_eq!(s.capture_queue(0, 0, 0).unwrap(), (4, 3, 3));
    assert_eq!(s.capture_queue(c, m1, s1).unwrap(), (1, 2, 2));
}
