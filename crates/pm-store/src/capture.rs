//! Capture upload storage (ADR-0023 step 7, F-27): what a project server keeps of the records a tester's machine uploads.
//!
//! Rows go in through the ordinary insert paths (`insert_exchange_in`, `insert_ws_in`, the stream tables), in **one
//! transaction per batch** together with the bookkeeping that makes a retry safe:
//!
//! * `capture_origins` maps `(actor, instance, kind, local_id)` to the row the record became here, or to `NULL` when it
//!   was dropped (out of scope). A record that is already there is a **duplicate**: nothing is inserted, and the answer
//!   is the same as the first time (the row it became). A killed upload therefore resumes by sending again.
//! * `capture_marks` keeps, per `(actor, instance, kind)`, the highest local id handled and the counters of what
//!   happened (stored, duplicate, dropped, rejected, corrected).
//!
//! The uploader's identity (`actor`) is the capture token's, set by the server; `instance` is the local project's own
//! random id, chosen by the client. Two tokens can therefore never collide or resume each other's uploads.
//!
//! Nothing here decides what a record says (the service derived it from the bytes) or whether it is in scope (the
//! service asked the policy): this module stores what it is given, atomically, and remembers it.

use std::collections::BTreeMap;

use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, params};

use crate::{CommittedStream, NewChunk, NewExchange, NewStream, NewWsMessage, Store, StreamEnd};

/// The kinds of record a capture upload carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CaptureKind {
    /// A request and its response (`exchanges`).
    Exchange,
    /// One WebSocket message of an exchange (`ws_messages`), by the exchange's local id.
    WsMessage,
    /// A raw stream with its chunks (`streams`, `stream_chunks`).
    Stream,
}

impl CaptureKind {
    pub const ALL: [CaptureKind; 3] = [CaptureKind::Exchange, CaptureKind::WsMessage, CaptureKind::Stream];

    pub fn as_str(self) -> &'static str {
        match self {
            CaptureKind::Exchange => "exchange",
            CaptureKind::WsMessage => "ws_message",
            CaptureKind::Stream => "stream",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "exchange" => CaptureKind::Exchange,
            "ws_message" => CaptureKind::WsMessage,
            "stream" => CaptureKind::Stream,
            _ => return None,
        })
    }
}

/// The wire instance of an uploader is its local project's id and the machine's, `<project instance>_<machine id>`: two
/// copies of one project file are two origins when they run on different machines (F-35). The machine id is 16 lower-case
/// hex digits and the project instance has no `_`, so the split is unambiguous. `None` for a plain (older) instance.
pub fn split_machine_instance(instance: &str) -> Option<(&str, &str)> {
    let (project, machine) = instance.split_once('_')?;
    let machine_ok = machine.len() == 16 && machine.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    (machine_ok && project.len() >= 8 && !project.contains('_')).then_some((project, machine))
}

/// What one uploaded record is, once the service has checked and derived it.
#[derive(Debug, Clone)]
// One value per record of an upload, held only until its batch is committed: boxing the stream's three fields would
// only add an allocation to a rare record kind.
#[allow(clippy::large_enum_variant)]
pub enum CaptureBody {
    Exchange(Box<NewExchange>),
    /// A message of the exchange the uploader knows as `exchange_local_id`.
    WsMessage {
        exchange_local_id: i64,
        message: NewWsMessage,
    },
    Stream {
        stream: NewStream,
        chunks: Vec<NewChunk>,
        end: StreamEnd,
    },
    /// Out of scope (or otherwise not stored, on purpose): remembered as handled, nothing stored.
    Dropped(CaptureKind),
    /// Refused as a record (malformed, over a limit): counted, never retried, nothing stored.
    Rejected(CaptureKind),
}

impl CaptureBody {
    fn kind(&self) -> CaptureKind {
        match self {
            CaptureBody::Exchange(_) => CaptureKind::Exchange,
            CaptureBody::WsMessage { .. } => CaptureKind::WsMessage,
            CaptureBody::Stream { .. } => CaptureKind::Stream,
            CaptureBody::Dropped(k) | CaptureBody::Rejected(k) => *k,
        }
    }
}

/// One record of an upload, in the order the uploader sent it.
#[derive(Debug, Clone)]
pub struct CaptureRecord {
    pub instance: String,
    pub local_id: i64,
    pub body: CaptureBody,
    /// The server stored something other than what the client claimed (counted in `corrected`).
    pub corrected: bool,
}

/// What became of one record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureResult {
    /// Stored as this row (an exchange, a WebSocket message or a stream id).
    Stored(i64),
    /// Already handled by an earlier upload; the row it became then (`None`: it was dropped then).
    Duplicate(Option<i64>),
    /// Out of scope: remembered, not stored. Also a WebSocket message of an exchange that was dropped.
    Dropped,
    /// Refused (see [`CaptureBody::Rejected`]), or a WebSocket message whose exchange was never uploaded.
    Rejected,
}

/// The uploader's counters and high-water mark for one kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureMark {
    pub actor: String,
    pub instance: String,
    pub kind: CaptureKind,
    /// The highest local id handled (stored, duplicate, dropped or rejected).
    pub high: i64,
    pub stored: u64,
    pub duplicates: u64,
    pub dropped: u64,
    pub rejected: u64,
    pub corrected: u64,
    pub first_at: i64,
    pub last_at: i64,
    pub last_addr: Option<String>,
}

#[derive(Default)]
struct Tally {
    high: i64,
    stored: i64,
    duplicates: i64,
    dropped: i64,
    rejected: i64,
    corrected: i64,
}

impl Store {
    /// Stores a batch of uploaded records as `actor` in **one transaction**: either every record of the batch is
    /// handled and remembered, or (on an error, such as the project's size limit) none is. Returns one result per
    /// record, in order. `now_ms` and `addr` go into the uploader's marks.
    ///
    /// The commit observers (the `exchanges`, WebSocket and stream events) are told after the commit, as for any
    /// other write, so teammates see the rows as soon as the batch is in.
    pub fn capture_commit(
        &mut self,
        actor: &str,
        records: &[CaptureRecord],
        now_ms: i64,
        addr: Option<&str>,
    ) -> Result<Vec<CaptureResult>> {
        let (text_of, extractor_set, index_inline) = (self.text_of, self.extractor_set, self.index_inline);
        let tx = self.conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        // A machine-qualified instance that has no history here takes over what its plain project instance did before
        // the upgrade (F-35), once, before any record is looked up.
        let mut seen_instances = std::collections::BTreeSet::new();
        for rec in records {
            if seen_instances.insert(rec.instance.as_str()) {
                Self::adopt_legacy_instance(&tx, actor, &rec.instance)?;
            }
        }
        let mut results = Vec::with_capacity(records.len());
        let mut tallies: BTreeMap<(String, CaptureKind), Tally> = BTreeMap::new();
        let mut stored_ex: Vec<crate::CommittedExchange> = Vec::new();
        let mut ws_ids: Vec<i64> = Vec::new();
        let mut stream_notes: Vec<CommittedStream> = Vec::new();
        for rec in records {
            let kind = rec.body.kind();
            let t = tallies.entry((rec.instance.clone(), kind)).or_default();
            t.high = t.high.max(rec.local_id);
            if rec.corrected {
                t.corrected += 1;
            }
            if let CaptureBody::Rejected(_) = rec.body {
                t.rejected += 1;
                results.push(CaptureResult::Rejected);
                continue;
            }
            // Handled before? Then nothing is inserted and the answer is what it was.
            let seen: Option<Option<i64>> = tx
                .query_row(
                    "SELECT row_id FROM capture_origins WHERE actor = ?1 AND instance = ?2 AND kind = ?3 \
                     AND local_id = ?4",
                    params![actor, rec.instance, kind.as_str(), rec.local_id],
                    |r| r.get(0),
                )
                .optional()?;
            if let Some(row) = seen {
                t.duplicates += 1;
                results.push(CaptureResult::Duplicate(row));
                continue;
            }
            let remember = |row: Option<i64>| -> rusqlite::Result<()> {
                tx.execute(
                    "INSERT INTO capture_origins (actor, instance, kind, local_id, row_id) VALUES (?1, ?2, ?3, ?4, ?5)",
                    params![actor, rec.instance, kind.as_str(), rec.local_id, row],
                )?;
                Ok(())
            };
            match &rec.body {
                CaptureBody::Rejected(_) => unreachable!("handled above"),
                CaptureBody::Dropped(_) => {
                    remember(None)?;
                    t.dropped += 1;
                    results.push(CaptureResult::Dropped);
                }
                CaptureBody::Exchange(ex) => {
                    let id = Self::insert_exchange_in(&tx, text_of, extractor_set, index_inline, ex)?;
                    remember(Some(id))?;
                    t.stored += 1;
                    stored_ex.push(crate::CommittedExchange {
                        id,
                        scheme: ex.scheme.clone(),
                        host: ex.host.clone(),
                        port: ex.port,
                        method: ex.method.clone(),
                        path: ex.path.clone(),
                        status: ex.status,
                    });
                    results.push(CaptureResult::Stored(id));
                }
                CaptureBody::WsMessage { exchange_local_id, message } => {
                    let parent: Option<Option<i64>> = tx
                        .query_row(
                            "SELECT row_id FROM capture_origins WHERE actor = ?1 AND instance = ?2 \
                             AND kind = 'exchange' AND local_id = ?3",
                            params![actor, rec.instance, exchange_local_id],
                            |r| r.get(0),
                        )
                        .optional()?;
                    match parent {
                        // The exchange was stored: the message goes with it.
                        Some(Some(exchange_id)) => {
                            let id = Self::insert_ws_in(&tx, exchange_id, message)?;
                            remember(Some(id))?;
                            t.stored += 1;
                            ws_ids.push(exchange_id);
                            results.push(CaptureResult::Stored(id));
                        }
                        // The exchange was dropped (out of scope): so is its message.
                        Some(None) => {
                            remember(None)?;
                            t.dropped += 1;
                            results.push(CaptureResult::Dropped);
                        }
                        // The exchange was never uploaded: the message has nothing to belong to.
                        None => {
                            t.rejected += 1;
                            results.push(CaptureResult::Rejected);
                        }
                    }
                }
                CaptureBody::Stream { stream, chunks, end } => {
                    let id = Self::insert_stream_whole(&tx, stream, chunks, end)?;
                    remember(Some(id))?;
                    t.stored += 1;
                    let scheme = if stream.tls { "https" } else { "http" };
                    for what in ["started", "chunks", "ended"] {
                        stream_notes.push(CommittedStream {
                            id,
                            scheme: scheme.into(),
                            host: stream.host.clone(),
                            port: stream.port,
                            what,
                        });
                    }
                    results.push(CaptureResult::Stored(id));
                }
            }
        }
        for ((instance, kind), t) in &tallies {
            tx.execute(
                "INSERT INTO capture_marks (actor, instance, kind, high, stored, duplicates, dropped, rejected, \
                                            corrected, first_at, last_at, last_addr)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?10, ?11)
                 ON CONFLICT(actor, instance, kind) DO UPDATE SET
                     high = max(high, excluded.high), stored = stored + excluded.stored,
                     duplicates = duplicates + excluded.duplicates, dropped = dropped + excluded.dropped,
                     rejected = rejected + excluded.rejected, corrected = corrected + excluded.corrected,
                     last_at = excluded.last_at, last_addr = COALESCE(excluded.last_addr, last_addr)",
                params![
                    actor,
                    instance,
                    kind.as_str(),
                    t.high,
                    t.stored,
                    t.duplicates,
                    t.dropped,
                    t.rejected,
                    t.corrected,
                    now_ms,
                    addr
                ],
            )?;
        }
        tx.commit()?;
        // Only what the observers are told (ids and scope fields), never the bytes: nothing of a 40 MB body is copied.
        if let Some(list) = self.committed.as_mut() {
            list.extend(stored_ex);
        }
        self.note_committed_ws(&ws_ids);
        if let Some(list) = self.committed_streams.as_mut() {
            list.extend(stream_notes);
        }
        Ok(results)
    }

    /// The upgrade path of F-35. Before, an uploader's instance was its project's own id (`pmi-…`); now it is that id
    /// plus the machine's (`pmi-…_<machine>`, see [`split_machine_instance`]). When `instance` is machine-qualified, has
    /// no marks yet for `actor`, and the plain project instance has, the plain instance's origins and marks move to
    /// `instance`: the upload that was under way carries on and nothing already stored is sent and stored again. The
    /// first machine to upload after the upgrade claims the history; a copy of the project file on another machine
    /// (the case the machine id exists for) finds nothing left to claim and starts clean. Returns whether it moved.
    fn adopt_legacy_instance(tx: &rusqlite::Transaction<'_>, actor: &str, instance: &str) -> Result<bool> {
        let Some((project, _machine)) = split_machine_instance(instance) else { return Ok(false) };
        let has = |i: &str| -> rusqlite::Result<bool> {
            tx.query_row(
                "SELECT EXISTS(SELECT 1 FROM capture_marks WHERE actor = ?1 AND instance = ?2)",
                params![actor, i],
                |r| r.get(0),
            )
        };
        if has(instance)? || !has(project)? {
            return Ok(false);
        }
        tx.execute(
            "UPDATE capture_origins SET instance = ?3 WHERE actor = ?1 AND instance = ?2",
            params![actor, project, instance],
        )?;
        tx.execute(
            "UPDATE capture_marks SET instance = ?3 WHERE actor = ?1 AND instance = ?2",
            params![actor, project, instance],
        )?;
        Ok(true)
    }

    /// One whole stream: its row (with the totals the uploader recorded), its chunks in order, its end.
    fn insert_stream_whole(
        tx: &rusqlite::Transaction<'_>,
        s: &NewStream,
        chunks: &[NewChunk],
        end: &StreamEnd,
    ) -> Result<i64> {
        let n = |v: u64| i64::try_from(v).unwrap_or(i64::MAX);
        tx.execute(
            "INSERT INTO streams (start_ms, end_ms, host, port, client_addr, tls, sni, alpn, source, actor_id,
                                  bytes_to_server, bytes_to_client, chunk_count, truncated, ended, error, replay_of)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, NULL)",
            params![
                s.start_ms,
                end.end_ms,
                s.host,
                s.port,
                s.client_addr,
                s.tls,
                s.sni,
                s.alpn,
                s.source,
                s.actor_id,
                n(end.bytes_to_server),
                n(end.bytes_to_client),
                chunks.len() as i64,
                end.truncated,
                end.ended,
                end.error
            ],
        )?;
        let id = tx.last_insert_rowid();
        for c in chunks {
            let hash = if c.data.is_empty() { None } else { Some(Self::put_blob(tx, &c.data)?) };
            tx.execute(
                "INSERT INTO stream_chunks (stream_id, ts_ms, to_server, len, stored_len, data_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![id, c.ts_ms, c.to_server, n(c.len), c.data.len() as i64, hash],
            )?;
        }
        Ok(id)
    }

    /// The marks of `actor` (every instance), or of one instance. Newest activity first.
    pub fn capture_marks(&self, actor: Option<&str>, instance: Option<&str>) -> Result<Vec<CaptureMark>> {
        let mut stmt = self.conn.prepare(
            "SELECT actor, instance, kind, high, stored, duplicates, dropped, rejected, corrected, first_at, last_at,
                    last_addr
             FROM capture_marks WHERE (?1 IS NULL OR actor = ?1) AND (?2 IS NULL OR instance = ?2)
             ORDER BY last_at DESC, actor, instance, kind",
        )?;
        let rows = stmt.query_map(params![actor, instance], |r| {
            let kind: String = r.get(2)?;
            let u = |i: usize| -> rusqlite::Result<u64> { Ok(u64::try_from(r.get::<_, i64>(i)?).unwrap_or(0)) };
            Ok((
                CaptureMark {
                    actor: r.get(0)?,
                    instance: r.get(1)?,
                    kind: CaptureKind::parse(&kind).unwrap_or(CaptureKind::Exchange),
                    high: r.get(3)?,
                    stored: u(4)?,
                    duplicates: u(5)?,
                    dropped: u(6)?,
                    rejected: u(7)?,
                    corrected: u(8)?,
                    first_at: r.get(9)?,
                    last_at: r.get(10)?,
                    last_addr: r.get(11)?,
                },
                kind,
            ))
        })?;
        let mut out = Vec::new();
        for row in rows {
            let (mark, kind) = row?;
            if CaptureKind::parse(&kind).is_some() {
                out.push(mark);
            }
        }
        Ok(out)
    }

    /// The row a record of an uploader became (`Some(Some(id))`), was dropped as (`Some(None)`), or never was (`None`).
    pub fn capture_origin(
        &self,
        actor: &str,
        instance: &str,
        kind: CaptureKind,
        local_id: i64,
    ) -> Result<Option<Option<i64>>> {
        self.conn
            .query_row(
                "SELECT row_id FROM capture_origins WHERE actor = ?1 AND instance = ?2 AND kind = ?3 AND local_id = ?4",
                params![actor, instance, kind.as_str(), local_id],
                |r| r.get(0),
            )
            .optional()
            .context("reading a capture origin")
    }

    // ---- the uploader's side: what the local project has that the server has not been given -----------------------

    /// Ids of the exchanges after `after`, in order (every exchange, with or without a response).
    pub fn capture_exchange_ids_after(&self, after: i64, limit: usize) -> Result<Vec<i64>> {
        let mut stmt = self.conn.prepare("SELECT id FROM exchanges WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        let rows = stmt.query_map(params![after, limit as i64], |r| r.get(0))?;
        Ok(rows.collect::<rusqlite::Result<_>>()?)
    }

    /// WebSocket messages after message id `after`, in order, **up to the first one whose exchange is past
    /// `exchange_through`**: a message goes to the server only after its exchange did, and a cursor that moves past
    /// a message that had to wait would lose it.
    pub fn capture_ws_after(
        &self,
        after: i64,
        exchange_through: i64,
        limit: usize,
    ) -> Result<Vec<crate::WsMessageRow>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, exchange_id, ts_ms, from_client, opcode, len, payload, truncated, compressed
             FROM ws_messages WHERE id > ?1 ORDER BY id LIMIT ?2",
        )?;
        let rows = stmt.query_map(params![after, limit as i64], |r| {
            Ok(crate::WsMessageRow {
                id: r.get(0)?,
                exchange_id: r.get(1)?,
                ts_ms: r.get(2)?,
                from_client: r.get(3)?,
                opcode: r.get(4)?,
                len: u64::try_from(r.get::<_, i64>(5)?).unwrap_or(0),
                payload: r.get(6)?,
                truncated: r.get(7)?,
                compressed: r.get(8)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            let row = row?;
            if row.exchange_id > exchange_through {
                break;
            }
            out.push(row);
        }
        Ok(out)
    }

    /// Streams after stream id `after`, in order, **up to the first one that is still open** (no end, and started
    /// after `open_cutoff_ms`): a stream goes whole, once it has ended. One that never ended and is older than the
    /// cutoff (a crash left it open) goes as it is, so it cannot hold the rest back for ever.
    pub fn capture_streams_after(
        &self,
        after: i64,
        open_cutoff_ms: i64,
        limit: usize,
    ) -> Result<Vec<crate::StreamRow>> {
        let mut stmt = self.conn.prepare("SELECT id FROM streams WHERE id > ?1 ORDER BY id LIMIT ?2")?;
        let ids: Vec<i64> =
            stmt.query_map(params![after, limit as i64], |r| r.get(0))?.collect::<rusqlite::Result<_>>()?;
        let mut out = Vec::new();
        for id in ids {
            let Some(s) = self.get_stream(id)? else { continue };
            if s.end_ms.is_none() && s.start_ms > open_cutoff_ms {
                break;
            }
            out.push(s);
        }
        Ok(out)
    }

    /// The scope fields of a local exchange (`scheme`, `host`, `port`, `path`), without its bytes.
    pub fn capture_local_target(&self, exchange_id: i64) -> Result<Option<(String, String, u16, String)>> {
        self.conn
            .query_row("SELECT scheme, host, port, path FROM exchanges WHERE id = ?1", [exchange_id], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .optional()
            .context("reading a local exchange's target")
    }

    /// What is waiting to be uploaded: exchanges, WebSocket messages and streams past the cursors.
    pub fn capture_queue(&self, exchange: i64, ws_message: i64, stream: i64) -> Result<(u64, u64, u64)> {
        let n = |sql: &str, after: i64| -> Result<u64> {
            let c: i64 = self.conn.query_row(sql, [after], |r| r.get(0))?;
            Ok(u64::try_from(c).unwrap_or(0))
        };
        Ok((
            n("SELECT count(*) FROM exchanges WHERE id > ?1", exchange)?,
            n("SELECT count(*) FROM ws_messages WHERE id > ?1", ws_message)?,
            n("SELECT count(*) FROM streams WHERE id > ?1", stream)?,
        ))
    }
}
