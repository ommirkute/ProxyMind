//! The capture upload's wire format (ADR-0023 step 7): `application/vnd.proxymind.capture`.
//!
//! A body is the 8-byte magic [`MAGIC`] and then any number of **frames**. A frame is
//!
//! ```text
//! u32 (big endian)   length H of the header, 1 to MAX_HEADER
//! H bytes            the header: one JSON object (UTF-8)
//! the parts          raw bytes, one after the other, as many as the header's `parts` list says
//! ```
//!
//! The header always has `kind` (`exchange`, `ws_message` or `stream`) and `parts`: a list with one entry per byte
//! part, each the part's length in bytes or `null` for a part the record does not have. Everything else in the header
//! belongs to the kind (see [`ExchangeHeader`], [`WsHeader`], [`StreamHeader`]). The **raw bytes never pass through
//! JSON or UTF-8**: a request or a response is a part, byte for byte as it was recorded, so ADR-0002 holds by
//! construction (invalid UTF-8, folded and duplicate headers, bare LF, chunked bodies and all). HTTP-level compression of
//! the whole body is transport only and is not used.
//!
//! Because the header says how many bytes follow whatever the kind is, a reader can **skip a record it refuses**
//! (over the size limit, an unknown kind, fields it cannot read) without losing its place: framing and meaning are
//! separate. Only a damaged frame (bad magic, a header that is not JSON or has no `parts`) ends the stream.
//!
//! [`FrameReader`] is the incremental decoder the server uses (feed it what arrives, take what is complete);
//! `encode_frame` is the writer the client uses. Pure functions and data, no I/O.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The first bytes of every body.
pub const MAGIC: &[u8; 8] = b"PMCAP\x01\0\0";
/// The media type of the body.
pub const CONTENT_TYPE: &str = "application/vnd.proxymind.capture";
/// The longest header a frame may have.
pub const MAX_HEADER: usize = 256 * 1024;
/// The most byte parts one frame may have.
pub const MAX_PARTS: usize = 8;
/// The default longest record (header and parts): 64 MiB. Larger ones are refused whole and reported, never cut.
pub const DEFAULT_MAX_RECORD: u64 = 64 << 20;

/// Why a body cannot be read any further.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FrameError {
    #[error("the body does not start with the capture magic: this is not a capture upload")]
    BadMagic,
    #[error("a frame header is empty or longer than {MAX_HEADER} bytes")]
    HeaderSize,
    #[error("a frame header is not a JSON object with `kind` and `parts`: {0}")]
    BadHeader(String),
    #[error("the body ended in the middle of a frame")]
    Truncated,
}

/// A frame the reader returned.
#[derive(Debug, Clone, PartialEq)]
pub enum Decoded {
    /// A complete record: the header and its byte parts (`None` for a part the record does not have).
    Frame(Frame),
    /// A record over the size limit. Its bytes are skipped as they arrive, never buffered; the header says what it was.
    Oversize { header: Value, size: u64 },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Frame {
    pub header: Value,
    pub parts: Vec<Option<Vec<u8>>>,
}

impl Frame {
    /// The record's kind as written (`exchange`, ...), or an empty text when the header has none.
    pub fn kind(&self) -> &str {
        self.header.get("kind").and_then(Value::as_str).unwrap_or("")
    }
}

enum State {
    Magic,
    Len,
    Header(usize),
    Parts { header: Value, lens: Vec<Option<u64>>, need: u64 },
    Skip { remaining: u64 },
    Dead,
}

/// The incremental decoder: [`push`](Self::push) what arrives, take what is complete with [`next_frame`](Self::next_frame).
pub struct FrameReader {
    /// What arrived and was not used yet starts at `pos` (a flat buffer: a 40 MB record is copied with `memcpy`, not one
    /// byte at a time).
    buf: Vec<u8>,
    pos: usize,
    state: State,
    max_record: u64,
    /// Bytes of the frame being read so far counted for the size limit (header included).
    consumed: u64,
}

impl FrameReader {
    pub fn new(max_record: u64) -> Self {
        Self { buf: Vec::new(), pos: 0, state: State::Magic, max_record, consumed: 0 }
    }

    /// Adds bytes that arrived.
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
        // Bytes of a refused record are not kept: they are dropped as they come.
        self.skip_buffered();
    }

    fn skip_buffered(&mut self) {
        if let State::Skip { remaining } = &mut self.state {
            let n = usize::try_from(*remaining).unwrap_or(usize::MAX).min(self.buf.len() - self.pos);
            self.pos += n;
            *remaining -= n as u64;
            if *remaining == 0 {
                self.state = State::Len;
            }
            self.compact();
        }
    }

    /// Gives back the space of what was used, when there is enough of it to be worth a move.
    fn compact(&mut self) {
        if self.pos == self.buf.len() {
            self.buf.clear();
            self.pos = 0;
        } else if self.pos >= (1 << 20) && self.pos * 2 >= self.buf.len() {
            self.buf.drain(..self.pos);
            self.pos = 0;
        }
    }

    /// Bytes held that no frame has used yet.
    pub fn buffered(&self) -> usize {
        self.buf.len() - self.pos
    }

    fn take(&mut self, n: usize) -> Vec<u8> {
        let v = self.buf[self.pos..self.pos + n].to_vec();
        self.pos += n;
        self.compact();
        v
    }

    /// The next complete record, `Ok(None)` when more bytes are needed, `Err` when the body is damaged (then the
    /// reader is dead: every later call returns the same kind of error).
    pub fn next_frame(&mut self) -> Result<Option<Decoded>, FrameError> {
        loop {
            match &mut self.state {
                State::Dead => return Err(FrameError::Truncated),
                State::Magic => {
                    if self.buffered() < MAGIC.len() {
                        return Ok(None);
                    }
                    let head = self.take(MAGIC.len());
                    if head != MAGIC {
                        self.state = State::Dead;
                        return Err(FrameError::BadMagic);
                    }
                    self.state = State::Len;
                }
                State::Len => {
                    if self.buffered() < 4 {
                        return Ok(None);
                    }
                    let b = self.take(4);
                    let n = u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize;
                    if n == 0 || n > MAX_HEADER {
                        self.state = State::Dead;
                        return Err(FrameError::HeaderSize);
                    }
                    self.consumed = 4;
                    self.state = State::Header(n);
                }
                State::Header(n) => {
                    let n = *n;
                    if self.buffered() < n {
                        return Ok(None);
                    }
                    let raw = self.take(n);
                    self.consumed += n as u64;
                    let header: Value = match serde_json::from_slice(&raw) {
                        Ok(v) => v,
                        Err(e) => {
                            self.state = State::Dead;
                            return Err(FrameError::BadHeader(e.to_string()));
                        }
                    };
                    let lens = match parts_of(&header) {
                        Ok(l) => l,
                        Err(why) => {
                            self.state = State::Dead;
                            return Err(FrameError::BadHeader(why));
                        }
                    };
                    let need: u64 = lens.iter().flatten().fold(0u64, |a, b| a.saturating_add(*b));
                    let size = self.consumed.saturating_add(need);
                    if size > self.max_record {
                        self.state = State::Skip { remaining: need };
                        self.skip_buffered();
                        return Ok(Some(Decoded::Oversize { header, size }));
                    }
                    self.state = State::Parts { header, lens, need };
                }
                State::Parts { need, .. } => {
                    let need = usize::try_from(*need).unwrap_or(usize::MAX);
                    if self.buffered() < need {
                        return Ok(None);
                    }
                    let State::Parts { header, lens, .. } = std::mem::replace(&mut self.state, State::Len) else {
                        unreachable!("matched above")
                    };
                    let parts = lens
                        .into_iter()
                        .map(|l| l.map(|n| self.take(usize::try_from(n).unwrap_or(usize::MAX))))
                        .collect();
                    return Ok(Some(Decoded::Frame(Frame { header, parts })));
                }
                State::Skip { .. } => {
                    self.skip_buffered();
                    if matches!(self.state, State::Skip { .. }) {
                        return Ok(None);
                    }
                }
            }
        }
    }

    /// Ends the body: `Ok` when it stopped between frames, `Err(Truncated)` when it stopped inside one.
    pub fn finish(&self) -> Result<(), FrameError> {
        match self.state {
            State::Len if self.buffered() == 0 => Ok(()),
            // An empty body is a body with no frames (the magic is still required before any frame).
            State::Magic if self.buffered() == 0 => Ok(()),
            _ => Err(FrameError::Truncated),
        }
    }
}

fn parts_of(header: &Value) -> Result<Vec<Option<u64>>, String> {
    let obj = header.as_object().ok_or("the header is not an object")?;
    if !obj.get("kind").is_some_and(Value::is_string) {
        return Err("no `kind`".into());
    }
    let parts = obj.get("parts").and_then(Value::as_array).ok_or("no `parts` list")?;
    if parts.len() > MAX_PARTS {
        return Err(format!("more than {MAX_PARTS} parts"));
    }
    parts
        .iter()
        .map(|p| match p {
            Value::Null => Ok(None),
            v => v.as_u64().map(Some).ok_or_else(|| "a part length is not a whole number".to_string()),
        })
        .collect()
}

/// Writes one frame: `header` (a JSON object, to which `kind` and `parts` are added) and its byte parts.
pub fn encode_frame<H: Serialize>(kind: &str, header: &H, parts: &[Option<&[u8]>]) -> Result<Vec<u8>, String> {
    let mut v = serde_json::to_value(header).map_err(|e| e.to_string())?;
    let obj = v.as_object_mut().ok_or("a frame header is a JSON object")?;
    obj.insert("kind".into(), Value::String(kind.into()));
    obj.insert("parts".into(), Value::Array(parts.iter().map(|p| p.map_or(Value::Null, |b| b.len().into())).collect()));
    let text = serde_json::to_vec(&v).map_err(|e| e.to_string())?;
    if text.is_empty() || text.len() > MAX_HEADER {
        return Err(format!("a frame header is at most {MAX_HEADER} bytes"));
    }
    let total: usize = parts.iter().flatten().map(|p| p.len()).sum();
    let mut out = Vec::with_capacity(4 + text.len() + total);
    out.extend_from_slice(&(text.len() as u32).to_be_bytes());
    out.extend_from_slice(&text);
    for p in parts.iter().flatten() {
        out.extend_from_slice(p);
    }
    Ok(out)
}

// ---- the headers of each kind ---------------------------------------------------------------------------------------

/// An exchange: request and response as recorded. Parts, in order: the request, the response, the request as the client
/// sent it (when a rule or an edit changed it), the response as delivered (likewise); `null` for a part it lacks.
///
/// Everything but `instance` and `local_id` and the parts is the **uploader's claim**: the server works the method, path,
/// host, port and status out of the bytes itself, stamps `source`, the actor and the address, and clamps the time; the
/// claim is read to count and report corrections, never to decide what is stored.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExchangeHeader {
    /// The local project's random id; with the capture token's actor it names where the ids below were made.
    pub instance: String,
    /// The exchange's id in the local project (monotonic): the idempotency key.
    pub local_id: i64,
    #[serde(default)]
    pub ts_ms: i64,
    #[serde(default)]
    pub duration_ms: Option<i64>,
    /// How the local project came by it (`proxy`, `replay`, ...). Informational: the server stamps `capture`.
    #[serde(default)]
    pub source: String,
    #[serde(default)]
    pub client_addr: Option<String>,
    #[serde(default)]
    pub scheme: String,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub method: String,
    #[serde(default)]
    pub path: String,
    #[serde(default)]
    pub status: Option<u16>,
    #[serde(default)]
    pub error: Option<String>,
    /// What changed the traffic in flight (rules, the intercept editor, hooks): only the notes travel.
    #[serde(default)]
    pub changes: Vec<pm_store::Change>,
}

/// One WebSocket message. One part: the payload as recorded (possibly cut short, see `truncated`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WsHeader {
    pub instance: String,
    /// The message's id in the local project: the idempotency key.
    pub local_id: i64,
    /// The exchange (the upgraded connection) it belongs to, by that exchange's local id. The server maps it through its
    /// origin table; a message of an exchange it never stored is refused, of one it dropped is dropped.
    pub exchange_local_id: i64,
    #[serde(default)]
    pub ts_ms: i64,
    #[serde(default)]
    pub from_client: bool,
    #[serde(default)]
    pub opcode: u8,
    /// The full length of the message (before any cut).
    #[serde(default)]
    pub len: u64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub compressed: bool,
}

/// One chunk of a raw stream, in the order it crossed the proxy.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ChunkHeader {
    pub ts_ms: i64,
    pub to_server: bool,
    /// Bytes on the wire.
    pub len: u64,
    /// Bytes kept (the first `stored_len` bytes of the chunk): its share of the frame's one part.
    pub stored_len: u64,
}

/// A raw TCP or TLS stream that ended. One part: every chunk's kept bytes, one after the other.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct StreamHeader {
    pub instance: String,
    /// The stream's id in the local project: the idempotency key.
    pub local_id: i64,
    #[serde(default)]
    pub start_ms: i64,
    #[serde(default)]
    pub end_ms: Option<i64>,
    #[serde(default)]
    pub host: String,
    #[serde(default)]
    pub port: u16,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub sni: Option<String>,
    #[serde(default)]
    pub alpn: Option<String>,
    #[serde(default)]
    pub bytes_to_server: u64,
    #[serde(default)]
    pub bytes_to_client: u64,
    #[serde(default)]
    pub truncated: bool,
    #[serde(default)]
    pub ended: String,
    #[serde(default)]
    pub error: Option<String>,
    #[serde(default)]
    pub chunks: Vec<ChunkHeader>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(frames: &[Vec<u8>]) -> Vec<u8> {
        let mut v = MAGIC.to_vec();
        for f in frames {
            v.extend_from_slice(f);
        }
        v
    }

    fn exchange(id: i64, req: &[u8], resp: Option<&[u8]>) -> Vec<u8> {
        let h = ExchangeHeader { instance: "i".into(), local_id: id, ..Default::default() };
        encode_frame("exchange", &h, &[Some(req), resp, None, None]).unwrap()
    }

    #[test]
    fn round_trip_in_one_piece_and_byte_by_byte() {
        let req = b"GET /\xff\xfe HTTP/1.1\r\nHost: a\r\n\r\n";
        let all = body(&[exchange(1, req, Some(b"HTTP/1.1 200 OK\r\n\r\n\x00\x01")), exchange(2, b"x", None)]);
        for chunk in [all.len(), 1, 7] {
            let mut r = FrameReader::new(DEFAULT_MAX_RECORD);
            let mut got = Vec::new();
            for piece in all.chunks(chunk) {
                r.push(piece);
                while let Some(d) = r.next_frame().unwrap() {
                    got.push(d);
                }
            }
            r.finish().unwrap();
            assert_eq!(got.len(), 2);
            let Decoded::Frame(f) = &got[0] else { panic!() };
            assert_eq!(f.kind(), "exchange");
            assert_eq!(f.parts[0].as_deref(), Some(&req[..]));
            assert_eq!(f.parts[1].as_deref(), Some(&b"HTTP/1.1 200 OK\r\n\r\n\x00\x01"[..]));
            assert_eq!(f.parts[2], None);
            let Decoded::Frame(f) = &got[1] else { panic!() };
            assert_eq!(f.parts[1], None);
        }
    }

    #[test]
    fn an_oversize_record_is_skipped_without_losing_the_next() {
        let big = vec![7u8; 5000];
        let all = body(&[exchange(1, &big, None), exchange(2, b"ok", None)]);
        let mut r = FrameReader::new(1000);
        let mut kinds = Vec::new();
        for piece in all.chunks(333) {
            r.push(piece);
            assert!(r.buffered() < 2000, "a refused record is not buffered");
            while let Some(d) = r.next_frame().unwrap() {
                kinds.push(match d {
                    Decoded::Oversize { size, .. } => format!("oversize {}", size > 5000),
                    Decoded::Frame(f) => format!("frame {}", f.header["local_id"]),
                });
            }
        }
        r.finish().unwrap();
        assert_eq!(kinds, ["oversize true", "frame 2"]);
    }

    #[test]
    fn damage_ends_the_stream() {
        let mut r = FrameReader::new(DEFAULT_MAX_RECORD);
        r.push(b"NOTMAGIC");
        assert_eq!(r.next_frame(), Err(FrameError::BadMagic));
        let mut r = FrameReader::new(DEFAULT_MAX_RECORD);
        r.push(MAGIC);
        r.push(&0u32.to_be_bytes());
        assert_eq!(r.next_frame(), Err(FrameError::HeaderSize));
        let mut r = FrameReader::new(DEFAULT_MAX_RECORD);
        r.push(MAGIC);
        r.push(&3u32.to_be_bytes());
        r.push(b"{x}");
        assert!(matches!(r.next_frame(), Err(FrameError::BadHeader(_))));
        let mut r = FrameReader::new(DEFAULT_MAX_RECORD);
        r.push(MAGIC);
        let h = br#"{"kind":"exchange"}"#;
        r.push(&(h.len() as u32).to_be_bytes());
        r.push(h);
        assert!(matches!(r.next_frame(), Err(FrameError::BadHeader(_))));
    }

    #[test]
    fn a_cut_body_is_truncated_but_a_clean_end_is_not() {
        let all = body(&[exchange(1, b"abc", None)]);
        let mut r = FrameReader::new(DEFAULT_MAX_RECORD);
        r.push(&all[..all.len() - 1]);
        assert_eq!(r.next_frame().unwrap(), None);
        assert_eq!(r.finish(), Err(FrameError::Truncated));
        let mut r = FrameReader::new(DEFAULT_MAX_RECORD);
        r.push(&all);
        assert!(r.next_frame().unwrap().is_some());
        assert_eq!(r.next_frame().unwrap(), None);
        assert_eq!(r.finish(), Ok(()));
        // An unknown kind is still a frame: the caller refuses it, framing is intact.
        let h = serde_json::json!({});
        let f = encode_frame("telemetry", &h, &[Some(b"zz")]).unwrap();
        let mut r = FrameReader::new(DEFAULT_MAX_RECORD);
        r.push(&body(&[f, exchange(2, b"q", None)]));
        let Some(Decoded::Frame(f)) = r.next_frame().unwrap() else { panic!() };
        assert_eq!(f.kind(), "telemetry");
        assert!(matches!(r.next_frame().unwrap(), Some(Decoded::Frame(_))));
    }
}
