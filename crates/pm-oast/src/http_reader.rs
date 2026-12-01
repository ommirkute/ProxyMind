//! A sans-I/O reader for one callback HTTP request (ADR-0024 section 4).
//!
//! The listener feeds it whatever the socket returned and stops reading when [`HttpReader::feed`] says [`Step::Done`]
//! (or when its own deadline passes, then [`HttpReader::finish`]). One request per connection: nothing after it is
//! read, there is no HTTP/2, no upgrade, and **no chunked decoding**: what arrives is what is stored.
//!
//! Limits, all checked here:
//! - the head is at most 16 KiB and 100 header lines;
//! - at most 16 KiB of body is read and stored (the declared length may be larger; the capture then says so);
//! - a capture is at most 64 KiB in all (head plus body here stay far below it; [`cap_interaction`] applies the same
//!   bound to the other protocols).
//!
//! **Bytes in are bytes stored.** [`Capture::raw`] is always a prefix of the bytes fed: the head and the body bytes
//! that were kept, with no normalisation of line endings, case, whitespace or encoding. The parsed head is a
//! convenience for finding the id; it is never used to rewrite `raw`. Timers (10 s for the head, 30 s in all) are the
//! caller's.

use pm_http::{RequestHead, header};

/// Most bytes of head accepted.
pub const MAX_HEAD: usize = 16 * 1024;
/// Most header lines accepted.
pub const MAX_HEADERS: usize = 100;
/// Most body bytes read and stored.
pub const MAX_BODY: usize = 16 * 1024;
/// Most bytes stored for one interaction, whatever the protocol.
pub const MAX_INTERACTION: usize = 64 * 1024;

/// The part of `bytes` that may be stored for one interaction (at most [`MAX_INTERACTION`]).
pub fn cap_interaction(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes.len().min(MAX_INTERACTION)]
}

/// How reading ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum End {
    /// The head and the whole declared body (or no body) were read.
    Complete,
    /// The body was longer than [`MAX_BODY`] (declared, or chunked); the rest is not read.
    BodyCapped,
    /// No end of head within [`MAX_HEAD`] bytes. The first [`MAX_HEAD`] bytes are kept.
    HeadTooLarge,
    /// More than [`MAX_HEADERS`] header lines.
    TooManyHeaders,
    /// A head that is not a request head (the bytes are kept as evidence anyway).
    BadHead,
    /// A `Content-Length` that is not a number: nothing after the head is read.
    BadContentLength,
    /// [`HttpReader::finish`] before the end (connection closed or a timer fired).
    Incomplete,
}

/// Whether to keep reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Step {
    /// Read more bytes and feed them.
    More,
    /// Stop reading; call [`HttpReader::finish`].
    Done,
}

/// What was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Capture {
    /// The head and kept body bytes as received.
    pub raw: Vec<u8>,
    /// Length of the head inside `raw`, once the head was complete.
    pub head_len: Option<usize>,
    /// The parsed head, when it parsed.
    pub head: Option<RequestHead>,
    /// The `Content-Length` the client declared, when there was a valid one.
    pub declared_body: Option<u64>,
    pub end: End,
}

impl Capture {
    /// The body bytes kept.
    pub fn body(&self) -> &[u8] {
        self.head_len.map_or(&[], |n| &self.raw[n..])
    }

    /// The `Host` header value, as sent.
    pub fn host(&self) -> Option<&[u8]> {
        self.head.as_ref().and_then(|h| header(&h.headers, "host"))
    }
}

#[derive(Debug, Clone, Copy)]
enum State {
    Head,
    /// Head done; waiting for body bytes.
    Body {
        chunked: bool,
    },
    Done(End),
}

/// Reads one request. Feed it bytes in any chunking; the outcome does not depend on where the chunks split.
#[derive(Debug)]
pub struct HttpReader {
    buf: Vec<u8>,
    state: State,
    head_len: usize,
    head: Option<RequestHead>,
    declared: Option<u64>,
    /// Body bytes to keep: the declared length up to the cap, the cap for a chunked body until its end marker.
    body_limit: usize,
}

impl Default for HttpReader {
    fn default() -> Self {
        HttpReader::new()
    }
}

/// Offset just past the first terminating chunk (`0 CRLF CRLF` at the start of a line) in `body`.
fn chunked_end(body: &[u8]) -> Option<usize> {
    const END: &[u8] = b"0\r\n\r\n";
    if body.starts_with(END) {
        return Some(END.len());
    }
    body.windows(END.len() + 2).position(|w| w.starts_with(b"\r\n") && w.ends_with(END)).map(|p| p + END.len() + 2)
}

impl HttpReader {
    pub fn new() -> HttpReader {
        HttpReader { buf: Vec::new(), state: State::Head, head_len: 0, head: None, declared: None, body_limit: 0 }
    }

    /// Takes bytes from the socket. Bytes after the end of the request are ignored (never stored).
    pub fn feed(&mut self, data: &[u8]) -> Step {
        if matches!(self.state, State::Done(_)) {
            return Step::Done;
        }
        // The cap is on what is kept, not on what is read: never hold more than a head and a body.
        let room = (MAX_HEAD + MAX_BODY).saturating_sub(self.buf.len());
        self.buf.extend_from_slice(&data[..data.len().min(room)]);
        if matches!(self.state, State::Head) {
            self.scan_head();
        }
        if let State::Body { chunked } = self.state {
            let body = &self.buf[self.head_len..];
            if chunked {
                match chunked_end(body) {
                    Some(n) if n <= MAX_BODY => {
                        self.body_limit = n;
                        self.state = State::Done(End::Complete);
                    }
                    _ if body.len() >= MAX_BODY => self.state = State::Done(End::BodyCapped),
                    _ => {}
                }
            } else if body.len() >= self.body_limit {
                let capped = self.declared.is_some_and(|n| n > MAX_BODY as u64);
                self.state = State::Done(if capped { End::BodyCapped } else { End::Complete });
            }
        }
        if matches!(self.state, State::Done(_)) { Step::Done } else { Step::More }
    }

    fn scan_head(&mut self) {
        let window = &self.buf[..self.buf.len().min(MAX_HEAD)];
        let end = match pm_http::find_head_end(window) {
            Ok(Some(n)) => n,
            Ok(None) if self.buf.len() < MAX_HEAD => return,
            Ok(None) | Err(_) => {
                self.state = State::Done(End::HeadTooLarge);
                return;
            }
        };
        self.head_len = end;
        // Header lines: every line but the request line and the blank one.
        if self.buf[..end].iter().filter(|&&b| b == b'\n').count() > MAX_HEADERS + 2 {
            self.state = State::Done(End::TooManyHeaders);
            return;
        }
        let Ok(head) = pm_http::parse_request_head(&self.buf[..end]) else {
            self.state = State::Done(End::BadHead);
            return;
        };
        let chunked = header(&head.headers, "transfer-encoding")
            .is_some_and(|v| v.split(|&b| b == b',').any(|t| t.trim_ascii().eq_ignore_ascii_case(b"chunked")));
        let cl = header(&head.headers, "content-length").map(<[u8]>::to_vec);
        self.head = Some(head);
        if chunked {
            self.body_limit = MAX_BODY;
            self.state = State::Body { chunked: true };
            return;
        }
        match cl {
            None => self.state = State::Done(End::Complete),
            Some(v) => match std::str::from_utf8(&v).ok().and_then(|s| s.parse::<u64>().ok()) {
                None => self.state = State::Done(End::BadContentLength),
                Some(n) => {
                    self.declared = Some(n);
                    self.body_limit = usize::try_from(n).unwrap_or(usize::MAX).min(MAX_BODY);
                    self.state = State::Body { chunked: false };
                }
            },
        }
    }

    /// Ends reading (done, closed by the client or timed out) and returns what was kept.
    pub fn finish(self) -> Capture {
        let end = match self.state {
            State::Done(e) => e,
            State::Head | State::Body { .. } => End::Incomplete,
        };
        let head_complete = self.head_len > 0;
        let keep = if !head_complete {
            self.buf.len().min(MAX_HEAD)
        } else {
            self.head_len + (self.buf.len() - self.head_len).min(self.body_limit)
        };
        let mut raw = self.buf;
        raw.truncate(keep.min(MAX_INTERACTION));
        Capture {
            raw,
            head_len: head_complete.then_some(self.head_len),
            head: self.head,
            declared_body: self.declared,
            end,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn read(chunks: &[&[u8]]) -> Capture {
        let mut r = HttpReader::new();
        for c in chunks {
            if r.feed(c) == Step::Done {
                break;
            }
        }
        r.finish()
    }

    #[test]
    fn a_simple_get_is_complete_at_the_blank_line() {
        let req = b"GET /abc?x=1 HTTP/1.1\r\nHost: Oast.Test\r\nX-Odd:  spaced \r\n\r\n";
        let mut r = HttpReader::new();
        assert_eq!(r.feed(req), Step::Done);
        let c = r.finish();
        assert_eq!((c.end, c.raw.as_slice(), c.head_len), (End::Complete, &req[..], Some(req.len())));
        let h = c.head.as_ref().unwrap();
        assert_eq!((h.method.as_str(), h.target.as_str()), ("GET", "/abc?x=1"));
        assert_eq!(c.host(), Some(&b"Oast.Test"[..]));
        assert!(c.body().is_empty());
    }

    #[test]
    fn nothing_is_normalised() {
        // Bare LF, odd spacing, lower-case method, a NUL and high bytes: all stored exactly.
        let req = b"get /a\x00b HTTP/1.0\nHost:x\n\xff\xfe: v\nY:z\n\n";
        let c = read(&[req]);
        assert_eq!(c.raw, req);
        assert_eq!(c.head_len, Some(req.len()));
    }

    #[test]
    fn body_by_content_length_in_pieces() {
        let c = read(&[
            b"POST /x HTTP/1.1\r\nHost: a\r\nContent-Le",
            b"ngth: 11\r\n\r\nhello",
            b" world and the next request",
        ]);
        assert_eq!(c.end, End::Complete);
        assert_eq!(c.body(), b"hello world");
        assert_eq!(c.declared_body, Some(11));
        // Fewer bytes than declared: incomplete, what came is kept.
        let c = read(&[b"POST /x HTTP/1.1\r\nContent-Length: 11\r\n\r\nhello"]);
        assert_eq!((c.end, c.body()), (End::Incomplete, &b"hello"[..]));
    }

    #[test]
    fn the_body_is_capped_at_16_kib() {
        let mut req = b"POST /x HTTP/1.1\r\nContent-Length: 100000\r\n\r\n".to_vec();
        let head_len = req.len();
        req.extend(std::iter::repeat_n(b'a', 100_000));
        let c = read(&[&req]);
        assert_eq!(c.end, End::BodyCapped);
        assert_eq!(c.body().len(), MAX_BODY);
        assert_eq!(c.declared_body, Some(100_000));
        assert_eq!(c.raw, &req[..head_len + MAX_BODY]);
        // Exactly the cap is complete, not capped.
        let mut req = b"POST /x HTTP/1.1\r\nContent-Length: 16384\r\n\r\n".to_vec();
        req.extend(std::iter::repeat_n(b'b', MAX_BODY));
        assert_eq!(read(&[&req]).end, End::Complete);
        // Declared absurdly large (does not fit a usize on a 32-bit target either): still capped.
        let c = read(&[b"POST /x HTTP/1.1\r\nContent-Length: 99999999999999999999\r\n\r\nabc"]);
        assert_eq!(c.end, End::BadContentLength, "past u64");
        let c = read(&[b"POST /x HTTP/1.1\r\nContent-Length: 18446744073709551615\r\n\r\nabc"]);
        assert_eq!((c.end, c.body()), (End::Incomplete, &b"abc"[..]));
    }

    #[test]
    fn chunked_bodies_are_kept_as_received() {
        let body = b"4\r\nWiki\r\n5\r\npedia\r\n0\r\n\r\n";
        let mut req = b"POST /x HTTP/1.1\r\nTransfer-Encoding: gzip, Chunked\r\n\r\n".to_vec();
        req.extend_from_slice(body);
        let mut r = HttpReader::new();
        assert_eq!(r.feed(&req), Step::Done, "the final chunk ends reading");
        let c = r.finish();
        assert_eq!((c.end, c.body()), (End::Complete, &body[..]), "chunk framing included");
        // Without the end marker the reader waits, and a timer ends it with what came.
        let mut r = HttpReader::new();
        assert_eq!(r.feed(b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWi"), Step::More);
        assert_eq!(r.finish().body(), b"4\r\nWi");
        // An endless chunked body stops at the cap.
        let mut req = b"POST /x HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
        req.extend(std::iter::repeat_n(b'z', 50_000));
        let c = read(&[&req]);
        assert_eq!((c.end, c.body().len()), (End::BodyCapped, MAX_BODY));
    }

    #[test]
    fn head_limits() {
        // No end of head within 16 KiB.
        let junk = vec![b'a'; 40_000];
        let c = read(&[b"GET /", &junk]);
        assert_eq!((c.end, c.raw.len(), c.head_len), (End::HeadTooLarge, MAX_HEAD, None));
        // A head of exactly 16 KiB is accepted, one byte more is not.
        let fill = |total: usize| {
            let mut v = b"GET / HTTP/1.1\r\nX: ".to_vec();
            let tail = b"\r\n\r\n";
            v.extend(std::iter::repeat_n(b'v', total - v.len() - tail.len()));
            v.extend_from_slice(tail);
            assert_eq!(v.len(), total);
            v
        };
        assert_eq!(read(&[&fill(MAX_HEAD)]).end, End::Complete);
        let c = read(&[&fill(MAX_HEAD + 1)]);
        assert_eq!((c.end, c.raw.len()), (End::HeadTooLarge, MAX_HEAD));
        // 100 headers are fine, 101 are not.
        let many = |n: usize| {
            let mut v = b"GET / HTTP/1.1\r\n".to_vec();
            for i in 0..n {
                v.extend_from_slice(format!("H{i}: v\r\n").as_bytes());
            }
            v.extend_from_slice(b"\r\n");
            v
        };
        assert_eq!(read(&[&many(100)]).end, End::Complete);
        let c = read(&[&many(101)]);
        assert_eq!((c.end, c.head_len), (End::TooManyHeaders, Some(many(101).len())));
        assert_eq!(c.raw, many(101), "kept as evidence");
    }

    #[test]
    fn bad_and_incomplete_heads_are_kept() {
        let c = read(&[b"\x16\x03\x01\x02\x00\x01\x00\x01\xfc\x03\x03 binary garbage\n\n"]);
        assert_eq!(c.end, End::BadHead);
        assert!(c.head.is_none() && c.head_len.is_some());
        let c = read(&[b"GET /abc HTT"]);
        assert_eq!((c.end, c.raw.as_slice(), c.head_len), (End::Incomplete, &b"GET /abc HTT"[..], None));
        let c = read(&[]);
        assert_eq!((c.end, c.raw.len()), (End::Incomplete, 0));
        let c = read(&[b"GET / HTTP/1.1\r\nContent-Length: abc\r\n\r\nbody"]);
        assert_eq!((c.end, c.body().len()), (End::BadContentLength, 0));
    }

    #[test]
    fn nothing_after_the_request_is_stored() {
        let c = read(&[b"GET / HTTP/1.1\r\n\r\nGET /second HTTP/1.1\r\n\r\n"]);
        assert_eq!(c.raw, b"GET / HTTP/1.1\r\n\r\n");
        // Further feeds after Done change nothing.
        let mut r = HttpReader::new();
        assert_eq!(r.feed(b"GET / HTTP/1.1\r\n\r\n"), Step::Done);
        assert_eq!(r.feed(b"more"), Step::Done);
        assert_eq!(r.finish().raw, b"GET / HTTP/1.1\r\n\r\n");
    }

    #[test]
    fn cap_interaction_is_64_kib() {
        let big = vec![1u8; 100_000];
        assert_eq!(cap_interaction(&big).len(), MAX_INTERACTION);
        assert_eq!(cap_interaction(b"abc"), b"abc");
        const { assert!(MAX_HEAD + MAX_BODY <= MAX_INTERACTION) };
    }

    /// Request-ish strings: a mix of valid pieces and junk so the parser's branches are reached.
    fn requestish() -> impl Strategy<Value = Vec<u8>> {
        let piece = prop_oneof![
            Just(b"GET / HTTP/1.1\r\n".to_vec()),
            Just(b"POST /p HTTP/1.1\r\n".to_vec()),
            Just(b"Host: oast.test\r\n".to_vec()),
            Just(b"Content-Length: 5\r\n".to_vec()),
            Just(b"Content-Length: 99999\r\n".to_vec()),
            Just(b"Transfer-Encoding: chunked\r\n".to_vec()),
            Just(b"\r\n".to_vec()),
            Just(b"\n".to_vec()),
            Just(b"0\r\n\r\n".to_vec()),
            proptest::collection::vec(any::<u8>(), 0..64),
        ];
        proptest::collection::vec(piece, 0..40).prop_map(|v| v.concat())
    }

    proptest! {
        /// No panic, the limits hold and what is stored is exactly a prefix of what was sent, whatever the chunks.
        #[test]
        fn never_panics_limits_hold_and_bytes_in_are_bytes_stored(
            input in requestish(),
            cuts in proptest::collection::vec(1usize..2000, 1..8),
        ) {
            let mut r = HttpReader::new();
            let mut rest = &input[..];
            let mut i = 0;
            while !rest.is_empty() {
                let n = cuts[i % cuts.len()].min(rest.len());
                i += 1;
                let (a, b) = rest.split_at(n);
                rest = b;
                if r.feed(a) == Step::Done { break; }
            }
            let c = r.finish();
            prop_assert!(c.raw.len() <= MAX_HEAD + MAX_BODY);
            prop_assert!(c.raw.len() <= MAX_INTERACTION);
            prop_assert_eq!(&c.raw[..], &input[..c.raw.len()]);
            prop_assert!(c.body().len() <= MAX_BODY);
            if let Some(n) = c.head_len {
                prop_assert!(n <= c.raw.len() && n <= MAX_HEAD);
            }
            // The outcome does not depend on the chunking.
            let mut whole = HttpReader::new();
            let _ = whole.feed(&input);
            let w = whole.finish();
            prop_assert_eq!((c.end, &c.raw), (w.end, &w.raw));
        }

        /// A well-formed request with a body up to the cap is stored byte for byte.
        #[test]
        fn complete_requests_are_stored_whole(body in proptest::collection::vec(any::<u8>(), 0..MAX_BODY), extra in "[a-z]{0,40}") {
            let mut req = format!("POST /{extra} HTTP/1.1\r\nHost: oast.test\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            req.extend_from_slice(&body);
            let c = read(&[&req]);
            prop_assert_eq!(c.end, End::Complete);
            prop_assert_eq!(c.raw, req);
        }
    }
}
