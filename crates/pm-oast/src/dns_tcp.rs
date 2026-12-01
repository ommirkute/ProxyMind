//! DNS over TCP framing (RFC 1035 section 4.2.2), sans-I/O: every message has a 2-byte big-endian length in front.
//!
//! The limits are the server's (ADR-0024 section 4): a message is at most 512 bytes and never empty, and a connection
//! carries at most 4 queries. The 10-second idle limit is a timer, so it belongs to the caller (see [`IDLE`]). A
//! resolver may retry over TCP after a lost UDP answer; nothing else is expected on this port.

use std::time::Duration;

/// Longest message accepted (queries are tiny; the answers we send never exceed this either).
pub const MAX_MESSAGE: usize = 512;
/// Queries served on one connection; the next one closes it.
pub const MAX_QUERIES: usize = 4;
/// Idle time before the caller closes a connection.
pub const IDLE: Duration = Duration::from_secs(10);
/// Bytes held back at most: a few frames' worth, so a fast sender cannot make the buffer grow.
const MAX_BUFFERED: usize = 4 * (MAX_MESSAGE + 2);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpError {
    /// A frame that says its message is empty.
    EmptyMessage,
    /// A frame that says its message is longer than [`MAX_MESSAGE`].
    TooLong(usize),
    /// More than [`MAX_QUERIES`] messages on one connection.
    TooManyQueries,
    /// The caller fed more than the reader will hold; it must take messages out before feeding more.
    Overflow,
}

impl std::fmt::Display for TcpError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TcpError::EmptyMessage => write!(f, "empty DNS message"),
            TcpError::TooLong(n) => write!(f, "DNS message of {n} bytes (at most {MAX_MESSAGE})"),
            TcpError::TooManyQueries => write!(f, "more than {MAX_QUERIES} queries on one connection"),
            TcpError::Overflow => write!(f, "too much buffered"),
        }
    }
}

impl std::error::Error for TcpError {}

/// Reads length-prefixed messages from a byte stream in any chunking.
#[derive(Debug, Default)]
pub struct TcpReader {
    buf: Vec<u8>,
    delivered: usize,
}

impl TcpReader {
    pub fn new() -> TcpReader {
        TcpReader::default()
    }

    /// Adds bytes read from the socket. Fails as soon as a frame header is over the limits, without waiting for
    /// the message body.
    pub fn feed(&mut self, data: &[u8]) -> Result<(), TcpError> {
        if self.buf.len() + data.len() > MAX_BUFFERED {
            return Err(TcpError::Overflow);
        }
        self.buf.extend_from_slice(data);
        self.check_header()
    }

    fn check_header(&self) -> Result<(), TcpError> {
        if self.buf.len() >= 2 {
            match usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]])) {
                0 => return Err(TcpError::EmptyMessage),
                n if n > MAX_MESSAGE => return Err(TcpError::TooLong(n)),
                _ => {}
            }
        }
        Ok(())
    }

    /// The next complete message, if one has arrived. Counts it against [`MAX_QUERIES`].
    pub fn next_message(&mut self) -> Result<Option<Vec<u8>>, TcpError> {
        self.check_header()?;
        if self.buf.len() < 2 {
            return Ok(None);
        }
        let n = usize::from(u16::from_be_bytes([self.buf[0], self.buf[1]]));
        if self.buf.len() < 2 + n {
            return Ok(None);
        }
        if self.delivered >= MAX_QUERIES {
            return Err(TcpError::TooManyQueries);
        }
        self.delivered += 1;
        let msg = self.buf[2..2 + n].to_vec();
        self.buf.drain(..2 + n);
        // The header of the next frame (already buffered) is checked on the next call, or here.
        self.check_header()?;
        Ok(Some(msg))
    }

    /// Messages handed out so far.
    pub fn delivered(&self) -> usize {
        self.delivered
    }

    /// Bytes buffered (an incomplete frame).
    pub fn buffered(&self) -> usize {
        self.buf.len()
    }
}

/// A message with its length prefix. `None` when it does not fit in 16 bits (never for our answers).
pub fn frame(message: &[u8]) -> Option<Vec<u8>> {
    let n = u16::try_from(message.len()).ok()?;
    let mut v = Vec::with_capacity(message.len() + 2);
    v.extend_from_slice(&n.to_be_bytes());
    v.extend_from_slice(message);
    Some(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn frames_and_reads_back() {
        let f = frame(b"hello").unwrap();
        assert_eq!(f, [0, 5, b'h', b'e', b'l', b'l', b'o']);
        let mut r = TcpReader::new();
        r.feed(&f).unwrap();
        assert_eq!(r.next_message().unwrap().unwrap(), b"hello");
        assert_eq!(r.next_message().unwrap(), None);
        assert_eq!(r.buffered(), 0);
        assert!(frame(&vec![0; 70_000]).is_none());
    }

    #[test]
    fn byte_at_a_time_and_several_messages_in_one_read() {
        let mut stream = frame(b"one").unwrap();
        stream.extend(frame(b"two").unwrap());
        let mut r = TcpReader::new();
        let mut got = Vec::new();
        for b in &stream {
            r.feed(&[*b]).unwrap();
            while let Some(m) = r.next_message().unwrap() {
                got.push(m);
            }
        }
        assert_eq!(got, [b"one".to_vec(), b"two".to_vec()]);
        let mut r = TcpReader::new();
        r.feed(&stream).unwrap();
        assert_eq!(r.next_message().unwrap().unwrap(), b"one");
        assert_eq!(r.next_message().unwrap().unwrap(), b"two");
    }

    #[test]
    fn limits() {
        let mut r = TcpReader::new();
        assert_eq!(r.feed(&[0, 0]), Err(TcpError::EmptyMessage));
        let mut r = TcpReader::new();
        assert_eq!(r.feed(&[0x02, 0x01]), Err(TcpError::TooLong(513)), "refused before the body arrives");
        let mut r = TcpReader::new();
        r.feed(&[0x02, 0x00]).unwrap();
        r.feed(&[7; 512]).unwrap();
        assert_eq!(r.next_message().unwrap().unwrap().len(), 512, "exactly 512 is fine");
        // One byte of a header is not enough to decide.
        let mut r = TcpReader::new();
        r.feed(&[0xff]).unwrap();
        assert_eq!(r.next_message().unwrap(), None);
        assert_eq!(r.feed(&[0xff]), Err(TcpError::TooLong(65535)));
    }

    #[test]
    fn the_fifth_query_closes_the_connection() {
        let mut r = TcpReader::new();
        for i in 0..MAX_QUERIES {
            r.feed(&frame(&[i as u8]).unwrap()).unwrap();
            assert!(r.next_message().unwrap().is_some());
        }
        r.feed(&frame(b"x").unwrap()).unwrap();
        assert_eq!(r.next_message(), Err(TcpError::TooManyQueries));
        assert_eq!(r.delivered(), MAX_QUERIES);
    }

    #[test]
    fn the_buffer_is_bounded() {
        let mut r = TcpReader::new();
        r.feed(&[0x02, 0x00]).unwrap();
        assert_eq!(r.feed(&vec![0; MAX_BUFFERED]), Err(TcpError::Overflow));
        assert!(r.buffered() <= MAX_BUFFERED);
    }

    proptest! {
        #[test]
        fn any_bytes_in_any_chunks_never_panic_and_stay_bounded(
            chunks in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..300), 0..20)
        ) {
            let mut r = TcpReader::new();
            for c in chunks {
                if r.feed(&c).is_err() { break; }
                loop {
                    match r.next_message() {
                        Ok(Some(m)) => prop_assert!((1..=MAX_MESSAGE).contains(&m.len())),
                        Ok(None) => break,
                        Err(_) => return Ok(()),
                    }
                }
                prop_assert!(r.buffered() <= MAX_BUFFERED);
                prop_assert!(r.delivered() <= MAX_QUERIES);
            }
        }

        #[test]
        fn framed_messages_come_back_equal_whatever_the_chunking(
            msgs in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 1..=MAX_MESSAGE), 1..=MAX_QUERIES),
            cut in 1usize..700,
        ) {
            let stream: Vec<u8> = msgs.iter().flat_map(|m| frame(m).unwrap()).collect();
            let mut r = TcpReader::new();
            let mut got = Vec::new();
            for c in stream.chunks(cut) {
                r.feed(c).unwrap();
                while let Some(m) = r.next_message().unwrap() { got.push(m); }
            }
            prop_assert_eq!(got, msgs);
        }
    }
}
