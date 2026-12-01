//! A sans-I/O SMTP receiving session for the hosted callback server (ADR-0024 section 4).
//!
//! Bytes in, reply bytes and finished messages out; no sockets and no timers (the 30-second session deadline is the
//! caller's). It sits beside the lab-mode listener in `smtp.rs`, which is unchanged; this one adds what a server on the
//! internet needs:
//!
//! - **`RCPT TO` is validated at RCPT time** through a hook. An address the hook refuses gets `550`; nothing about it
//!   is kept. [`zone_validator`] is the hook the server uses: the domain is the zone or below and a label verifies as
//!   an id (ADR-0024 section 2).
//! - **Limits:** command lines of 1 KiB (`500`, then the session closes), 20 recipients (the 21st gets `452`), a
//!   message of 64 KiB (`552` and the session closes the moment it is exceeded, so memory stays bounded).
//! - **`VRFY`, `EXPN`, `AUTH`, `STARTTLS` and every unknown command get `502`.** No `250-` extensions are offered.
//! - **Nothing is forwarded and no bounce is generated:** the session cannot send anything but its own replies.
//! - **Bytes in are bytes stored:** [`Message::data`] is the message exactly as received up to the closing dot line
//!   (dot-stuffing and line endings untouched), at most 64 KiB, and a prefix of what the client sent.

use crate::dns::in_zone;
use crate::http_reader::MAX_INTERACTION;
use crate::ids::{KeyRing, Window, find_in_labels, verify};

/// Longest command line (including CRLF) accepted.
pub const MAX_LINE: usize = 1024;
/// Recipients per message; the next one is refused.
pub const MAX_RCPT: usize = 20;
/// Largest message stored, and accepted.
pub const MAX_DATA: usize = MAX_INTERACTION;
/// Longest recipient address accepted (RFC 5321: 254).
pub const MAX_ADDRESS: usize = 254;
/// Longest sender kept.
const MAX_FROM: usize = 200;

/// A recipient that was accepted: the address as given and the correlation id the hook found in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rcpt {
    pub address: String,
    pub id: String,
}

/// A message that reached its closing dot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub from: String,
    pub rcpts: Vec<Rcpt>,
    /// The message as received, without the closing dot line.
    pub data: Vec<u8>,
}

/// What a call produced.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Output {
    /// Bytes to write to the client (whole CRLF-terminated lines).
    pub reply: Vec<u8>,
    /// Messages completed by this input.
    pub messages: Vec<Message>,
    /// Close the connection after writing `reply`.
    pub close: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Command,
    Data,
    Closed,
}

/// A session. `V` is the recipient hook: `Some(id)` accepts the address (its canonical, lower-case form, without
/// angle brackets, is passed) and names the correlation id it carries; `None` refuses it with `550`.
pub struct Session<V> {
    hostname: String,
    validate: V,
    mode: Mode,
    line: Vec<u8>,
    greeted: bool,
    from: Option<String>,
    rcpts: Vec<Rcpt>,
    data: Vec<u8>,
}

impl<V: Fn(&str) -> Option<String>> Session<V> {
    pub fn new(hostname: &str, validate: V) -> Session<V> {
        Session {
            hostname: hostname.to_string(),
            validate,
            mode: Mode::Command,
            line: Vec::new(),
            greeted: false,
            from: None,
            rcpts: Vec::new(),
            data: Vec::new(),
        }
    }

    /// The first line to write when the client connects.
    pub fn greeting(&self) -> Vec<u8> {
        format!("220 {} ESMTP\r\n", self.hostname).into_bytes()
    }

    pub fn is_closed(&self) -> bool {
        self.mode == Mode::Closed
    }

    /// Bytes held for an unfinished line or message (bounded by [`MAX_DATA`] plus one line).
    pub fn buffered(&self) -> usize {
        self.line.len() + self.data.len()
    }

    /// Takes bytes read from the client.
    pub fn feed(&mut self, input: &[u8]) -> Output {
        let mut out = Output::default();
        for &b in input {
            if self.mode == Mode::Closed {
                break;
            }
            self.line.push(b);
            if b == b'\n' {
                let line = std::mem::take(&mut self.line);
                match self.mode {
                    Mode::Command => self.command(&line, &mut out),
                    Mode::Data => self.data_line(&line, &mut out),
                    Mode::Closed => {}
                }
            } else if self.mode == Mode::Command && self.line.len() >= MAX_LINE {
                // A command line over the limit: no more input is read.
                self.reply(&mut out, "500 line too long");
                self.close(&mut out);
            } else if self.mode == Mode::Data
                && self.data.len() + self.line.len() > MAX_DATA
                && !b".\r\n".starts_with(&self.line)
            {
                // (A pending closing dot line is not message data, so it may sit past the limit.)
                self.reply(&mut out, "552 message too large");
                self.close(&mut out);
            }
        }
        out
    }

    fn reply(&self, out: &mut Output, text: &str) {
        out.reply.extend_from_slice(text.as_bytes());
        out.reply.extend_from_slice(b"\r\n");
    }

    fn close(&mut self, out: &mut Output) {
        self.mode = Mode::Closed;
        self.line.clear();
        self.data.clear();
        out.close = true;
    }

    fn reset(&mut self) {
        self.from = None;
        self.rcpts.clear();
        self.data.clear();
    }

    fn data_line(&mut self, line: &[u8], out: &mut Output) {
        let trimmed = line.strip_suffix(b"\n").unwrap_or(line);
        let trimmed = trimmed.strip_suffix(b"\r").unwrap_or(trimmed);
        if trimmed == b"." {
            let msg = Message {
                from: self.from.take().unwrap_or_default(),
                rcpts: std::mem::take(&mut self.rcpts),
                data: std::mem::take(&mut self.data),
            };
            out.messages.push(msg);
            self.mode = Mode::Command;
            self.reply(out, "250 OK: accepted");
        } else if self.data.len() + line.len() > MAX_DATA {
            self.reply(out, "552 message too large");
            self.close(out);
        } else {
            self.data.extend_from_slice(line);
        }
    }

    fn command(&mut self, line: &[u8], out: &mut Output) {
        let text = String::from_utf8_lossy(line);
        let text = text.trim();
        let upper = text.to_ascii_uppercase();
        let host = self.hostname.clone();
        if upper.starts_with("EHLO") || upper.starts_with("HELO") {
            self.greeted = true;
            self.reset();
            self.reply(out, &format!("250 {host}"));
        } else if let Some(arg) = after(text, &upper, "MAIL FROM:") {
            if !self.greeted {
                self.reply(out, "503 EHLO first");
            } else if self.from.is_some() {
                self.reply(out, "503 sender already given");
            } else {
                self.from = Some(arg.chars().take(MAX_FROM).collect());
                self.rcpts.clear();
                self.reply(out, "250 OK");
            }
        } else if let Some(arg) = after(text, &upper, "RCPT TO:") {
            self.rcpt(arg, out);
        } else if upper == "DATA" {
            if self.from.is_none() {
                self.reply(out, "503 MAIL first");
            } else if self.rcpts.is_empty() {
                self.reply(out, "503 RCPT first");
            } else {
                self.mode = Mode::Data;
                self.data.clear();
                self.reply(out, "354 end with <CRLF>.<CRLF>");
            }
        } else if upper == "RSET" {
            self.reset();
            self.reply(out, "250 OK");
        } else if upper == "NOOP" {
            self.reply(out, "250 OK");
        } else if upper == "QUIT" {
            self.reply(out, "221 bye");
            self.close(out);
        } else {
            // VRFY, EXPN, AUTH, STARTTLS, BDAT and everything unknown.
            self.reply(out, "502 not implemented");
        }
    }

    fn rcpt(&mut self, arg: &str, out: &mut Output) {
        if self.from.is_none() {
            return self.reply(out, "503 MAIL first");
        }
        if self.rcpts.len() >= MAX_RCPT {
            return self.reply(out, "452 too many recipients");
        }
        let Some(address) = parse_path(arg) else {
            return self.reply(out, "501 bad address");
        };
        match (self.validate)(&address) {
            Some(id) => {
                self.rcpts.push(Rcpt { address, id });
                self.reply(out, "250 OK");
            }
            None => self.reply(out, "550 5.1.1 no such user"),
        }
    }
}

/// The argument after `prefix` (matched case-insensitively against `upper`, the upper-cased `text`).
fn after<'a>(text: &'a str, upper: &str, prefix: &str) -> Option<&'a str> {
    upper.starts_with(prefix).then(|| text[prefix.len()..].trim())
}

/// `<address>` (optionally followed by parameters) to the bare lower-case address. `None` when it is not a path, is
/// empty, too long or has a character a mailbox cannot have here (control characters, spaces, brackets, quotes).
fn parse_path(arg: &str) -> Option<String> {
    let inner = arg.strip_prefix('<')?;
    let (addr, _params) = inner.split_once('>')?;
    // A source route (`@a,@b:user@host`) is obsolete; take the mailbox after the last colon.
    let addr = addr.rsplit_once(':').map_or(addr, |(_, m)| m);
    let ok = !addr.is_empty()
        && addr.len() <= MAX_ADDRESS
        && addr.matches('@').count() == 1
        && addr
            .bytes()
            .all(|c| c.is_ascii_graphic() && !matches!(c, b'<' | b'>' | b'"' | b'(' | b')' | b',' | b';' | b'\\'));
    ok.then(|| addr.to_ascii_lowercase())
}

/// The recipient hook for a zone: the domain must be the zone or below, and the local part or a label of the domain
/// left of the zone must verify as an id. Refusing anything else at RCPT time keeps unverifiable mail out of storage.
pub fn zone_validator<'a>(
    zone: &'a str,
    keys: &'a KeyRing,
    now_ms: i64,
    window: Window,
) -> impl Fn(&str) -> Option<String> + 'a {
    move |address: &str| {
        let (local, domain) = address.rsplit_once('@')?;
        if !in_zone(domain, zone) {
            return None;
        }
        if let Ok(v) = verify(local, keys, now_ms, window) {
            return Some(v.id);
        }
        let below = domain.strip_suffix(zone.trim_end_matches('.').to_ascii_lowercase().as_str())?;
        let labels = local.split('.').chain(below.split('.')).filter(|l| !l.is_empty());
        find_in_labels(labels, keys, now_ms, window).map(|(_, v)| v.id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{IdKey, derive};
    use proptest::prelude::*;

    const NOW: i64 = 1_767_225_600_000 + 10 * 86_400_000;

    fn keys() -> KeyRing {
        let mut k = KeyRing::new();
        k.insert(7, IdKey::from_bytes(&[1; 32]));
        k
    }

    fn id() -> String {
        derive(&IdKey::from_bytes(&[1; 32]), 7, 10, &[3; 10])
    }

    fn text(o: &Output) -> String {
        String::from_utf8_lossy(&o.reply).into_owned()
    }

    /// Runs a script against a zone-validating session and returns every reply and message.
    fn run(script: &str) -> (String, Vec<Message>, bool) {
        let k = keys();
        let mut s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
        let o = s.feed(script.as_bytes());
        (text(&o), o.messages, o.close)
    }

    #[test]
    fn a_valid_message_is_accepted_and_stored_as_received() {
        let i = id();
        let script = format!(
            "EHLO target\r\nMAIL FROM:<app@shop.test>\r\nRCPT TO:<pm@{i}.oast.test>\r\nRCPT TO:<{}@oast.test>\r\nDATA\r\n\
             Subject: reset\r\n..dot stuffed\r\n\r\nclick\r\n.\r\nQUIT\r\n",
            i.to_ascii_uppercase()
        );
        let (out, msgs, close) = run(&script);
        assert_eq!(
            out,
            "250 oast.test\r\n250 OK\r\n250 OK\r\n250 OK\r\n354 end with <CRLF>.<CRLF>\r\n250 OK: accepted\r\n221 bye\r\n"
        );
        assert!(close);
        assert_eq!(msgs.len(), 1);
        let m = &msgs[0];
        assert_eq!(m.from, "<app@shop.test>");
        assert_eq!(m.rcpts.len(), 2);
        assert_eq!(m.rcpts[0], Rcpt { address: format!("pm@{i}.oast.test"), id: i.clone() });
        assert_eq!(m.rcpts[1].id, i, "upper case in the local part folds");
        assert_eq!(m.data, b"Subject: reset\r\n..dot stuffed\r\n\r\nclick\r\n", "no unstuffing, no normalising");
    }

    #[test]
    fn greeting_and_bare_lf() {
        let k = keys();
        let s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
        assert_eq!(s.greeting(), b"220 oast.test ESMTP\r\n");
        let i = id();
        let (out, msgs, _) = run(&format!("helo x\nmail from:<a@b.test>\nrcpt to:<{i}@oast.test>\ndata\nhello\n.\n"));
        assert!(out.ends_with("250 OK: accepted\r\n"), "{out}");
        assert_eq!(msgs[0].data, b"hello\n");
    }

    #[test]
    fn unknown_domain_and_bad_ids_get_550() {
        let i = id();
        let other = derive(&IdKey::from_bytes(&[9; 32]), 7, 10, &[3; 10]);
        let mut flipped = i.clone().into_bytes();
        flipped[0] = if flipped[0] == b'a' { b'b' } else { b'a' };
        let flipped = String::from_utf8(flipped).unwrap();
        for rcpt in [
            format!("{i}@example.org"),
            format!("{i}@evil-oast.test"),
            format!("{i}@oast.test.example.org"),
            "someone@oast.test".to_string(),
            format!("{other}@oast.test"),
            format!("x@{other}.oast.test"),
            format!("{flipped}@oast.test"),
            "postmaster@oast.test".to_string(),
        ] {
            let (out, msgs, _) = run(&format!("EHLO x\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<{rcpt}>\r\nDATA\r\n"));
            assert!(out.contains("550 5.1.1 no such user\r\n"), "{rcpt}: {out}");
            assert!(out.ends_with("503 RCPT first\r\n"), "nothing was accepted: {out}");
            assert!(msgs.is_empty());
        }
        // A valid id in the domain labels works, anywhere left of the zone.
        let (out, _, _) = run(&format!("EHLO x\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<pm@data.{i}.more.oast.test>\r\n"));
        assert!(out.ends_with("250 OK\r\n") && !out.contains("550"), "{out}");
        // An id older than the window, or from the future, is refused like any other unknown id.
        let old = derive(&IdKey::from_bytes(&[1; 32]), 7, 0, &[3; 10]);
        let k = keys();
        let w = Window { max_age_days: 5, max_future_days: 0 };
        let mut s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, w));
        let o = s.feed(format!("EHLO x\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<{old}@oast.test>\r\n").as_bytes());
        assert!(text(&o).ends_with("550 5.1.1 no such user\r\n"));
    }

    #[test]
    fn the_twenty_first_recipient_is_refused() {
        let i = id();
        let mut script = String::from("EHLO x\r\nMAIL FROM:<a@b.test>\r\n");
        for n in 0..21 {
            script.push_str(&format!("RCPT TO:<u{n}@{i}.oast.test>\r\n"));
        }
        let (out, _, close) = run(&script);
        let lines: Vec<&str> = out.lines().collect();
        assert_eq!(lines.len(), 2 + 21);
        assert!(lines[2..22].iter().all(|l| *l == "250 OK"), "recipients 1 to 20");
        assert_eq!(lines[22], "452 too many recipients", "the 21st");
        assert!(!close, "the session goes on and may send what it has");
    }

    #[test]
    fn oversize_messages_are_refused_and_the_session_closes() {
        let i = id();
        let head = format!("EHLO x\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<{i}@oast.test>\r\nDATA\r\n");
        let k = keys();
        let mut s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
        s.feed(head.as_bytes());
        // Exactly 64 KiB of message is accepted (lines of 100 bytes plus CRLF).
        let line = format!("{}\r\n", "x".repeat(98));
        let n = MAX_DATA / line.len();
        let body = line.repeat(n);
        assert!(body.len() <= MAX_DATA);
        let o = s.feed(body.as_bytes());
        assert!(o.reply.is_empty() && !o.close);
        let o = s.feed(b".\r\n");
        assert_eq!(o.messages[0].data.len(), body.len());
        // Oversize: refused as soon as the limit is passed, and nothing more is read or kept.
        let mut s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
        s.feed(head.as_bytes());
        let big = format!("{}\r\n", "y".repeat(500)).repeat(200); // 100,400 bytes
        let o = s.feed(big.as_bytes());
        assert_eq!(text(&o), "552 message too large\r\n");
        assert!(o.close && o.messages.is_empty() && s.is_closed());
        assert_eq!(s.buffered(), 0);
        assert_eq!(s.feed(b".\r\n"), Output::default(), "closed sessions ignore input");
    }

    #[test]
    fn a_single_endless_line_is_bounded_too() {
        let i = id();
        let k = keys();
        let mut s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
        let o = s.feed(&vec![b'A'; 5_000]);
        assert_eq!(text(&o), "500 line too long\r\n");
        assert!(o.close);
        let mut s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
        s.feed(format!("EHLO x\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<{i}@oast.test>\r\nDATA\r\n").as_bytes());
        let o = s.feed(&vec![b'B'; MAX_DATA + 10]);
        assert_eq!(text(&o), "552 message too large\r\n");
        // A command line of exactly the limit minus the newline is fine; one more byte is not.
        let mut s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
        let ok = format!("NOOP{}\r\n", " ".repeat(MAX_LINE - 6));
        assert_eq!(ok.len(), MAX_LINE);
        assert_eq!(text(&s.feed(ok.as_bytes())), "250 OK\r\n");
        let too_long = format!("NOOP{}\r\n", " ".repeat(MAX_LINE - 5));
        assert_eq!(text(&s.feed(too_long.as_bytes())), "500 line too long\r\n");
    }

    #[test]
    fn unsupported_commands_and_bad_sequences() {
        let (out, _, _) = run("VRFY a\r\nEXPN b\r\nAUTH PLAIN x\r\nSTARTTLS\r\nBDAT 5\r\nWHAT\r\n");
        assert_eq!(out.lines().filter(|l| *l == "502 not implemented").count(), 6);
        let i = id();
        let (out, _, _) = run(&format!(
            "MAIL FROM:<a@b.test>\r\nRCPT TO:<{i}@oast.test>\r\nDATA\r\nEHLO x\r\nRCPT TO:<{i}@oast.test>\r\nDATA\r\n"
        ));
        assert_eq!(
            out.lines().collect::<Vec<_>>(),
            ["503 EHLO first", "503 MAIL first", "503 MAIL first", "250 oast.test", "503 MAIL first", "503 MAIL first"]
        );
        let (out, _, _) =
            run("EHLO x\r\nMAIL FROM:<a@b.test>\r\nMAIL FROM:<c@d.test>\r\nRSET\r\nMAIL FROM:<c@d.test>\r\nNOOP\r\n");
        assert_eq!(out.lines().nth(2), Some("503 sender already given"));
        assert!(out.ends_with("250 OK\r\n250 OK\r\n"));
        // Malformed paths.
        for bad in ["a@b", "<>", "<a b@oast.test>", "<a@oast.test", "<a@@oast.test>", "<a\"@oast.test>"] {
            let (out, _, _) = run(&format!("EHLO x\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:{bad}\r\n"));
            assert!(out.ends_with("501 bad address\r\n"), "{bad}: {out}");
        }
    }

    #[test]
    fn a_sender_to_a_victim_produces_no_bounce_bytes() {
        // A bounce would be outbound mail; the session can only write replies, and the null or victim sender
        // changes nothing about them.
        let i = id();
        for from in ["<victim@example.org>", "<>"] {
            let (out, msgs, _) = run(&format!(
                "EHLO x\r\nMAIL FROM:{from}\r\nRCPT TO:<nobody@oast.test>\r\nRCPT TO:<{i}@oast.test>\r\nDATA\r\nx\r\n.\r\nQUIT\r\n"
            ));
            assert_eq!(msgs.len(), 1);
            assert!(out.lines().all(|l| l.as_bytes()[..3].iter().all(u8::is_ascii_digit)), "only numbered replies");
        }
    }

    #[test]
    fn the_session_works_with_a_plain_closure_hook() {
        let mut s = Session::new("h", |a: &str| a.ends_with("@ok.test").then(|| a.to_string()));
        let o = s.feed(b"EHLO x\r\nMAIL FROM:<a@b>\r\nRCPT TO:<u@ok.test>\r\nRCPT TO:<u@no.test>\r\n");
        assert!(text(&o).ends_with("250 OK\r\n550 5.1.1 no such user\r\n"));
    }

    proptest! {
        /// Any bytes in any chunking: no panic, memory stays bounded, every message holds at most 64 KiB and is a
        /// contiguous run of the input (bytes in are bytes stored), and no more than 20 recipients are accepted.
        #[test]
        fn never_panics_and_limits_hold(
            input in proptest::collection::vec(prop_oneof![
                Just(b"EHLO x\r\n".to_vec()),
                Just(b"MAIL FROM:<a@b.test>\r\n".to_vec()),
                Just(format!("RCPT TO:<{}@oast.test>\r\n", id()).into_bytes()),
                Just(b"RCPT TO:<x@nowhere.test>\r\n".to_vec()),
                Just(b"DATA\r\n".to_vec()),
                Just(b".\r\n".to_vec()),
                Just(b"RSET\r\n".to_vec()),
                Just(vec![b'q'; 700]),
                proptest::collection::vec(any::<u8>(), 0..80),
            ], 0..120).prop_map(|v| v.concat()),
            cut in 1usize..3000,
        ) {
            let k = keys();
            let mut s = Session::new("oast.test", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
            let mut msgs = Vec::new();
            for chunk in input.chunks(cut) {
                let o = s.feed(chunk);
                msgs.extend(o.messages);
                prop_assert!(s.buffered() <= MAX_DATA + 4);
            }
            for m in &msgs {
                prop_assert!(m.data.len() <= MAX_DATA);
                prop_assert!(m.rcpts.len() <= MAX_RCPT && !m.rcpts.is_empty());
                prop_assert!(input.windows(m.data.len().max(1)).any(|w| w == &m.data[..]) || m.data.is_empty());
            }
        }

        /// Chunking does not change what the session says or keeps.
        #[test]
        fn chunking_does_not_matter(input in proptest::collection::vec(any::<u8>(), 0..400), cut in 1usize..50) {
            let k = keys();
            let run = |chunks: Vec<&[u8]>| {
                let mut s = Session::new("h", zone_validator("oast.test", &k, NOW, Window::DEFAULT));
                let (mut reply, mut msgs) = (Vec::new(), Vec::new());
                for c in chunks {
                    let o = s.feed(c);
                    reply.extend(o.reply);
                    msgs.extend(o.messages);
                }
                (reply, msgs)
            };
            prop_assert_eq!(run(vec![&input]), run(input.chunks(cut).collect()));
        }
    }
}
