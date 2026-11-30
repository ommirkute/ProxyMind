//! What a recorded message says about itself, read from its bytes and nothing else.
//!
//! The capture upload (ADR-0023 step 7) never believes the summary a client sends along with the bytes of an exchange:
//! the method, path, host, port and status that go into the history table are worked out here, from the request and
//! the response exactly as they were recorded. Reading is all this does. The bytes are looked at, never changed, never
//! normalised, and nothing is I/O (the crate stays easy to test and fuzz).
//!
//! The same text forms the recorder stores are understood: HTTP/1.x as it came off the wire (bare LF included), the
//! HTTP/2 and HTTP/3 text forms (`GET /a HTTP/2` with `host:` standing for `:authority`), an absolute-form target
//! (`GET http://h/p HTTP/1.1`, which the proxy rewrites to origin-form before it records, so it is rare here), and a
//! request that is not HTTP at all (an error, not a guess).

use crate::{HttpError, Result, find_head_end, split_absolute_target};

/// The parts of a request that the history table keeps as columns, as the bytes say them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequestSummary {
    /// The method as written on the request line (case kept).
    pub method: String,
    /// The origin-form target: the path with its query (`/a?b=1`); `*` for an `OPTIONS *`; the authority of a `CONNECT`.
    /// An absolute-form target is reduced to its path.
    pub path: String,
    /// The host the request names: an absolute-form target's authority, else the `Host` header (which is `:authority`
    /// in the HTTP/2 and HTTP/3 text forms). Brackets of an IPv6 literal are dropped, as the recorder drops them. `None`
    /// when the request names none (HTTP/1.0 without `Host`).
    pub host: Option<String>,
    /// The port the host part names, when it names one (`example.com:8443`); `None` otherwise (the default of the scheme
    /// then applies, and the bytes cannot say more).
    pub port: Option<u16>,
    /// The version token of the request line (`HTTP/1.1`, `HTTP/2`).
    pub version: String,
}

/// Reads the request line and the `Host` header of `raw`. The body is never looked at.
///
/// The request line must be one (a method, a target and an `HTTP/` version, all text). The headers are scanned
/// **leniently**, because a request a tester edited and replayed is recorded as it was sent: a folded line (a
/// continuation that starts with a space or a tab), a line with no colon or a header name that is not text is skipped, not
/// an error, and the first `Host` wins, as everywhere else in the workspace. (`parse_request_head`, which the proxy uses to
/// decide how to forward, stays strict.)
///
/// `Err` when the head is incomplete or the request line is not one.
pub fn summarize_request(raw: &[u8]) -> Result<RequestSummary> {
    let end = find_head_end(raw)?.ok_or(HttpError::BadHead("incomplete request head"))?;
    let mut lines = raw[..end].split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let first = lines.next().filter(|l| !l.is_empty()).ok_or(HttpError::BadHead("empty request"))?;
    let mut parts = first.splitn(3, |&b| b == b' ');
    let text =
        |b: &[u8], what: &'static str| std::str::from_utf8(b).map(str::to_string).map_err(|_| HttpError::BadHead(what));
    let method = text(parts.next().unwrap_or_default(), "method is not UTF-8")?;
    let target = text(parts.next().ok_or(HttpError::BadHead("missing target"))?, "target is not UTF-8")?;
    let version = text(parts.next().ok_or(HttpError::BadHead("missing version"))?, "version is not UTF-8")?;
    if method.is_empty() || !version.starts_with("HTTP/") {
        return Err(HttpError::BadHead("bad request line"));
    }
    let mut host_header: Option<String> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line[0] == b' ' || line[0] == b'\t' {
            continue;
        }
        let Some(colon) = memchr::memchr(b':', line) else { continue };
        if host_header.is_none() && line[..colon].trim_ascii().eq_ignore_ascii_case(b"host") {
            host_header = Some(String::from_utf8_lossy(line[colon + 1..].trim_ascii()).into_owned());
        }
    }
    let (path, authority) = match split_absolute_target(&target) {
        Some((_, authority, path)) => (path.to_string(), Some(authority.to_string())),
        None => (target, None),
    };
    let authority = authority.or(host_header);
    let (host, port) = match authority.as_deref().map(str::trim).filter(|a| !a.is_empty()) {
        Some(a) => match crate::split_host_port(a, 0) {
            Some((h, p)) => (Some(h), (p != 0).then_some(p)),
            None => return Err(HttpError::BadHead("the host is not a host and port")),
        },
        None => (None, None),
    };
    Ok(RequestSummary { method, path, host, port, version })
}

/// The status code of a response: the status line of `raw`, in HTTP/1.x or the HTTP/2 and HTTP/3 text forms. Only the
/// status line is read (the headers may be folded or odd, as a replayed message's can be).
pub fn summarize_response(raw: &[u8]) -> Result<u16> {
    let end = find_head_end(raw)?.ok_or(HttpError::BadHead("incomplete response head"))?;
    let first = raw[..end].split(|&b| b == b'\n').next().unwrap_or_default();
    let first = first.strip_suffix(b"\r").unwrap_or(first);
    let mut parts = first.splitn(3, |&b| b == b' ');
    let version = parts.next().unwrap_or_default();
    if !version.starts_with(b"HTTP/") {
        return Err(HttpError::BadHead("bad status line"));
    }
    parts
        .next()
        .and_then(|s| std::str::from_utf8(s).ok())
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or(HttpError::BadHead("bad status code"))
}

/// Whether `host` can be the host column of a row: a name or an address, no longer than a DNS name, with nothing in it
/// that is not a host character. Everything else is refused before it becomes a column, a scope check or a link.
pub fn is_plausible_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b':' | b'%'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http1_origin_form() {
        let s = summarize_request(b"GET /a/b?c=d HTTP/1.1\r\nHost: Example.com:8443\r\nX: y\r\n\r\nbody").unwrap();
        assert_eq!(s.method, "GET");
        assert_eq!(s.path, "/a/b?c=d");
        assert_eq!(s.host.as_deref(), Some("Example.com"));
        assert_eq!(s.port, Some(8443));
        assert_eq!(s.version, "HTTP/1.1");
    }

    #[test]
    fn no_port_in_host_means_none() {
        let s = summarize_request(b"POST /x HTTP/1.1\r\nhost: example.com\r\n\r\n").unwrap();
        assert_eq!((s.host.as_deref(), s.port), (Some("example.com"), None));
    }

    #[test]
    fn bare_lf_folded_and_duplicate_headers() {
        let s = summarize_request(b"GET / HTTP/1.1\nHost: a.test\nHost: b.test\n\n").unwrap();
        // The first `Host` wins, as everywhere else in the workspace.
        assert_eq!(s.host.as_deref(), Some("a.test"));
        // A folded line, a line with no colon and a header name that is not text are skipped, not errors: a request a
        // tester edited and replayed is recorded as it was sent.
        let s = summarize_request(
            b"GET /f HTTP/1.1\r\nX-Folded: one\r\n two\r\nno colon here\r\n\xff: x\r\nHost: c.test\r\n\r\n",
        )
        .unwrap();
        assert_eq!((s.path.as_str(), s.host.as_deref()), ("/f", Some("c.test")));
        // A continuation line is never read as a header.
        let s = summarize_request(b"GET /f HTTP/1.1\r\n Host: nope.test\r\nHost: yes.test\r\n\r\n").unwrap();
        assert_eq!(s.host.as_deref(), Some("yes.test"));
    }

    #[test]
    fn http2_text_form_uses_host_as_authority() {
        let s = summarize_request(b"GET /api/me HTTP/2\r\nhost: app.example.com\r\naccept: */*\r\n\r\n").unwrap();
        assert_eq!(
            (s.method.as_str(), s.path.as_str(), s.host.as_deref()),
            ("GET", "/api/me", Some("app.example.com"))
        );
        assert_eq!(s.version, "HTTP/2");
    }

    #[test]
    fn absolute_form_is_reduced_to_its_path() {
        let s = summarize_request(b"GET http://t.test:81/p?q=1 HTTP/1.1\r\nHost: other.test\r\n\r\n").unwrap();
        assert_eq!((s.path.as_str(), s.host.as_deref(), s.port), ("/p?q=1", Some("t.test"), Some(81)));
    }

    #[test]
    fn ipv6_literal_loses_its_brackets() {
        let s = summarize_request(b"GET / HTTP/1.1\r\nHost: [::1]:3000\r\n\r\n").unwrap();
        assert_eq!((s.host.as_deref(), s.port), (Some("::1"), Some(3000)));
    }

    #[test]
    fn a_request_without_host_names_none() {
        let s = summarize_request(b"GET / HTTP/1.0\r\n\r\n").unwrap();
        assert_eq!((s.host, s.port), (None, None));
    }

    #[test]
    fn not_http_is_an_error() {
        assert!(summarize_request(b"\x16\x03\x01\x02\x00\x01").is_err());
        assert!(summarize_request(b"GET / HTTP/1.1\r\nHost: a").is_err());
        assert!(summarize_request(b"GET /\xff HTTP/1.1\r\nHost: a\r\n\r\n").is_err());
        assert!(summarize_request(b"\r\n\r\n").is_err());
        assert!(summarize_request(b"GET /only-two-parts\r\n\r\n").is_err());
        assert!(summarize_request(b"").is_err());
    }

    #[test]
    fn response_status() {
        assert_eq!(summarize_response(b"HTTP/1.1 404 Not Found\r\nA: b\r\n\r\n").unwrap(), 404);
        assert_eq!(summarize_response(b"HTTP/2 200\r\nserver: x\r\n\r\n").unwrap(), 200);
        assert!(summarize_response(b"HTTP/1.1 abc\r\n\r\n").is_err());
        assert!(summarize_response(b"nope").is_err());
        // Odd headers do not matter: only the status line is read.
        assert_eq!(summarize_response(b"HTTP/1.1 301 Moved\r\nX: a\r\n\tfolded\r\nno colon\r\n\r\n").unwrap(), 301);
    }

    #[test]
    fn plausible_hosts() {
        assert!(is_plausible_host("example.com"));
        assert!(is_plausible_host("::1"));
        assert!(is_plausible_host("fe80::1%25eth0"));
        assert!(!is_plausible_host(""));
        assert!(!is_plausible_host("a b"));
        assert!(!is_plausible_host("a/b"));
        assert!(!is_plausible_host("a@b"));
        assert!(!is_plausible_host(&"a".repeat(254)));
    }
}
