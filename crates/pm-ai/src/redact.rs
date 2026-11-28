//! Secret redaction with reversible placeholders.
//!
//! Before traffic is shown to a model, secrets (cookies, tokens, passwords,
//! API keys, JWTs) are replaced with placeholders such as
//! `{{secret:cookie_session_1}}`. The same secret always gets the same
//! placeholder. When an agent sends a request containing placeholders,
//! [`Redactor::unredact`] swaps the real values back in, so the model can
//! use credentials without ever seeing them.
//!
//! **Host binding (threat model F-5).** A placeholder remembers the hosts it was redacted *from*
//! ([`Redactor::redact_from`]). [`Redactor::unredact_for`] puts a real value back only toward one of those hosts, and
//! [`Redactor::foreign_placeholders`] lists the ones that may not go to a given host, so a send can be refused before
//! it is gated. A placeholder made without a host ([`Redactor::redact`], for text that belongs to no exchange) is
//! bound to nothing and never unredacts. Hosts compare case-insensitively without the port.

use std::collections::{HashMap, HashSet};

use parking_lot::Mutex;
use regex::Regex;

/// Cookie values shorter than this are usually preferences (`theme=dark`),
/// not credentials. Named secrets (passwords, tokens) are hidden at any length.
const MIN_COOKIE_LEN: usize = 8;

#[derive(Default)]
struct Maps {
    by_secret: HashMap<String, String>,
    by_placeholder: HashMap<String, String>,
    counter: HashMap<String, usize>,
    /// Placeholder -> the hosts its secret was seen on (lower case, no port).
    hosts: HashMap<String, HashSet<String>>,
}

/// The form hosts are compared in: lower case, no port, no brackets, no trailing dot.
pub fn host_key(host: &str) -> String {
    let h = host.trim();
    let h = if let Some(rest) = h.strip_prefix('[') {
        rest.split(']').next().unwrap_or(rest)
    } else {
        match h.rsplit_once(':') {
            Some((name, port)) if !name.contains(':') && port.bytes().all(|b| b.is_ascii_digit()) => name,
            _ => h,
        }
    };
    h.trim_end_matches('.').to_ascii_lowercase()
}

#[derive(Default)]
pub struct Redactor {
    maps: Mutex<Maps>,
}

fn label(s: &str) -> String {
    let l: String =
        s.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '_' }).take(32).collect();
    let l = l.trim_matches('_').to_string();
    if l.is_empty() { "value".into() } else { l }
}

struct Rules {
    cookie_header: Regex,
    set_cookie: Regex,
    auth_header: Regex,
    key_header: Regex,
    form_param: Regex,
    json_field: Regex,
    jwt: Regex,
    placeholder: Regex,
}

fn rules() -> &'static Rules {
    static R: std::sync::OnceLock<Rules> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        const NAMES: &str = r"password|passwd|pwd|pass|secret|client_secret|token|access_token|refresh_token|id_token|api_?key|apikey|auth|session|sessionid|sid|otp|pin";
        Rules {
            cookie_header: Regex::new(r"(?im)^(cookie[ \t]*:)([^\r\n]*)").unwrap(),
            set_cookie: Regex::new(r"(?im)^(set-cookie[ \t]*:[ \t]*)([^=;\r\n]+)=([^;\r\n]*)").unwrap(),
            auth_header: Regex::new(r"(?im)^((?:proxy-)?authorization[ \t]*:[ \t]*)(?:(\w+)[ \t]+)?([^\r\n]+)").unwrap(),
            key_header: Regex::new(
                r"(?im)^((x-)?(api-?key|auth-?token|access-?token|session-?token|csrf-?token|xsrf-?token)[ \t]*:[ \t]*)([^\r\n]+)",
            )
            .unwrap(),
            form_param: Regex::new(&format!(r"(?i)(^|[?&\s])((?:{NAMES})[\w\-]*)=([^&\s#]+)")).unwrap(),
            json_field: Regex::new(&format!(r#"(?i)"((?:{NAMES})[\w\-]*)"\s*:\s*"([^"\\]{{1,4096}})""#)).unwrap(),
            jwt: Regex::new(r"eyJ[A-Za-z0-9_-]{5,}\.eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*").unwrap(),
            placeholder: Regex::new(r"\{\{secret:[a-z0-9_]+\}\}").unwrap(),
        }
    })
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Placeholder for a secret, creating one if needed.
    fn placeholder(&self, kind: &str, secret: &str, host: Option<&str>) -> String {
        let mut m = self.maps.lock();
        if let Some(p) = m.by_secret.get(secret) {
            let p = p.clone();
            if let Some(h) = host {
                m.hosts.entry(p.clone()).or_default().insert(host_key(h));
            }
            return p;
        }
        let kind = label(kind);
        let n = m.counter.entry(kind.clone()).or_insert(0);
        *n += 1;
        let p = format!("{{{{secret:{kind}_{n}}}}}");
        m.by_secret.insert(secret.to_string(), p.clone());
        m.by_placeholder.insert(p.clone(), secret.to_string());
        if let Some(h) = host {
            m.hosts.entry(p.clone()).or_default().insert(host_key(h));
        }
        p
    }

    fn sub(&self, kind: &str, secret: &str, host: Option<&str>) -> String {
        self.sub_min(kind, secret, 1, host)
    }

    fn sub_min(&self, kind: &str, secret: &str, min_len: usize, host: Option<&str>) -> String {
        if secret.len() < min_len || rules().placeholder.is_match(secret) {
            secret.to_string()
        } else {
            self.placeholder(kind, secret, host)
        }
    }

    /// Replaces secrets in text with placeholders that are bound to no host (see the module documentation): use it
    /// for text that does not come from one exchange. Prefer [`Redactor::redact_from`] for anything a model might
    /// copy a placeholder out of and send back.
    pub fn redact(&self, text: &str) -> String {
        self.redact_inner(text, None)
    }

    /// Replaces secrets in text taken from `host` (an exchange's host) with placeholders, and remembers that those
    /// secrets belong to that host.
    pub fn redact_from(&self, text: &str, host: &str) -> String {
        self.redact_inner(text, Some(host))
    }

    fn redact_inner(&self, text: &str, host: Option<&str>) -> String {
        let r = rules();
        let text = r.cookie_header.replace_all(text, |c: &regex::Captures| {
            let pairs: Vec<String> = c[2]
                .split(';')
                .map(|pair| match pair.split_once('=') {
                    Some((k, v)) => {
                        // Replace only the value itself; keep surrounding whitespace.
                        let core = v.trim();
                        let replaced = self.sub_min(&format!("cookie_{}", k.trim()), core, MIN_COOKIE_LEN, host);
                        format!("{k}={}", v.replacen(core, &replaced, 1))
                    }
                    None => pair.to_string(),
                })
                .collect();
            format!("{}{}", &c[1], pairs.join(";"))
        });
        let text = r.set_cookie.replace_all(&text, |c: &regex::Captures| {
            let v = self.sub_min(&format!("cookie_{}", c[2].trim()), &c[3], MIN_COOKIE_LEN, host);
            format!("{}{}={v}", &c[1], &c[2])
        });
        let text = r.auth_header.replace_all(&text, |c: &regex::Captures| {
            let scheme = c.get(2).map(|m| format!("{} ", m.as_str())).unwrap_or_default();
            format!("{}{scheme}{}", &c[1], self.sub("authorization", c[3].trim(), host))
        });
        let text = r
            .key_header
            .replace_all(&text, |c: &regex::Captures| format!("{}{}", &c[1], self.sub(&c[3], c[4].trim(), host)));
        let text = r
            .form_param
            .replace_all(&text, |c: &regex::Captures| format!("{}{}={}", &c[1], &c[2], self.sub(&c[2], &c[3], host)));
        let text = r
            .json_field
            .replace_all(&text, |c: &regex::Captures| format!("\"{}\": \"{}\"", &c[1], self.sub(&c[1], &c[2], host)));
        let mut text = r.jwt.replace_all(&text, |c: &regex::Captures| self.sub("jwt", &c[0], host)).into_owned();

        // Also hide known secrets wherever else they appear (e.g. a token
        // echoed in a page). Longest first so substrings don't break them.
        let mut known: Vec<(String, String)> = {
            let m = self.maps.lock();
            m.by_secret.iter().filter(|(s, _)| s.len() >= 8).map(|(s, p)| (s.clone(), p.clone())).collect()
        };
        known.sort_by_key(|(s, _)| std::cmp::Reverse(s.len()));
        for (secret, p) in known {
            if text.contains(&secret) {
                text = text.replace(&secret, &p);
                if let Some(h) = host {
                    self.maps.lock().hosts.entry(p.clone()).or_default().insert(host_key(h));
                }
            }
        }
        text
    }

    /// Puts real values back in place of placeholders, **whatever host they came from**. Unknown placeholders are
    /// left as they are. Only for text that is never sent to a target (tests, local comparisons); a send uses
    /// [`Redactor::unredact_for`].
    pub fn unredact(&self, bytes: &[u8]) -> Vec<u8> {
        self.unredact_with(bytes, None)
    }

    /// Puts real values back in place of placeholders for a send to `host`: a placeholder whose secret was not seen
    /// on that host (or on none) stays as the literal `{{secret:..}}` text, so the secret never reaches another host.
    pub fn unredact_for(&self, bytes: &[u8], host: &str) -> Vec<u8> {
        self.unredact_with(bytes, Some(host))
    }

    fn unredact_with(&self, bytes: &[u8], host: Option<&str>) -> Vec<u8> {
        let Ok(text) = std::str::from_utf8(bytes) else { return bytes.to_vec() };
        if !text.contains("{{secret:") {
            return bytes.to_vec();
        }
        let m = self.maps.lock();
        let want = host.map(host_key);
        rules()
            .placeholder
            .replace_all(text, |c: &regex::Captures| {
                let bound = match &want {
                    None => true,
                    Some(w) => m.hosts.get(&c[0]).is_some_and(|set| set.contains(w)),
                };
                match m.by_placeholder.get(&c[0]) {
                    Some(secret) if bound => secret.clone(),
                    _ => c[0].to_string(),
                }
            })
            .into_owned()
            .into_bytes()
    }

    /// Placeholders in `bytes` that this redactor knows but whose secret was not seen on `host`: a send to `host`
    /// must not carry them (F-5). Unknown placeholders are `unknown_placeholders`' business.
    pub fn foreign_placeholders(&self, bytes: &[u8], host: &str) -> Vec<String> {
        let text = String::from_utf8_lossy(bytes);
        let want = host_key(host);
        let m = self.maps.lock();
        let mut out: Vec<String> = rules()
            .placeholder
            .find_iter(&text)
            .map(|x| x.as_str().to_string())
            .filter(|p| m.by_placeholder.contains_key(p) && !m.hosts.get(p).is_some_and(|set| set.contains(&want)))
            .collect();
        out.sort();
        out.dedup();
        out
    }

    /// The hosts a placeholder's secret was seen on (sorted; empty for none or an unknown placeholder).
    pub fn placeholder_hosts(&self, placeholder: &str) -> Vec<String> {
        let m = self.maps.lock();
        let mut v: Vec<String> = m.hosts.get(placeholder).map(|s| s.iter().cloned().collect()).unwrap_or_default();
        v.sort();
        v
    }

    /// Placeholders in `bytes` that this redactor doesn't know.
    pub fn unknown_placeholders(&self, bytes: &[u8]) -> Vec<String> {
        let text = String::from_utf8_lossy(bytes);
        let m = self.maps.lock();
        rules()
            .placeholder
            .find_iter(&text)
            .map(|x| x.as_str().to_string())
            .filter(|p| !m.by_placeholder.contains_key(p))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_common_secrets_and_round_trips() {
        let r = Redactor::new();
        let req = "POST /login?token=abcd1234efgh HTTP/1.1\r\nCookie: session=s3cr3tvalue; theme=dark\r\n\
                   Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig\r\nX-API-Key: k-123456789\r\n\r\n\
                   username=alice&password=hunter2hunter2";
        let red = r.redact(req);
        for secret in ["abcd1234efgh", "s3cr3tvalue", "eyJhbGciOiJIUzI1NiJ9", "k-123456789", "hunter2hunter2"] {
            assert!(!red.contains(secret), "{secret} leaked:\n{red}");
        }
        assert!(red.contains("theme=dark"), "short non-secret cookie kept");
        assert!(red.contains("username=alice"));
        assert!(red.contains("{{secret:cookie_session_1}}"));
        assert_eq!(r.unredact(red.as_bytes()), req.as_bytes());
    }

    #[test]
    fn same_secret_same_placeholder_everywhere() {
        let r = Redactor::new();
        let a = r.redact("Set-Cookie: sid=abcdef123456; Path=/");
        let b = r.redact("<p>debug: your session is abcdef123456</p>");
        assert!(a.contains("{{secret:cookie_sid_1}}"));
        assert!(b.contains("{{secret:cookie_sid_1}}"), "{b}");
    }

    #[test]
    fn placeholders_are_bound_to_the_host_they_came_from() {
        let r = Redactor::new();
        let a = r.redact_from("Cookie: session=aaaaaaaa1111", "App.Example.com:8443");
        let b = r.redact_from("Cookie: session=bbbbbbbb2222", "other.example.com");
        let hostless = r.redact("Cookie: session=cccccccc3333");
        assert_eq!(a, "Cookie: session={{secret:cookie_session_1}}");
        // Same host (case, port and a trailing dot do not matter): the real value goes back.
        assert_eq!(r.unredact_for(a.as_bytes(), "app.example.com"), b"Cookie: session=aaaaaaaa1111");
        assert_eq!(r.unredact_for(a.as_bytes(), "APP.example.com."), b"Cookie: session=aaaaaaaa1111");
        // Another host: the placeholder is sent literally and is reported.
        assert_eq!(r.unredact_for(a.as_bytes(), "evil.example.com"), a.as_bytes());
        assert_eq!(r.foreign_placeholders(a.as_bytes(), "evil.example.com"), vec!["{{secret:cookie_session_1}}"]);
        assert!(r.foreign_placeholders(a.as_bytes(), "app.example.com").is_empty());
        // A secret seen on two hosts may go to both.
        let again = r.redact_from("Cookie: session=aaaaaaaa1111", "evil.example.com");
        assert_eq!(again, a);
        assert!(r.foreign_placeholders(a.as_bytes(), "evil.example.com").is_empty());
        assert_eq!(r.placeholder_hosts("{{secret:cookie_session_1}}"), vec!["app.example.com", "evil.example.com"]);
        // Bound to nothing: never sent back, to any host.
        assert!(hostless.contains("{{secret:"));
        assert_eq!(r.unredact_for(hostless.as_bytes(), "app.example.com"), hostless.as_bytes());
        assert_eq!(r.foreign_placeholders(hostless.as_bytes(), "app.example.com").len(), 1);
        // The other secret stays on its own host; a known secret echoed elsewhere adds that host.
        assert_eq!(r.unredact_for(b.as_bytes(), "app.example.com"), b.as_bytes());
        let echoed = r.redact_from("<p>your id is bbbbbbbb2222</p>", "third.example.com");
        assert_eq!(r.unredact_for(echoed.as_bytes(), "third.example.com"), b"<p>your id is bbbbbbbb2222</p>");
    }

    #[test]
    fn host_keys() {
        assert_eq!(host_key("Example.COM:443"), "example.com");
        assert_eq!(host_key("[::1]:8080"), "::1");
        assert_eq!(host_key("::1"), "::1");
        assert_eq!(host_key("a.b."), "a.b");
    }

    #[test]
    fn json_fields_and_unknown_placeholders() {
        let r = Redactor::new();
        let red = r.redact(r#"{"user":"bob","password":"pa55word!","access_token":"tok_ABCDEFGH"}"#);
        assert!(!red.contains("pa55word!") && !red.contains("tok_ABCDEFGH"), "{red}");
        assert_eq!(r.unknown_placeholders(b"{{secret:made_up_9}}"), vec!["{{secret:made_up_9}}"]);
    }
}
