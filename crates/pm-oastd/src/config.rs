//! What a callback server is made of (`Config`), and the enrollment string a client is given (`Enrollment`).

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::{Clock, Limits};

/// The authoritative DNS listener (UDP and TCP on one address) and the zone it answers for.
#[derive(Debug, Clone)]
pub struct DnsConfig {
    /// Address for UDP and TCP (the same port for both; port 0 picks one that is free for both).
    pub listen: SocketAddr,
    /// The delegated zone, for example `oast.example.net`.
    pub zone: String,
    /// Name-server host names for the apex NS answer (at most 4); the first is the SOA's primary.
    pub ns: Vec<String>,
    /// The server's addresses, as A and AAAA answers.
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
}

/// A server. Every listener is optional except the API.
#[derive(Debug, Clone)]
pub struct Config {
    /// The state directory: `oast.db`, `server.key` (0600, in a 0700 directory).
    pub dir: PathBuf,
    pub dns: Option<DnsConfig>,
    /// The HTTP callback listener.
    pub http: Option<SocketAddr>,
    /// The API listener. Loopback only in this version (the self-signed pinned certificate is step 3).
    pub api: SocketAddr,
    /// The base URL payloads should use for HTTP callbacks, as `GET /v1/info` reports it (default: the listener's
    /// own address).
    pub http_public_url: Option<String>,
    /// Replaces the limits stored in `oast.db` (tests; the console's `limit set` writes the stored ones).
    pub limits: Option<Limits>,
    pub clock: Clock,
}

impl Config {
    pub fn new(dir: impl Into<PathBuf>) -> Config {
        Config {
            dir: dir.into(),
            dns: None,
            http: None,
            api: SocketAddr::from(([127, 0, 0, 1], 7878)),
            http_public_url: None,
            limits: None,
            clock: Clock::system(),
        }
    }
}

/// What the console prints when a token is made, and what a client reads: how to reach the API, how to pin it, the
/// token (to read) and the project's id key (to derive ids offline). It is a secret as a whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Enrollment {
    pub v: u8,
    pub api_url: String,
    /// The API certificate's pin, when the API has one (none in this version: the API is plain on loopback).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pin: Option<String>,
    pub project: String,
    pub token: String,
    pub kid: u16,
    /// The 32-byte id key, hex.
    pub id_key: String,
}

const PREFIX: &str = "oast1.";

impl Enrollment {
    /// `oast1.` and the URL-safe base64 (no padding) of the JSON.
    pub fn encode(&self) -> String {
        let json = serde_json::to_vec(self).unwrap_or_default();
        let std = pm_core::base64(&json);
        format!("{PREFIX}{}", std.trim_end_matches('=').replace('+', "-").replace('/', "_"))
    }

    pub fn parse(text: &str) -> Option<Enrollment> {
        let body = text.trim().strip_prefix(PREFIX)?;
        let e: Enrollment = serde_json::from_slice(&base64url_decode(body)?).ok()?;
        (e.v == 1).then_some(e)
    }

    /// The id key as bytes.
    pub fn id_key_bytes(&self) -> Option<[u8; 32]> {
        crate::hex_decode(&self.id_key)?.try_into().ok()
    }
}

fn base64url_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        };
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enrollment_round_trips() {
        let e = Enrollment {
            v: 1,
            api_url: "http://127.0.0.1:7878".into(),
            pin: None,
            project: "acme".into(),
            token: "pm3_oast_00".into(),
            kid: 7,
            id_key: "ab".repeat(32),
        };
        let text = e.encode();
        assert!(text.starts_with("oast1."));
        assert!(!text.contains(['+', '/', '=']));
        assert_eq!(Enrollment::parse(&text), Some(e.clone()));
        assert_eq!(Enrollment::parse(&format!("  {text}\n")), Some(e));
        assert!(Enrollment::parse("oast1.!!").is_none());
        assert!(Enrollment::parse("nope").is_none());
    }
}
