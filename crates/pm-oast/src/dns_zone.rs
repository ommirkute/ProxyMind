//! Answers for the hosted callback server's DNS zone (ADR-0024 section 4). Sans-I/O: a packet in, a packet out.
//!
//! The server is authoritative for one delegated zone and nothing else: `RA` is never set, nothing is resolved, a
//! name outside the zone is `REFUSED`, and an answer is never longer than 512 bytes (so `TC` is never set). A query
//! the parser cannot read is dropped without an answer, as is anything that is itself a response (no reflection
//! loops).
//!
//! | Name            | Type                | Answer                                                             |
//! |-----------------|---------------------|--------------------------------------------------------------------|
//! | apex            | NS, SOA             | the configured records                                             |
//! | apex or below   | A, AAAA             | the server address (TTL 0, so every lookup reaches the server)     |
//! | apex or below   | ANY                 | A only                                                             |
//! | `_acme-challenge.<zone>` | TXT        | the stored values, as far as they fit in 512 bytes                 |
//! | anything else in the zone | any other | empty `NOERROR`                                                  |
//! | outside the zone | any                | `REFUSED`                                                          |
//!
//! Opcodes other than QUERY get `NOTIMP`. EDNS0 `OPT` in the query is ignored (the parser stops after the question).

use std::net::{Ipv4Addr, Ipv6Addr};

use crate::dns::{Query, TYPE_A, TYPE_AAAA, TYPE_ANY, in_zone, parse_query};
use crate::ids::{KeyRing, VerifiedId, Window, find_in_labels};

pub const TYPE_NS: u16 = 2;
pub const TYPE_SOA: u16 = 6;
pub const TYPE_TXT: u16 = 16;

/// An answer is never longer than this.
pub const MAX_ANSWER: usize = 512;
/// Longest zone or name-server name accepted (keeps the apex answers inside [`MAX_ANSWER`]).
pub const MAX_ZONE_NAME: usize = 80;
const MAX_NS: usize = 4;
const RCODE_NOTIMP: u8 = 4;
const RCODE_REFUSED: u8 = 5;
const RCODE_SERVFAIL: u8 = 2;
const TTL_ZONE: u32 = 60;
const ACME_LABEL: &str = "_acme-challenge";

/// What a zone is made of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ZoneConfig {
    /// The delegated zone, for example `oast.example.net`.
    pub name: String,
    /// Name-server host names for the apex NS answer (at most 4). The first is also the SOA's primary server.
    pub ns: Vec<String>,
    /// The server's addresses, in answers for A and AAAA. A family without an address answers empty.
    pub v4: Option<Ipv4Addr>,
    pub v6: Option<Ipv6Addr>,
    /// SOA serial.
    pub serial: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ZoneError {
    /// A name that is empty, has an empty or over-long label, a character outside letters, digits, `-` and `_`, or
    /// is longer than [`MAX_ZONE_NAME`].
    BadName(String),
    TooManyNameServers,
}

impl std::fmt::Display for ZoneError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ZoneError::BadName(n) => write!(f, "bad DNS name {n:?}"),
            ZoneError::TooManyNameServers => write!(f, "at most {MAX_NS} name servers"),
        }
    }
}

impl std::error::Error for ZoneError {}

fn clean_name(raw: &str) -> Result<String, ZoneError> {
    let n = raw.trim_end_matches('.').to_ascii_lowercase();
    let ok = !n.is_empty()
        && n.len() <= MAX_ZONE_NAME
        && n.split('.').all(|l| {
            !l.is_empty() && l.len() <= 63 && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        });
    if ok { Ok(n) } else { Err(ZoneError::BadName(raw.to_string())) }
}

/// A hosted zone. Build it once; [`Zone::respond`] is a pure function of the packet and the TXT lookup.
#[derive(Debug, Clone)]
pub struct Zone {
    name: String,
    ns: Vec<String>,
    v4: Option<Ipv4Addr>,
    v6: Option<Ipv6Addr>,
    serial: u32,
    rname: String,
}

/// What to send, and the query it answers (when it parsed), so the caller can record the interaction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Response {
    pub bytes: Vec<u8>,
    pub query: Option<Query>,
}

/// An id found in a query name, and the labels around it (data exfiltrated in DNS labels, kept as evidence).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdHit {
    pub id: VerifiedId,
    /// Labels left of the id, joined with dots (empty when none).
    pub before: String,
    /// Labels between the id and the zone, joined with dots.
    pub after: String,
}

impl Zone {
    pub fn new(cfg: ZoneConfig) -> Result<Zone, ZoneError> {
        let name = clean_name(&cfg.name)?;
        if cfg.ns.len() > MAX_NS {
            return Err(ZoneError::TooManyNameServers);
        }
        let ns = cfg.ns.iter().map(|n| clean_name(n)).collect::<Result<Vec<_>, _>>()?;
        let rname = clean_name(&format!("hostmaster.{name}"))?;
        Ok(Zone { name, ns, v4: cfg.v4, v6: cfg.v6, serial: cfg.serial, rname })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// The labels of `name` left of the zone (`None` outside it; empty at the apex).
    pub fn below<'a>(&self, name: &'a str) -> Option<&'a str> {
        if !in_zone(name, &self.name) {
            return None;
        }
        Some(name.strip_suffix(self.name.as_str()).unwrap_or("").trim_end_matches('.'))
    }

    /// The first label of a query name that verifies as an id, with the labels around it. Names outside the zone
    /// never match; the zone's own labels are not searched.
    pub fn find_id(&self, name: &str, keys: &KeyRing, now_ms: i64, window: Window) -> Option<IdHit> {
        let labels: Vec<&str> = self.below(name)?.split('.').filter(|l| !l.is_empty()).collect();
        let (i, id) = find_in_labels(labels.iter().copied(), keys, now_ms, window)?;
        Some(IdHit { id, before: labels[..i].join("."), after: labels[i + 1..].join(".") })
    }

    /// Answers one query packet (UDP datagram or TCP message body). `txt` returns the stored values for the
    /// `_acme-challenge` name (called only for it, with the lower-case name). `None` means "send nothing".
    pub fn respond(&self, packet: &[u8], txt: &dyn Fn(&str) -> Vec<Vec<u8>>) -> Option<Response> {
        if packet.len() < 12 {
            return None;
        }
        let flags = u16::from_be_bytes([packet[2], packet[3]]);
        if flags & 0x8000 != 0 {
            return None; // a response, not a query
        }
        let opcode = ((flags >> 11) & 0xf) as u8;
        if opcode != 0 {
            let mut out = packet[..2].to_vec();
            let f: u16 = 0x8000 | (u16::from(opcode) << 11) | (flags & 0x0100) | u16::from(RCODE_NOTIMP);
            out.extend_from_slice(&f.to_be_bytes());
            out.extend_from_slice(&[0; 8]);
            return Some(Response { bytes: out, query: None });
        }
        // Truncated, not a standard query, not exactly one question, a compression pointer or a name too long in
        // the question: dropped without an answer.
        let q = parse_query(packet).ok()?;
        let bytes = self.build(packet, &q, txt);
        Some(Response { bytes, query: Some(q) })
    }

    fn build(&self, packet: &[u8], q: &Query, txt: &dyn Fn(&str) -> Vec<Vec<u8>>) -> Vec<u8> {
        let ours = in_zone(&q.name, &self.name) && q.qclass == 1;
        let apex = q.name == self.name;
        let mut flags: u16 = 0x8000 | if q.recursion_desired { 0x0100 } else { 0 };
        if ours {
            flags |= 0x0400;
        } else {
            flags |= u16::from(RCODE_REFUSED);
        }
        let mut out = Vec::with_capacity(MAX_ANSWER);
        out.extend_from_slice(&q.id.to_be_bytes());
        out.extend_from_slice(&flags.to_be_bytes());
        out.extend_from_slice(&1u16.to_be_bytes());
        out.extend_from_slice(&[0; 6]);
        out.extend_from_slice(&packet[12..q.question_end]);
        if out.len() > MAX_ANSWER {
            // A question this long cannot be echoed inside the limit: no answer data, and not a normal outcome.
            out.truncate(12);
            out[3] = (out[3] & 0xf0) | RCODE_SERVFAIL;
            out[5] = 0;
            return out;
        }
        let mut answers = 0u16;
        if ours {
            let acme = q.name.strip_suffix(self.name.as_str()).is_some_and(|p| p.trim_end_matches('.') == ACME_LABEL);
            match q.qtype {
                TYPE_A | TYPE_ANY => {
                    if let Some(ip) = self.v4 {
                        answers += u16::from(push_rr(&mut out, TYPE_A, 0, &ip.octets()));
                    }
                }
                TYPE_AAAA => {
                    if let Some(ip) = self.v6 {
                        answers += u16::from(push_rr(&mut out, TYPE_AAAA, 0, &ip.octets()));
                    }
                }
                TYPE_NS if apex => {
                    for n in &self.ns {
                        answers += u16::from(push_rr(&mut out, TYPE_NS, TTL_ZONE, &wire_name(n)));
                    }
                }
                TYPE_SOA if apex => {
                    let mname = self.ns.first().unwrap_or(&self.name);
                    let mut rd = wire_name(mname);
                    rd.extend_from_slice(&wire_name(&self.rname));
                    for v in [self.serial, 3600, 600, 86_400, 60] {
                        rd.extend_from_slice(&v.to_be_bytes());
                    }
                    answers += u16::from(push_rr(&mut out, TYPE_SOA, TTL_ZONE, &rd));
                }
                TYPE_TXT if acme => {
                    for v in txt(&q.name) {
                        let v = &v[..v.len().min(255)];
                        let mut rd = vec![v.len() as u8];
                        rd.extend_from_slice(v);
                        answers += u16::from(push_rr(&mut out, TYPE_TXT, 0, &rd));
                    }
                }
                _ => {}
            }
        }
        out[6..8].copy_from_slice(&answers.to_be_bytes());
        out
    }
}

/// Appends one record with the question name as owner (a pointer to offset 12) when it fits in [`MAX_ANSWER`].
fn push_rr(out: &mut Vec<u8>, rtype: u16, ttl: u32, rdata: &[u8]) -> bool {
    if out.len() + 12 + rdata.len() > MAX_ANSWER {
        return false;
    }
    out.extend_from_slice(&[0xc0, 0x0c]);
    out.extend_from_slice(&rtype.to_be_bytes());
    out.extend_from_slice(&1u16.to_be_bytes());
    out.extend_from_slice(&ttl.to_be_bytes());
    out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
    out.extend_from_slice(rdata);
    true
}

/// A name in wire form, uncompressed. Names given to [`Zone::new`] are already checked.
fn wire_name(name: &str) -> Vec<u8> {
    let mut v = Vec::with_capacity(name.len() + 2);
    for l in name.split('.') {
        v.push(l.len() as u8);
        v.extend_from_slice(l.as_bytes());
    }
    v.push(0);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{IdKey, derive};
    use proptest::prelude::*;

    const NOW: i64 = 1_767_225_600_000 + 10 * 86_400_000;

    fn zone() -> Zone {
        Zone::new(ZoneConfig {
            name: "OAST.Test.".into(),
            ns: vec!["ns1.oast.test".into(), "ns2.oast.test".into()],
            v4: Some(Ipv4Addr::new(203, 0, 113, 7)),
            v6: Some("2001:db8::7".parse().unwrap()),
            serial: 20_261_201,
        })
        .unwrap()
    }

    fn no_txt(_: &str) -> Vec<Vec<u8>> {
        Vec::new()
    }

    /// A query packet as `dig` sends it (RD set, one question).
    fn query(id: u16, name: &str, qtype: u16) -> Vec<u8> {
        let mut p = id.to_be_bytes().to_vec();
        p.extend_from_slice(&[0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]);
        p.extend_from_slice(&wire_name(name));
        p.extend_from_slice(&qtype.to_be_bytes());
        p.extend_from_slice(&1u16.to_be_bytes());
        p
    }

    fn reply(z: &Zone, p: &[u8], txt: &dyn Fn(&str) -> Vec<Vec<u8>>) -> Vec<u8> {
        z.respond(p, txt).expect("an answer").bytes
    }

    /// Header (given flags and answer count), the question as sent, then `records`.
    fn golden(p: &[u8], flags: [u8; 2], an: u8, records: &[u8]) -> Vec<u8> {
        let mut v = vec![p[0], p[1], flags[0], flags[1], 0, 1, 0, an, 0, 0, 0, 0];
        v.extend_from_slice(&p[12..]);
        v.extend_from_slice(records);
        v
    }

    #[test]
    fn golden_a_aaaa_and_any() {
        let z = zone();
        let p = query(0x1234, "x.oast.test", TYPE_A);
        let a = [0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, 203, 0, 113, 7];
        assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x85, 0x00], 1, &a));
        // ANY gets the A record only.
        let p = query(0x1235, "x.oast.test", TYPE_ANY);
        assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x85, 0x00], 1, &a));
        let p = query(0x1236, "oast.test", TYPE_AAAA);
        let mut aaaa = vec![0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 0, 0, 16, 0x20, 0x01, 0x0d, 0xb8];
        aaaa.extend_from_slice(&[0; 11]);
        aaaa.push(7);
        assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x85, 0x00], 1, &aaaa));
    }

    #[test]
    fn golden_ns_and_soa_at_the_apex() {
        let z = zone();
        let p = query(1, "oast.test", TYPE_NS);
        let mut ns = Vec::new();
        for n in ["\x03ns1\x04oast\x04test\x00", "\x03ns2\x04oast\x04test\x00"] {
            ns.extend_from_slice(&[0xc0, 0x0c, 0, 2, 0, 1, 0, 0, 0, 60, 0, n.len() as u8]);
            ns.extend_from_slice(n.as_bytes());
        }
        assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x85, 0x00], 2, &ns));

        let p = query(2, "oast.test", TYPE_SOA);
        let rd: Vec<u8> = [
            b"\x03ns1\x04oast\x04test\x00".as_slice(),
            b"
hostmaster\x04oast\x04test\x00",
            &20_261_201_u32.to_be_bytes(),
            &3600u32.to_be_bytes(),
            &600u32.to_be_bytes(),
            &86_400u32.to_be_bytes(),
            &60u32.to_be_bytes(),
        ]
        .concat();
        let mut soa = vec![0xc0, 0x0c, 0, 6, 0, 1, 0, 0, 0, 60, 0, rd.len() as u8];
        soa.extend_from_slice(&rd);
        assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x85, 0x00], 1, &soa));
    }

    #[test]
    fn ns_and_soa_only_at_the_apex() {
        let z = zone();
        for t in [TYPE_NS, TYPE_SOA] {
            let p = query(3, "x.oast.test", t);
            assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x85, 0x00], 0, &[]), "type {t} below the apex");
        }
    }

    #[test]
    fn golden_txt_only_for_the_acme_name() {
        let z = zone();
        let txt = |n: &str| {
            assert_eq!(n, "_acme-challenge.oast.test");
            vec![b"token-value".to_vec()]
        };
        let p = query(4, "_ACME-Challenge.oast.test", TYPE_TXT);
        let mut rr = vec![0xc0, 0x0c, 0, 16, 0, 1, 0, 0, 0, 0, 0, 12, 11];
        rr.extend_from_slice(b"token-value");
        assert_eq!(reply(&z, &p, &txt), golden(&p, [0x85, 0x00], 1, &rr));
        // Any other name, or the apex, is an empty NOERROR and never calls the lookup.
        let boom = |_: &str| -> Vec<Vec<u8>> { panic!("lookup for a name that is not the challenge") };
        for n in ["oast.test", "x.oast.test", "_acme-challenge.x.oast.test", "x._acme-challenge.oast.test"] {
            let p = query(5, n, TYPE_TXT);
            assert_eq!(reply(&z, &p, &boom), golden(&p, [0x85, 0x00], 0, &[]), "{n}");
        }
    }

    #[test]
    fn txt_values_are_cut_and_limited_to_the_answer_size() {
        let z = zone();
        let p = query(6, "_acme-challenge.oast.test", TYPE_TXT);
        let many = |_: &str| vec![vec![b'a'; 300]; 5];
        let r = reply(&z, &p, &many);
        assert!(r.len() <= MAX_ANSWER, "{}", r.len());
        let an = u16::from_be_bytes([r[6], r[7]]);
        assert!((1..5).contains(&an), "some records dropped, none cut mid-record: {an}");
        assert_eq!(r[p.len() + 12], 255, "a value is cut to one 255-byte string");
    }

    #[test]
    fn empty_answers_and_refused() {
        let z = zone();
        // MX, CNAME, an unknown type: empty NOERROR with AA.
        for t in [15, 5, 999] {
            let p = query(7, "x.oast.test", t);
            assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x85, 0x00], 0, &[]));
        }
        // Outside the zone, a lookalike suffix and the wrong class: REFUSED without AA, no records.
        for n in ["example.org", "evil-oast.test", "test", "oast.test.example.org"] {
            let p = query(8, n, TYPE_A);
            assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x81, 0x05], 0, &[]), "{n}");
        }
        let mut chaos = query(9, "x.oast.test", TYPE_A);
        let n = chaos.len();
        chaos[n - 1] = 3;
        assert_eq!(reply(&z, &chaos, &no_txt), golden(&chaos, [0x81, 0x05], 0, &[]));
    }

    #[test]
    fn a_family_without_an_address_answers_empty() {
        let z = Zone::new(ZoneConfig { name: "oast.test".into(), ns: vec![], v4: None, v6: None, serial: 1 }).unwrap();
        for t in [TYPE_A, TYPE_AAAA, TYPE_ANY, TYPE_NS] {
            let p = query(1, "oast.test", t);
            assert_eq!(reply(&z, &p, &no_txt), golden(&p, [0x85, 0x00], 0, &[]));
        }
        // SOA still works with no name server: the zone name is the primary.
        let p = query(1, "oast.test", TYPE_SOA);
        assert_eq!(reply(&z, &p, &no_txt)[7], 1);
    }

    #[test]
    fn the_question_keeps_its_case_and_flags_follow_the_query() {
        let z = zone();
        let mut p = query(0xabcd, "x.OaSt.TeSt", TYPE_A);
        p[2] = 0; // RD clear
        let r = reply(&z, &p, &no_txt);
        assert_eq!(&r[12..12 + (p.len() - 12)], &p[12..], "0x20 case echoed");
        assert_eq!(r[2] & 0x01, 0, "RD copied");
        assert_eq!(r[3] & 0x80, 0, "RA is never set");
        assert_eq!(r[2] & 0x80, 0x80, "QR");
        assert_eq!(r[2] & 0x02, 0, "TC is never set");
    }

    #[test]
    fn edns_opt_is_ignored_and_not_echoed() {
        let z = zone();
        let mut p = query(1, "x.oast.test", TYPE_A);
        p[11] = 1; // ARCOUNT 1
        p.extend_from_slice(&[0, 0, 41, 0x10, 0, 0, 0, 0x80, 0, 0, 0]); // OPT, 4096 bytes, DO
        let r = reply(&z, &p, &no_txt);
        assert_eq!(&r[10..12], &[0, 0], "no additional records");
        assert_eq!(r.len(), 12 + (p.len() - 12 - 11) + 16);
    }

    #[test]
    fn notimp_drops_and_servfail_cases() {
        let z = zone();
        // Opcode 5 (UPDATE) and 4 (NOTIFY): NOTIMP, header only.
        for op in [1u8, 2, 4, 5] {
            let mut p = query(0x4242, "x.oast.test", TYPE_A);
            p[2] = (p[2] & 0x87) | (op << 3);
            let r = reply(&z, &p, &no_txt);
            assert_eq!(r.len(), 12);
            assert_eq!((r[0], r[1]), (0x42, 0x42));
            assert_eq!((r[2] >> 3) & 0xf, op);
            assert_eq!(r[3] & 0xf, RCODE_NOTIMP);
            assert_eq!(r[2] & 0x80, 0x80);
        }
        // Responses, truncated packets, two questions, compression in the question, too-long names: no answer.
        let mut resp = query(1, "x.oast.test", TYPE_A);
        resp[2] |= 0x80;
        assert!(z.respond(&resp, &no_txt).is_none());
        assert!(z.respond(&[0; 11], &no_txt).is_none());
        let mut two = query(1, "x.oast.test", TYPE_A);
        two[5] = 2;
        assert!(z.respond(&two, &no_txt).is_none());
        let mut zero = query(1, "x.oast.test", TYPE_A);
        zero[5] = 0;
        assert!(z.respond(&zero, &no_txt).is_none());
        let mut ptr = query(1, "x.oast.test", TYPE_A);
        ptr[12] = 0xc0;
        assert!(z.respond(&ptr, &no_txt).is_none());
        let long = query(1, &vec!["a".repeat(63); 5].join("."), TYPE_A);
        assert!(z.respond(&long, &no_txt).is_none());
        let cut = &query(1, "x.oast.test", TYPE_A)[..20];
        assert!(z.respond(cut, &no_txt).is_none());
    }

    #[test]
    fn a_long_in_zone_name_still_answers_inside_the_limit() {
        let z = zone();
        let name = format!("{}.{}.{}.oast.test", "a".repeat(63), "b".repeat(63), "c".repeat(63));
        let p = query(1, &name, TYPE_A);
        let r = reply(&z, &p, &no_txt);
        assert!(r.len() <= MAX_ANSWER);
        assert_eq!(r[7], 1);
    }

    #[test]
    fn answers_are_small_next_to_the_query() {
        let z = zone();
        // A answer: question plus 16 bytes (ADR-0024 section 4).
        let p = query(1, "x.oast.test", TYPE_A);
        assert_eq!(reply(&z, &p, &no_txt).len(), p.len() + 16);
    }

    #[test]
    fn config_is_checked() {
        let base = ZoneConfig { name: "oast.test".into(), ns: vec![], v4: None, v6: None, serial: 1 };
        for bad in ["", ".", "a..b", &"a".repeat(64), &format!("{}.test", "a".repeat(80)), "sp ace.test", "é.test"] {
            assert!(
                matches!(Zone::new(ZoneConfig { name: bad.into(), ..base.clone() }), Err(ZoneError::BadName(_))),
                "{bad}"
            );
        }
        let five = vec!["n.oast.test".to_string(); 5];
        assert_eq!(Zone::new(ZoneConfig { ns: five, ..base.clone() }).unwrap_err(), ZoneError::TooManyNameServers);
        assert!(Zone::new(ZoneConfig { ns: vec!["bad name".into()], ..base }).is_err());
    }

    #[test]
    fn finds_ids_in_names_and_keeps_the_data_around_them() {
        let z = zone();
        let mut keys = KeyRing::new();
        keys.insert(7, IdKey::from_bytes(&[1; 32]));
        let id = derive(&IdKey::from_bytes(&[1; 32]), 7, 10, &[8; 10]);
        let name = format!("secret.{}.exfil.oast.test", id.to_ascii_uppercase());
        let hit = z.find_id(&name.to_ascii_lowercase(), &keys, NOW, Window::DEFAULT).unwrap();
        assert_eq!((hit.id.id.as_str(), hit.before.as_str(), hit.after.as_str()), (id.as_str(), "secret", "exfil"));
        assert_eq!(z.below("oast.test"), Some(""));
        assert_eq!(z.below("a.b.oast.test"), Some("a.b"));
        assert_eq!(z.below("evil-oast.test"), None);
        // The id in the zone's own labels or outside the zone does not count.
        assert!(z.find_id(&format!("{id}.example.org"), &keys, NOW, Window::DEFAULT).is_none());
        assert!(z.find_id("www.oast.test", &keys, NOW, Window::DEFAULT).is_none());
        // Wrong key: dropped.
        let other = derive(&IdKey::from_bytes(&[2; 32]), 7, 10, &[8; 10]);
        assert!(z.find_id(&format!("{other}.oast.test"), &keys, NOW, Window::DEFAULT).is_none());
    }

    proptest! {
        #[test]
        fn respond_never_panics_and_stays_small(data in proptest::collection::vec(any::<u8>(), 0..600)) {
            let z = zone();
            if let Some(r) = z.respond(&data, &|_| vec![vec![7; 300]; 3]) {
                prop_assert!(r.bytes.len() <= MAX_ANSWER);
                prop_assert_eq!(&r.bytes[..2], &data[..2], "the answer keeps the query id");
                prop_assert_eq!(r.bytes[2] & 0x80, 0x80);
                prop_assert_eq!(r.bytes[3] & 0x80, 0, "RA is never set");
                prop_assert_eq!(r.bytes[2] & 0x02, 0, "TC is never set");
            }
        }

        /// Queries with a well-formed question (random labels, any type and class) always get an answer, and a
        /// name outside the zone is always REFUSED.
        #[test]
        fn well_formed_questions_are_answered(
            labels in proptest::collection::vec("[a-z0-9-]{1,20}", 1..5),
            qtype in any::<u16>(),
            qclass in any::<u16>(),
        ) {
            let z = zone();
            let name = labels.join(".");
            let mut p = query(1, &name, qtype);
            let n = p.len();
            p[n - 2..].copy_from_slice(&qclass.to_be_bytes());
            let r = z.respond(&p, &|_| Vec::new()).unwrap().bytes;
            prop_assert!(r.len() <= MAX_ANSWER);
            if !in_zone(&name, "oast.test") {
                prop_assert_eq!(r[3] & 0xf, RCODE_REFUSED);
                prop_assert_eq!(&r[6..8], &[0, 0]);
            }
        }
    }
}
