#![no_main]
//! The hosted callback server's DNS side: any UDP datagram or TCP stream from the internet.
use libfuzzer_sys::fuzz_target;
use pm_oast::dns_tcp::{MAX_MESSAGE, TcpReader};
use pm_oast::dns_zone::{MAX_ANSWER, Zone, ZoneConfig};

fn zone() -> Zone {
    Zone::new(ZoneConfig {
        name: "oast.example.com".into(),
        ns: vec!["ns1.oast.example.com".into()],
        v4: Some(std::net::Ipv4Addr::LOCALHOST),
        v6: Some(std::net::Ipv6Addr::LOCALHOST),
        serial: 1,
    })
    .unwrap()
}

fuzz_target!(|data: &[u8]| {
    let z = zone();
    let txt = |_: &str| vec![vec![b't'; 300]; 3];
    // As one datagram.
    if let Some(r) = z.respond(data, &txt) {
        assert!(r.bytes.len() <= MAX_ANSWER);
        assert_eq!(&r.bytes[..2], &data[..2], "the answer keeps the query id");
        assert_eq!(r.bytes[3] & 0x80, 0, "RA is never set");
        assert_eq!(r.bytes[2] & 0x02, 0, "TC is never set");
    }
    // As a TCP stream, in chunks whose size comes from the input itself.
    let cut = data.first().map_or(1, |b| usize::from(*b) % 97 + 1);
    let mut reader = TcpReader::new();
    'stream: for chunk in data.chunks(cut) {
        if reader.feed(chunk).is_err() {
            break;
        }
        loop {
            match reader.next_message() {
                Ok(Some(m)) => {
                    assert!(!m.is_empty() && m.len() <= MAX_MESSAGE);
                    let _ = z.respond(&m, &txt);
                }
                Ok(None) => break,
                Err(_) => break 'stream,
            }
        }
    }
});
