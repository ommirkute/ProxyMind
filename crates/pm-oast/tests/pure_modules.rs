//! The hosted callback server's pieces in `pm-oast` stay sans-I/O (ADR-0024 section 4): no sockets, files, clock
//! reads, threads or `unsafe` outside the test modules, so they stay easy to test and fuzz. Lab mode (`lib.rs`,
//! `dns.rs`, `smtp.rs`) has listeners and is not scanned.

const PURE: [(&str, &str); 6] = [
    ("ids.rs", include_str!("../src/ids.rs")),
    ("dns_zone.rs", include_str!("../src/dns_zone.rs")),
    ("dns_tcp.rs", include_str!("../src/dns_tcp.rs")),
    ("rrl.rs", include_str!("../src/rrl.rs")),
    ("http_reader.rs", include_str!("../src/http_reader.rs")),
    ("smtp_session.rs", include_str!("../src/smtp_session.rs")),
];

const FORBIDDEN: [&str; 14] = [
    "tokio",
    "TcpStream",
    "TcpListener",
    "UdpSocket",
    "std::fs",
    "std::io::Read",
    "std::process",
    "std::thread",
    "SystemTime",
    "Instant",
    "now_ms()",
    "unsafe",
    "std::env",
    "pm_core::now",
];

#[test]
fn the_pure_modules_do_no_io() {
    for (name, src) in PURE {
        let code = src.split("#[cfg(test)]").next().unwrap();
        for word in FORBIDDEN {
            assert!(!code.contains(word), "{name} mentions {word}");
        }
    }
}
