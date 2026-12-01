#![no_main]
//! The hosted callback server's SMTP session: whatever a client sends after connecting.
use libfuzzer_sys::fuzz_target;
use pm_oast::ids::{IdKey, KeyRing, Window, derive};
use pm_oast::smtp_session::{MAX_DATA, MAX_RCPT, Session, zone_validator};

const NOW: i64 = 1_767_225_600_000 + 10 * 86_400_000;

fuzz_target!(|data: &[u8]| {
    let key = IdKey::from_bytes(&[1; 32]);
    let mut keys = KeyRing::new();
    keys.insert(7, key.clone());
    let id = derive(&key, 7, 10, &[3; 10]);
    let mut s = Session::new("oast.example.com", zone_validator("oast.example.com", &keys, NOW, Window::DEFAULT));
    // A valid envelope first, so the fuzzer reaches DATA, then its bytes.
    let _ = s.feed(format!("EHLO f\r\nMAIL FROM:<a@b.test>\r\nRCPT TO:<{id}@oast.example.com>\r\nDATA\r\n").as_bytes());
    let cut = data.first().map_or(1, |b| usize::from(*b) % 300 + 1);
    let mut messages = Vec::new();
    for chunk in data.chunks(cut) {
        messages.extend(s.feed(chunk).messages);
        assert!(s.buffered() <= MAX_DATA + 4);
    }
    for m in messages {
        assert!(m.data.len() <= MAX_DATA && m.rcpts.len() <= MAX_RCPT);
    }
});
