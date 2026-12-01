#![no_main]
//! The hosted callback server's HTTP reader: a request head and body from anyone.
use libfuzzer_sys::fuzz_target;
use pm_oast::http_reader::{HttpReader, MAX_BODY, MAX_HEAD, MAX_INTERACTION, Step};

fuzz_target!(|data: &[u8]| {
    let cut = data.first().map_or(1, |b| usize::from(*b) % 200 + 1);
    let mut reader = HttpReader::new();
    for chunk in data.chunks(cut) {
        if reader.feed(chunk) == Step::Done {
            break;
        }
    }
    let c = reader.finish();
    assert!(c.raw.len() <= MAX_HEAD + MAX_BODY && c.raw.len() <= MAX_INTERACTION);
    assert_eq!(&c.raw[..], &data[..c.raw.len()], "bytes in are bytes stored");
    assert!(c.body().len() <= MAX_BODY);
    // The same bytes in one piece give the same capture.
    let mut whole = HttpReader::new();
    let _ = whole.feed(data);
    let w = whole.finish();
    assert_eq!((c.end, c.raw), (w.end, w.raw));
});
