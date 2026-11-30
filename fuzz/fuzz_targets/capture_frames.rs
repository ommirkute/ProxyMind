#![no_main]
//! The capture upload's reader (ADR-0023 step 7, F-27): the frame decoder and the summaries a server works out of
//! recorded bytes are fed what a hostile uploader could send. Neither may panic; the decoder returns exactly the bytes it
//! was given, in the frames it found, however the input is cut into pieces (and never buffers a record it refuses); the
//! summaries only ever look.
use libfuzzer_sys::fuzz_target;
use pm_service::capture_frame::{Decoded, FrameReader, MAGIC};

fuzz_target!(|data: &[u8]| {
    // The first byte picks how the rest is cut up and how large a record may be; with its low bit set the magic is put in
    // front, so the decoder gets past its first check.
    let Some((&mode, rest)) = data.split_first() else { return };
    let mut body = Vec::new();
    if mode & 1 == 1 {
        body.extend_from_slice(MAGIC);
    }
    body.extend_from_slice(rest);
    let piece = 1 + (mode >> 1) as usize % 97;
    let limit = 64 + (mode as u64) * 16;
    let (mut a, mut b) = (FrameReader::new(limit), FrameReader::new(limit));
    let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
    let mut dead_a = false;
    for chunk in body.chunks(piece) {
        a.push(chunk);
        while !dead_a {
            match a.next_frame() {
                Ok(Some(d)) => got_a.push(d),
                Ok(None) => break,
                Err(_) => dead_a = true,
            }
        }
        assert!(a.buffered() <= body.len());
    }
    b.push(&body);
    while let Ok(Some(d)) = b.next_frame() {
        got_b.push(d);
    }
    // Cut into pieces or whole, the same frames come out (up to where a damaged body stopped them).
    assert_eq!(got_a, got_b);
    for d in &got_a {
        if let Decoded::Frame(f) = d {
            for p in f.parts.iter().flatten() {
                assert!(p.len() as u64 <= limit);
                // What a server would read from a part, read-only.
                let _ = pm_http::summary::summarize_request(p);
                let _ = pm_http::summary::summarize_response(p);
            }
        }
    }
    // And on the raw input itself.
    let _ = pm_http::summary::summarize_request(rest);
    let _ = pm_http::summary::summarize_response(rest);
});
