#![no_main]
//! Correlation ids from the hosted callback server: any text in a DNS label, URL or address.
use libfuzzer_sys::fuzz_target;
use pm_oast::ids::{IdKey, KeyRing, Window, base32_decode, base32_encode, derive, find_in_labels, verify};

const NOW: i64 = 1_767_225_600_000 + 10 * 86_400_000;

fuzz_target!(|data: &[u8]| {
    let key = IdKey::from_bytes(&[1; 32]);
    let mut keys = KeyRing::new();
    keys.insert(7, key.clone());
    let text = String::from_utf8_lossy(data);
    if let Ok(v) = verify(&text, &keys, NOW, Window::DEFAULT) {
        // Only a real id verifies, and it is the lower-case spelling that is kept.
        assert_eq!(v.id, text.to_ascii_lowercase());
        assert_eq!(derive(&key, v.kid, v.day, &v.nonce), v.id);
    }
    let _ = find_in_labels(text.split('.'), &keys, NOW, Window::DEFAULT);
    if let Some(bytes) = base32_decode(&text) {
        assert_eq!(base32_encode(&bytes), text.to_ascii_lowercase());
    }
    // Any 10 bytes make an id that verifies.
    if data.len() >= 10 {
        let mut nonce = [0u8; 10];
        nonce.copy_from_slice(&data[..10]);
        assert!(verify(&derive(&key, 7, 10, &nonce), &keys, NOW, Window::DEFAULT).is_ok());
    }
});
