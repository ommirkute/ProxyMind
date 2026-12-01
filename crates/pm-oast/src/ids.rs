//! Correlation ids for the hosted callback server (ADR-0024 section 2).
//!
//! Pure functions, no I/O and no clock reads (the caller passes the time), so the server and the client agree by
//! construction. An id is 20 bytes:
//!
//! ```text
//! kid (2) | day (2) | nonce (10) | mac (6)
//! ```
//!
//! `kid` says which project key made it, `day` is the issue day (days since 2026-01-01 UTC), `nonce` is random and
//! `mac` is the first 6 bytes of HMAC-SHA256 over the first 14 bytes under the project's id key. The 20 bytes are
//! written as 32 characters of lower-case RFC 4648 base32 without padding (`a-z2-7`): a valid DNS label, URL path
//! segment, Host label and e-mail local part. Decoding folds case, because resolvers randomise it (DNS 0x20) and hosts
//! are case-insensitive. An id carries 128 secret bits (80 nonce, 48 MAC).
//!
//! The server verifies the MAC before it stores anything: an id that does not verify (junk, a guess, a scanner, an id
//! from another key or a revoked epoch) is dropped.

use ring::{hmac, rand::SecureRandom};

/// Characters in an id.
pub const ID_CHARS: usize = 32;
const RAW_LEN: usize = 20;
const BODY_LEN: usize = 14;
const MAC_LEN: usize = 6;
const NONCE_LEN: usize = 10;
/// Unix day number of 2026-01-01 (the issue day of `day == 0`).
const DAY0_UNIX_DAYS: i64 = 20_454;
const ALPHABET: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";

/// Why an id is not accepted. The server treats every variant the same way (count and drop); the variants exist for
/// tests and for the client's diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdError {
    /// Not 32 characters.
    Length,
    /// A character outside `a-z2-7` (after case folding).
    Charset,
    /// No key for this `kid`.
    UnknownKid,
    /// The MAC does not verify under the key of this `kid`.
    BadMac,
    /// Issued longer ago than the window allows.
    Expired,
    /// Issued after the window allows (a clock far ahead).
    FromFuture,
    /// The system has no randomness (only from [`generate`]).
    NoRandomness,
}

impl std::fmt::Display for IdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            IdError::Length => "id is not 32 characters",
            IdError::Charset => "id has a character outside a-z2-7",
            IdError::UnknownKid => "unknown key id",
            IdError::BadMac => "id does not verify",
            IdError::Expired => "id is older than the window",
            IdError::FromFuture => "id is from the future",
            IdError::NoRandomness => "no system randomness",
        })
    }
}

impl std::error::Error for IdError {}

/// A project's id key (32 bytes). Debug output never shows it.
#[derive(Clone)]
pub struct IdKey(hmac::Key);

impl std::fmt::Debug for IdKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdKey(..)")
    }
}

impl IdKey {
    pub fn from_bytes(bytes: &[u8; 32]) -> IdKey {
        IdKey(hmac::Key::new(hmac::HMAC_SHA256, bytes))
    }

    /// The bytes of the project's id key: `HMAC(server_key, "oast-id" | project | epoch)`. The server prints them in
    /// the enrollment string so a client can derive ids offline. Nothing extra is stored; raising `epoch` makes every
    /// earlier id fail.
    pub fn derive_bytes(server_key: &[u8], project: &str, epoch: u32) -> [u8; 32] {
        let k = hmac::Key::new(hmac::HMAC_SHA256, server_key);
        let mut ctx = hmac::Context::with_key(&k);
        ctx.update(b"oast-id\0");
        ctx.update(project.as_bytes());
        ctx.update(b"\0");
        ctx.update(&epoch.to_be_bytes());
        let tag = ctx.sign();
        let mut bytes = [0u8; 32];
        bytes.copy_from_slice(tag.as_ref());
        bytes
    }

    /// The project's id key from the server key (see [`IdKey::derive_bytes`]).
    pub fn derive(server_key: &[u8], project: &str, epoch: u32) -> IdKey {
        IdKey::from_bytes(&IdKey::derive_bytes(server_key, project, epoch))
    }

    fn mac(&self, body: &[u8]) -> [u8; MAC_LEN] {
        let tag = hmac::sign(&self.0, body);
        let mut m = [0u8; MAC_LEN];
        m.copy_from_slice(&tag.as_ref()[..MAC_LEN]);
        m
    }
}

/// The keys a verifier knows, by `kid`.
#[derive(Debug, Clone, Default)]
pub struct KeyRing {
    keys: Vec<(u16, IdKey)>,
}

impl KeyRing {
    pub fn new() -> KeyRing {
        KeyRing::default()
    }

    /// Adds or replaces the key for `kid`.
    pub fn insert(&mut self, kid: u16, key: IdKey) {
        self.keys.retain(|(k, _)| *k != kid);
        self.keys.push((kid, key));
    }

    pub fn get(&self, kid: u16) -> Option<&IdKey> {
        self.keys.iter().find(|(k, _)| *k == kid).map(|(_, key)| key)
    }

    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }
}

/// How far from "today" an id's issue day may be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    /// Days an id stays valid after its issue day.
    pub max_age_days: u16,
    /// Days ahead of the verifier's clock an id may claim (clock skew between client and server).
    pub max_future_days: u16,
}

impl Window {
    /// A year of validity (a long-running scan, a retest months later) and one day of skew. The key's epoch is the
    /// revocation control; the window only bounds how long a leaked id keeps storing.
    pub const DEFAULT: Window = Window { max_age_days: 366, max_future_days: 1 };
}

/// The issue day for a time in Unix milliseconds: days since 2026-01-01 UTC, clamped to what 16 bits hold.
pub fn day_from_ms(ms: i64) -> u16 {
    (ms.div_euclid(86_400_000) - DAY0_UNIX_DAYS).clamp(0, i64::from(u16::MAX)) as u16
}

/// An id that verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedId {
    pub kid: u16,
    pub day: u16,
    pub nonce: [u8; NONCE_LEN],
    /// The canonical (lower-case) text, the key to store it under.
    pub id: String,
}

/// Lower-case base32 without padding.
pub fn base32_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Decodes base32 without padding, upper or lower case. `None` for any other character, or when the spare bits at
/// the end are not zero (so two spellings never decode to the same bytes).
pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(s.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in s.bytes() {
        let v = match c.to_ascii_lowercase() {
            c @ b'a'..=b'z' => c - b'a',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = (acc << 5) | u32::from(v);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (bits < 5 && acc == 0).then_some(out)
}

/// Builds an id from its parts. Pure: the caller supplies `day` and `nonce` ([`generate`] picks them).
pub fn derive(key: &IdKey, kid: u16, day: u16, nonce: &[u8; NONCE_LEN]) -> String {
    let mut raw = [0u8; RAW_LEN];
    raw[..2].copy_from_slice(&kid.to_be_bytes());
    raw[2..4].copy_from_slice(&day.to_be_bytes());
    raw[4..BODY_LEN].copy_from_slice(nonce);
    let mac = key.mac(&raw[..BODY_LEN]);
    raw[BODY_LEN..].copy_from_slice(&mac);
    base32_encode(&raw)
}

/// A fresh id for `now_ms` with a random nonce.
pub fn generate(key: &IdKey, kid: u16, now_ms: i64) -> Result<String, IdError> {
    let mut nonce = [0u8; NONCE_LEN];
    ring::rand::SystemRandom::new().fill(&mut nonce).map_err(|_| IdError::NoRandomness)?;
    Ok(derive(key, kid, day_from_ms(now_ms), &nonce))
}

/// Equality that looks at every byte whatever the first difference is (`ring` deprecated its slice comparison and
/// offers none for a truncated tag). The bytes are folded with XOR and the result goes through `black_box`, so the
/// compiler cannot turn the fold back into an early exit.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let diff = a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y));
    std::hint::black_box(diff) == 0
}

/// Whether `s` has the shape of an id (32 base32 characters). Says nothing about whether it verifies.
pub fn looks_like_id(s: &str) -> bool {
    s.len() == ID_CHARS && base32_decode(s).is_some()
}

/// Verifies `id` against `keys` at time `now_ms`. The MAC is checked (in constant time) before the issue day, so a
/// forged id never learns anything about the window.
pub fn verify(id: &str, keys: &KeyRing, now_ms: i64, window: Window) -> Result<VerifiedId, IdError> {
    if id.len() != ID_CHARS {
        return Err(IdError::Length);
    }
    let raw = base32_decode(id).ok_or(IdError::Charset)?;
    let raw: [u8; RAW_LEN] = raw.try_into().map_err(|_| IdError::Length)?;
    let kid = u16::from_be_bytes([raw[0], raw[1]]);
    let key = keys.get(kid).ok_or(IdError::UnknownKid)?;
    let want = key.mac(&raw[..BODY_LEN]);
    if !ct_eq(&want, &raw[BODY_LEN..]) {
        return Err(IdError::BadMac);
    }
    let day = u16::from_be_bytes([raw[2], raw[3]]);
    let today = i64::from(day_from_ms(now_ms));
    let day_i = i64::from(day);
    if day_i > today + i64::from(window.max_future_days) {
        return Err(IdError::FromFuture);
    }
    if today - day_i > i64::from(window.max_age_days) {
        return Err(IdError::Expired);
    }
    let mut nonce = [0u8; NONCE_LEN];
    nonce.copy_from_slice(&raw[4..BODY_LEN]);
    Ok(VerifiedId { kid, day, nonce, id: id.to_ascii_lowercase() })
}

/// The first label that verifies, with its index. DNS names and e-mail domains may carry the id in any label
/// (resolvers that minimise the query name send the full name last); data after it stays in the interaction.
pub fn find_in_labels<'a>(
    labels: impl IntoIterator<Item = &'a str>,
    keys: &KeyRing,
    now_ms: i64,
    window: Window,
) -> Option<(usize, VerifiedId)> {
    labels.into_iter().enumerate().find_map(|(i, l)| verify(l, keys, now_ms, window).ok().map(|v| (i, v)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const NOW: i64 = 1_767_225_600_000 + 10 * 86_400_000; // 2026-01-11 00:00 UTC

    fn key(n: u8) -> IdKey {
        IdKey::from_bytes(&[n; 32])
    }

    fn ring() -> KeyRing {
        let mut r = KeyRing::new();
        r.insert(7, key(1));
        r.insert(8, key(2));
        r
    }

    #[test]
    fn day_zero_is_the_first_of_january_2026() {
        assert_eq!(day_from_ms(1_767_225_600_000), 0);
        assert_eq!(day_from_ms(1_767_225_600_000 - 1), 0, "before the epoch clamps");
        assert_eq!(day_from_ms(NOW), 10);
        assert_eq!(day_from_ms(i64::MAX), u16::MAX);
    }

    #[test]
    fn base32_matches_rfc_4648_vectors() {
        // RFC 4648 section 10, lower-cased, padding removed.
        for (plain, enc) in [("f", "my"), ("fo", "mzxq"), ("foo", "mzxw6"), ("foob", "mzxw6yq"), ("fooba", "mzxw6ytb")]
        {
            assert_eq!(base32_encode(plain.as_bytes()), enc);
            assert_eq!(base32_decode(enc).unwrap(), plain.as_bytes());
            assert_eq!(base32_decode(&enc.to_ascii_uppercase()).unwrap(), plain.as_bytes());
        }
        assert_eq!(base32_encode(b""), "");
        assert_eq!(base32_decode("my1"), None, "1 is not in the alphabet");
        assert_eq!(base32_decode("mz"), None, "spare bits must be zero");
        assert_eq!(base32_decode("m"), None, "5 bits cannot be a byte");
    }

    #[test]
    fn round_trip() {
        let k = ring();
        let id = derive(&key(1), 7, 10, &[9; 10]);
        assert_eq!(id.len(), ID_CHARS);
        assert!(id.bytes().all(|c| matches!(c, b'a'..=b'z' | b'2'..=b'7')));
        let v = verify(&id, &k, NOW, Window::DEFAULT).unwrap();
        assert_eq!((v.kid, v.day, v.nonce, v.id.as_str()), (7, 10, [9; 10], id.as_str()));
        let made = generate(&key(2), 8, NOW).unwrap();
        assert_eq!(verify(&made, &k, NOW, Window::DEFAULT).unwrap().kid, 8);
        assert_ne!(made, generate(&key(2), 8, NOW).unwrap(), "random nonce");
        assert!(looks_like_id(&id) && !looks_like_id("abc"));
    }

    #[test]
    fn golden_id() {
        // Pins the wire format: layout, MAC input, truncation and encoding.
        let id = derive(&key(1), 0x0102, 0x0304, &[0x55; 10]);
        assert_eq!(id, "aebagbcvkvkvkvkvkvkvkvlo3u25nshm");
        assert_eq!(id.len(), 32);
        let raw = base32_decode(&id).unwrap();
        assert_eq!(&raw[..14], &[1, 2, 3, 4, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55, 0x55]);
        let want = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, &[1; 32]), &raw[..14]);
        assert_eq!(&raw[14..], &want.as_ref()[..6]);
    }

    #[test]
    fn case_folds() {
        let k = ring();
        let id = derive(&key(1), 7, 10, &[3; 10]);
        let upper = id.to_ascii_uppercase();
        let mixed: String =
            id.chars().enumerate().map(|(i, c)| if i % 2 == 0 { c.to_ascii_uppercase() } else { c }).collect();
        for s in [&upper, &mixed] {
            assert_eq!(base32_decode(s), base32_decode(&id));
            let v = verify(s, &k, NOW, Window::DEFAULT).unwrap();
            assert_eq!(v.id, id, "the canonical form is lower case");
        }
    }

    #[test]
    fn every_flipped_bit_fails() {
        let k = ring();
        let id = derive(&key(1), 7, 10, &[0xa5; 10]);
        let raw = base32_decode(&id).unwrap();
        for bit in 0..160 {
            let mut bad = raw.clone();
            bad[bit / 8] ^= 1 << (bit % 8);
            let s = base32_encode(&bad);
            assert!(verify(&s, &k, NOW, Window::DEFAULT).is_err(), "bit {bit} verified");
        }
    }

    #[test]
    fn wrong_key_kid_and_epoch_fail() {
        let k = ring();
        // Made with another project's key but claiming kid 7.
        assert_eq!(verify(&derive(&key(2), 7, 10, &[1; 10]), &k, NOW, Window::DEFAULT), Err(IdError::BadMac));
        // A kid nobody holds.
        assert_eq!(verify(&derive(&key(1), 9, 10, &[1; 10]), &k, NOW, Window::DEFAULT), Err(IdError::UnknownKid));
        // Right key, relabelled with another project's kid.
        assert_eq!(verify(&derive(&key(1), 8, 10, &[1; 10]), &k, NOW, Window::DEFAULT), Err(IdError::BadMac));
        // A rotated epoch revokes earlier ids: same server key and project, new derived key.
        let (old, new) = (IdKey::derive(b"server key", "proj", 1), IdKey::derive(b"server key", "proj", 2));
        let mut ring_new = KeyRing::new();
        ring_new.insert(7, new);
        assert_eq!(verify(&derive(&old, 7, 10, &[1; 10]), &ring_new, NOW, Window::DEFAULT), Err(IdError::BadMac));
        let mut ring_old = KeyRing::new();
        ring_old.insert(7, old);
        assert!(
            verify(&derive(&IdKey::derive(b"server key", "proj", 1), 7, 10, &[1; 10]), &ring_old, NOW, Window::DEFAULT)
                .is_ok()
        );
        // Derivation separates projects and servers too.
        let a = derive(&IdKey::derive(b"server key", "a", 1), 7, 10, &[1; 10]);
        let b = derive(&IdKey::derive(b"server key", "b", 1), 7, 10, &[1; 10]);
        let c = derive(&IdKey::derive(b"other key", "a", 1), 7, 10, &[1; 10]);
        assert!(a != b && a != c);
    }

    #[test]
    fn the_day_window_holds() {
        let k = ring();
        let w = Window { max_age_days: 30, max_future_days: 1 };
        let at = |day: u16| derive(&key(1), 7, day, &[2; 10]);
        // Today is day 10.
        assert!(verify(&at(10), &k, NOW, w).is_ok());
        assert!(verify(&at(0), &k, NOW, w).is_ok());
        assert!(verify(&at(11), &k, NOW, w).is_ok(), "one day of skew");
        assert_eq!(verify(&at(12), &k, NOW, w), Err(IdError::FromFuture));
        let later = NOW + 40 * 86_400_000; // day 50
        assert!(verify(&at(20), &k, later, w).is_ok(), "exactly 30 days old");
        assert_eq!(verify(&at(19), &k, later, w), Err(IdError::Expired));
        // A forged id learns nothing from the window: a bad MAC is reported first.
        let mut raw = base32_decode(&at(19)).unwrap();
        raw[19] ^= 1;
        assert_eq!(verify(&base32_encode(&raw), &k, later, w), Err(IdError::BadMac));
    }

    #[test]
    fn malformed_ids_are_rejected() {
        let k = ring();
        let id = derive(&key(1), 7, 10, &[4; 10]);
        assert_eq!(verify("", &k, NOW, Window::DEFAULT), Err(IdError::Length));
        assert_eq!(verify(&id[..31], &k, NOW, Window::DEFAULT), Err(IdError::Length));
        assert_eq!(verify(&format!("{id}a"), &k, NOW, Window::DEFAULT), Err(IdError::Length));
        for bad in ['1', '0', '8', '9', '-', '=', '.', ' ', '_'] {
            let s = format!("{}{bad}", &id[..31]);
            assert_eq!(verify(&s, &k, NOW, Window::DEFAULT), Err(IdError::Charset), "{bad}");
        }
        // Multi-byte characters keep the byte length at 32 but are not base32.
        let s = format!("{}é", &id[..30]);
        assert_eq!(s.len(), 32);
        assert_eq!(verify(&s, &k, NOW, Window::DEFAULT), Err(IdError::Charset));
        assert_eq!(verify(&id, &KeyRing::new(), NOW, Window::DEFAULT), Err(IdError::UnknownKid));
    }

    #[test]
    fn finds_the_id_in_any_label() {
        let k = ring();
        let id = derive(&key(1), 7, 10, &[5; 10]);
        let name = format!("secret.{}.oast.test", id.to_ascii_uppercase());
        let (i, v) = find_in_labels(name.split('.'), &k, NOW, Window::DEFAULT).unwrap();
        assert_eq!((i, v.id.as_str()), (1, id.as_str()));
        assert!(find_in_labels("www.oast.test".split('.'), &k, NOW, Window::DEFAULT).is_none());
    }

    #[test]
    fn constant_time_compare() {
        assert!(ct_eq(b"abcdef", b"abcdef"));
        assert!(!ct_eq(b"abcdef", b"abcdeg"));
        assert!(!ct_eq(b"abcdef", b"bbcdef"));
        assert!(!ct_eq(b"abcdef", b"abcde"));
        assert!(ct_eq(b"", b""));
    }

    #[test]
    fn the_key_never_shows_in_debug_output() {
        assert_eq!(format!("{:?}", key(1)), "IdKey(..)");
        assert!(!format!("{:?}", ring()).contains("[1, 1"));
    }

    proptest! {
        #[test]
        fn verify_never_panics(s in ".{0,80}") {
            let _ = verify(&s, &ring(), NOW, Window::DEFAULT);
            let _ = base32_decode(&s);
        }

        #[test]
        fn base32_round_trips(bytes in proptest::collection::vec(any::<u8>(), 0..64)) {
            let s = base32_encode(&bytes);
            prop_assert_eq!(base32_decode(&s), Some(bytes.clone()));
            prop_assert_eq!(base32_decode(&s.to_ascii_uppercase()), Some(bytes));
        }

        #[test]
        fn derived_ids_verify(kid in prop_oneof![Just(7u16), Just(8u16)], nonce in any::<[u8; 10]>(), day in 0u16..=10) {
            let key = if kid == 7 { key(1) } else { key(2) };
            let id = derive(&key, kid, day, &nonce);
            let v = verify(&id, &ring(), NOW, Window::DEFAULT).unwrap();
            prop_assert_eq!((v.kid, v.day, v.nonce), (kid, day, nonce));
        }
    }
}
