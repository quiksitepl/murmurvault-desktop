//! Shared helpers for the golden-vector tests.

#![allow(dead_code)]

use std::path::PathBuf;

use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use murmurvault_core::Key32;
use rand_core::{CryptoRng, RngCore};
use serde_json::Value;
use sha2::Sha256;

/// Loads a vendored fixture after checking it against its pinned sha256.
pub fn load_fixture(name: &str) -> (Vec<u8>, Value) {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures");
    let raw = std::fs::read(dir.join(name)).expect("fixture exists");
    let pin = std::fs::read_to_string(dir.join(format!("{name}.sha256"))).expect("sha256 pin exists");
    let expected = pin.split_whitespace().next().expect("pin has a hash");
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        expected,
        "{name} does not match its sha256 pin"
    );
    let json = serde_json::from_slice(&raw).expect("fixture is JSON");
    (raw, json)
}

pub fn key(hex_value: &Value) -> Key32 {
    Key32::from_slice(&hex::decode(hex_value.as_str().expect("hex string")).expect("valid hex")).expect("32 bytes")
}

pub fn hex_of(key: &Key32) -> String {
    hex::encode(key.expose())
}

pub fn s(value: &Value) -> &str {
    value
        .as_str()
        .unwrap_or_else(|| panic!("expected a string, got {value}"))
}

/// The web generators' RNG: every `randombytes_buf(n)` call returns
/// `randombytes_buf_deterministic(n, BLAKE2b-256("{prefix}:{counter++}"))`,
/// i.e. ChaCha20-IETF keystream under that seed with nonce "LibsodiumDRG".
/// One `fill_bytes` here == one `randombytes_buf` call there.
pub struct WebGeneratorRng {
    prefix: &'static str,
    counter: u64,
}

impl WebGeneratorRng {
    pub fn new(prefix: &'static str) -> Self {
        Self { prefix, counter: 0 }
    }
}

impl RngCore for WebGeneratorRng {
    fn next_u32(&mut self) -> u32 {
        unreachable!("the web generators only call randombytes_buf")
    }

    fn next_u64(&mut self) -> u64 {
        unreachable!("the web generators only call randombytes_buf")
    }

    fn fill_bytes(&mut self, dest: &mut [u8]) {
        let seed = Blake2b::<U32>::digest(format!("{}:{}", self.prefix, self.counter).as_bytes());
        self.counter += 1;
        dest.fill(0);
        let seed: [u8; 32] = seed.into();
        ChaCha20::new(&seed.into(), b"LibsodiumDRG".into()).apply_keystream(dest);
    }

    fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), rand_core::Error> {
        self.fill_bytes(dest);
        Ok(())
    }
}

impl CryptoRng for WebGeneratorRng {}

/// `randomBytes(n)` in the generators.
pub fn draw(rng: &mut WebGeneratorRng, len: usize) -> Vec<u8> {
    let mut out = vec![0u8; len];
    rng.fill_bytes(&mut out);
    out
}

pub fn draw_key(rng: &mut WebGeneratorRng) -> Key32 {
    Key32::generate(rng)
}

/// `JSON.stringify(value)` for the records in the fixtures: serde_json with
/// `preserve_order` keeps the fixture's key order and escapes the same way.
pub fn js_stringify(value: &Value) -> String {
    serde_json::to_string(value).expect("serialisable")
}
