//! Proves the crypto core is linked and correct inside the shipped binary:
//! the passkey case of the vendored golden vectors (no Argon2, so instant).

use murmurvault_core::aead;
use murmurvault_core::kdf::{derive_kek_from_prf, PrfPurpose};
use murmurvault_core::private::{self, aad_for, Tier};
use serde_json::Value;

const VECTORS: &str = include_str!("../../crates/core/tests/fixtures/crypto-vectors.json");

pub fn run() -> Result<String, String> {
    let v: Value = serde_json::from_str(VECTORS).map_err(|_| "E_FIXTURE")?;
    let cases = v["cases"].as_array().ok_or("E_FIXTURE")?;
    let passkey = cases.iter().find(|c| c["kind"] == "passkey_wrap").ok_or("E_FIXTURE")?;
    let s = |x: &Value| x.as_str().map(str::to_owned).ok_or("E_FIXTURE");
    let prf = decode_hex(&s(&passkey["inputs"]["prf_output_hex"])?)?;
    let kek = derive_kek_from_prf(&prf, PrfPurpose::MasterKey).map_err(|e| e.code())?;
    let mk = aead::unwrap_key(&kek, &s(&passkey["stored"]["mk_wrapped_by_passkey"])?, None).map_err(|e| e.code())?;
    let mut opened = 0;
    for c in cases.iter().filter(|c| c["kind"] == "soft_secret") {
        let uid = s(&c["stored"]["uid"])?;
        let payload = serde_json::from_value(c["stored"]["payload"].clone()).map_err(|_| "E_FIXTURE")?;
        let plaintext = aead::decrypt(&mk, &payload, Some(&aad_for(&uid, Tier::Soft))).map_err(|e| e.code())?;
        if plaintext.expose() != s(&c["expected"]["plaintext"]["utf8"])?.as_bytes() {
            return Err("E_MISMATCH".into());
        }
        private::open_soft(&mk, &uid, &payload).map_err(|e| e.code())?;
        opened += 1;
    }
    Ok(format!("PRF → MK unwrap + {opened} soft payloads decrypted"))
}

fn decode_hex(h: &str) -> Result<Vec<u8>, String> {
    (0..h.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(h.get(i..i + 2).ok_or("E_FIXTURE")?, 16).map_err(|_| "E_FIXTURE".to_string()))
        .collect()
}
