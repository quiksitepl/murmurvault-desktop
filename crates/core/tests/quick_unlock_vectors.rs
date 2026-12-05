//! Quick-unlock KDF (HKDF-SHA256) against vectors from an independent
//! Python implementation (tests/fixtures/gen_quick_unlock_vectors.py).

mod common;

use common::{load_fixture, s};
use murmurvault_core::quick_unlock::{derive_key, info, Source, SALT};

#[test]
fn all_quick_unlock_vectors() {
    let (_, v) = load_fixture("quick-unlock-vectors.json");
    assert_eq!(s(&v["salt"]).as_bytes(), SALT);
    let cases = v["cases"].as_array().expect("cases");
    assert_eq!(cases.len(), 24);
    for c in cases {
        let source = match s(&c["source"]) {
            "MacSecureEnclaveEcdh" => Source::MacSecureEnclaveEcdh,
            "WindowsHelloSignature" => Source::WindowsHelloSignature,
            other => panic!("unknown source {other}"),
        };
        let (user, vault) = (s(&c["user_id"]), s(&c["vault_id"]));
        assert_eq!(info(source, user, vault).unwrap(), s(&c["info"]).as_bytes());
        let secret = hex::decode(s(&c["secret_hex"])).unwrap();
        let key = derive_key(&secret, source, user, vault).unwrap();
        assert_eq!(hex::encode(key.expose()), s(&c["key_hex"]), "{}", s(&c["info"]));
    }
}
