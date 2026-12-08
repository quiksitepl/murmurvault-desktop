//! Golden vectors for the Private vault format, vendored from the web repo
//! (`tests/fixtures/crypto-vectors.json`, pinned by sha256).

mod common;

use common::{draw, draw_key, hex_of, js_stringify, key, load_fixture, s, WebGeneratorRng};
use murmurvault_core::aead::{self, Cipher};
use murmurvault_core::kdf::{derive_kek, derive_kek_from_prf, KdfParams, PrfPurpose};
use murmurvault_core::private::{self, aad_for, Tier, VERIFIER_PLAINTEXT};
use murmurvault_core::record::{Fields, SoftRecord, TopMeta};
use murmurvault_core::{encoding, CryptoError};
use serde_json::{json, Value};

const VECTORS: &str = "crypto-vectors.json";

fn vectors() -> Value {
    load_fixture(VECTORS).1
}

fn case<'a>(vectors: &'a Value, id: &str) -> &'a Value {
    vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("case {id} missing"))
}

fn cases_of<'a>(vectors: &'a Value, kind: &str) -> Vec<&'a Value> {
    vectors["cases"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|c| c["kind"] == kind)
        .collect()
}

fn cipher(value: &Value) -> Cipher {
    serde_json::from_value(value.clone()).expect("cipher object")
}

#[test]
fn fixture_matches_pin_and_covers_every_case() {
    let v = vectors();
    assert_eq!(v["version"], 1);
    let ids: Vec<&str> = v["cases"].as_array().unwrap().iter().map(|c| s(&c["id"])).collect();
    assert_eq!(
        ids,
        [
            "passphrase_wrapped_mk",
            "passkey_wrapped_mk_tk",
            "soft_api_key",
            "soft_login",
            "soft_recovery_codes",
            "soft_secure_note",
            "top_login"
        ]
    );
}

#[test]
fn passphrase_unwraps_mk_and_checks_verifier() {
    let v = vectors();
    let c = case(&v, "passphrase_wrapped_mk");
    let stored = &c["stored"];
    let params: KdfParams = serde_json::from_value(stored["kdf_params"].clone()).unwrap();
    assert_eq!(params, KdfParams::moderate());

    let passphrase = s(&c["inputs"]["passphrase"]);
    assert_eq!(
        hex::encode(passphrase.as_bytes()),
        s(&c["inputs"]["passphrase_utf8_hex"])
    );

    let salt = encoding::from_b64(s(&stored["kdf_salt"])).unwrap();
    let kek = derive_kek(passphrase.as_bytes(), &salt, &params).unwrap();
    assert_eq!(hex_of(&kek), s(&c["expected"]["kek_hex"]));

    let mk = aead::unwrap_key(&kek, s(&stored["mk_wrapped_by_passphrase"]), None).unwrap();
    assert_eq!(hex_of(&mk), s(&c["expected"]["mk_hex"]));
    assert_eq!(c["expected"]["mk_hex"], v["keys"]["mk_hex"]);

    let verifier = aead::unwrap(&mk, s(&stored["verifier"]), None).unwrap();
    assert_eq!(verifier.expose(), VERIFIER_PLAINTEXT.as_bytes());
    assert_eq!(s(&c["expected"]["verifier_plaintext"]), VERIFIER_PLAINTEXT);

    // The full unlock path the app will call.
    let unlocked = private::unlock_with_passphrase(
        passphrase.as_bytes(),
        s(&stored["kdf_salt"]),
        &params,
        s(&stored["mk_wrapped_by_passphrase"]),
        s(&stored["verifier"]),
    )
    .unwrap();
    assert_eq!(unlocked, mk);

    // Wrong KEK (the MK itself) is a decrypt failure, not garbage.
    assert_eq!(
        aead::unwrap_key(&mk, s(&stored["mk_wrapped_by_passphrase"]), None).unwrap_err(),
        CryptoError::Decrypt
    );
}

#[test]
fn wrong_passphrase_is_a_decrypt_error() {
    let v = vectors();
    let stored = &case(&v, "passphrase_wrapped_mk")["stored"];
    let params: KdfParams = serde_json::from_value(stored["kdf_params"].clone()).unwrap();
    // NFD form of the same visible text must NOT unlock: no normalisation.
    let nfd = "Zaz\u{307}o\u{301}\u{142}c\u{301} ge\u{328}s\u{301}la\u{328} jaz\u{301}n\u{301} · correct horse 42";
    for wrong in ["Zażółć gęślą jaźń · correct horse 43", nfd] {
        let err = private::unlock_with_passphrase(
            wrong.as_bytes(),
            s(&stored["kdf_salt"]),
            &params,
            s(&stored["mk_wrapped_by_passphrase"]),
            s(&stored["verifier"]),
        )
        .unwrap_err();
        assert_eq!(err, CryptoError::Decrypt);
    }
}

#[test]
fn prf_output_unwraps_mk_and_tk_through_libsodium_kdf() {
    let v = vectors();
    let c = case(&v, "passkey_wrapped_mk_tk");
    let stored = &c["stored"];
    let prf = hex::decode(s(&c["inputs"]["prf_output_hex"])).unwrap();

    let kek_mk = derive_kek_from_prf(&prf, PrfPurpose::MasterKey).unwrap();
    let kek_tk = derive_kek_from_prf(&prf, PrfPurpose::TopKey).unwrap();
    assert_eq!(hex_of(&kek_mk), s(&c["expected"]["kek_mk_hex"]));
    assert_eq!(hex_of(&kek_tk), s(&c["expected"]["kek_tk_hex"]));

    let mk = aead::unwrap_key(&kek_mk, s(&stored["mk_wrapped_by_passkey"]), None).unwrap();
    let tk = aead::unwrap_key(&kek_tk, s(&stored["tk_wrapped_by_passkey"]), None).unwrap();
    assert_eq!(hex_of(&mk), s(&v["keys"]["mk_hex"]));
    assert_eq!(hex_of(&tk), s(&v["keys"]["tk_hex"]));
    assert_eq!(c["expected"]["mk_hex"], v["keys"]["mk_hex"]);
    assert_eq!(c["expected"]["tk_hex"], v["keys"]["tk_hex"]);

    // Purposes are domain-separated.
    assert!(aead::unwrap_key(&kek_mk, s(&stored["tk_wrapped_by_passkey"]), None).is_err());

    // App-level helpers. The passkey wrap shares the passphrase case's verifier.
    let verifier = s(&case(&v, "passphrase_wrapped_mk")["stored"]["verifier"]);
    assert_eq!(
        private::unlock_with_prf(&prf, s(&stored["mk_wrapped_by_passkey"]), verifier).unwrap(),
        mk
    );
    assert_eq!(
        private::unwrap_top_key(&prf, s(&stored["tk_wrapped_by_passkey"])).unwrap(),
        tk
    );
    assert_eq!(
        private::unlock_with_prf(&prf[..31], s(&stored["mk_wrapped_by_passkey"]), verifier).unwrap_err(),
        CryptoError::KeyLength
    );
}

#[test]
fn soft_payloads_decrypt_under_mk_with_uid_soft_aad() {
    let v = vectors();
    let mk = key(&v["keys"]["mk_hex"]);
    let softs = cases_of(&v, "soft_secret");
    let types: Vec<&str> = softs
        .iter()
        .map(|c| s(&c["expected"]["plaintext"]["json"]["type"]))
        .collect();
    assert_eq!(types, ["api_key", "login", "recovery_codes", "secure_note"]);

    for c in softs {
        let uid = s(&c["stored"]["uid"]);
        let payload = cipher(&c["stored"]["payload"]);
        let aad = aad_for(uid, Tier::Soft);
        assert_eq!(s(&c["aad"]["utf8"]), format!("{uid}:soft"));
        assert_eq!(hex::encode(&aad), s(&c["aad"]["hex"]));

        let plaintext = aead::decrypt(&mk, &payload, Some(&aad)).unwrap();
        assert_eq!(plaintext.expose(), s(&c["expected"]["plaintext"]["utf8"]).as_bytes());

        let record = private::open_soft(&mk, uid, &payload).unwrap();
        let expected: SoftRecord = serde_json::from_value(c["expected"]["plaintext"]["json"].clone()).unwrap();
        assert_eq!(record, expected);
        assert_eq!(
            serde_json::to_value(&record).unwrap(),
            c["expected"]["plaintext"]["json"]
        );
        // An edit's read: the same record, every key kept.
        let doc = private::open_soft_doc(&mk, uid, &payload).unwrap();
        assert_eq!(serde_json::to_value(&doc).unwrap(), c["expected"]["plaintext"]["json"]);

        assert_eq!(
            aead::decrypt(&mk, &payload, Some(&aad_for(uid, Tier::Top))).unwrap_err(),
            CryptoError::Decrypt
        );
    }
}

#[test]
fn top_meta_under_mk_and_value_under_tk_with_uid_top_aad() {
    let v = vectors();
    let mk = key(&v["keys"]["mk_hex"]);
    let tk = key(&v["keys"]["tk_hex"]);
    for c in cases_of(&v, "top_secret") {
        let uid = s(&c["stored"]["uid"]);
        let meta = cipher(&c["stored"]["payload"]["meta"]);
        let value = cipher(&c["stored"]["payload"]["value"]);
        let aad = aad_for(uid, Tier::Top);
        assert_eq!(s(&c["aad"]["utf8"]), format!("{uid}:top"));
        assert_eq!(hex::encode(&aad), s(&c["aad"]["hex"]));

        assert_eq!(
            aead::decrypt(&mk, &meta, Some(&aad)).unwrap().expose(),
            s(&c["expected"]["meta"]["plaintext"]["utf8"]).as_bytes()
        );
        assert_eq!(
            aead::decrypt(&tk, &value, Some(&aad)).unwrap().expose(),
            s(&c["expected"]["value"]["plaintext"]["utf8"]).as_bytes()
        );

        let expected_meta: TopMeta =
            serde_json::from_value(c["expected"]["meta"]["plaintext"]["json"].clone()).unwrap();
        let expected_value: Fields =
            serde_json::from_value(c["expected"]["value"]["plaintext"]["json"].clone()).unwrap();
        assert_eq!(private::open_top_meta(&mk, uid, &meta).unwrap(), expected_meta);
        assert_eq!(
            serde_json::to_value(private::open_top_meta_doc(&mk, uid, &meta).unwrap()).unwrap(),
            c["expected"]["meta"]["plaintext"]["json"]
        );
        assert_eq!(private::open_top_value(&tk, uid, &value).unwrap(), expected_value);

        assert!(aead::decrypt(&mk, &value, Some(&aad)).is_err());
        assert!(aead::decrypt(&tk, &value, Some(&aad_for(uid, Tier::Soft))).is_err());
    }
}

/// Re-runs the web generator (cryptoVectors.test.ts `buildVectors`) with the
/// same seeded RNG and checks every stored byte. This proves the ENCRYPT
/// paths (wrap, sealRecord, AAD, base64url) are byte-identical, not only that
/// decryption works.
#[test]
fn reproduces_the_web_generator_byte_for_byte() {
    let v = vectors();
    let mut rng = WebGeneratorRng::new("murmurvault.crypto-vectors");

    let salt = draw(&mut rng, 16);
    let mk = draw_key(&mut rng);
    let tk = draw_key(&mut rng);
    let prf_salt = draw(&mut rng, 32);
    let prf_output = draw(&mut rng, 32);
    assert_eq!(hex_of(&mk), s(&v["keys"]["mk_hex"]));
    assert_eq!(hex_of(&tk), s(&v["keys"]["tk_hex"]));

    let passphrase_case = case(&v, "passphrase_wrapped_mk");
    let kek = derive_kek(
        s(&passphrase_case["inputs"]["passphrase"]).as_bytes(),
        &salt,
        &KdfParams::moderate(),
    )
    .unwrap();
    let kek_mk = derive_kek_from_prf(&prf_output, PrfPurpose::MasterKey).unwrap();
    let kek_tk = derive_kek_from_prf(&prf_output, PrfPurpose::TopKey).unwrap();

    assert_eq!(
        json!({
            "kdf_salt": encoding::to_b64(&salt),
            "kdf_params": KdfParams::moderate(),
            "mk_wrapped_by_passphrase": aead::wrap(&mut rng, &kek, mk.expose(), None),
            "verifier": aead::wrap(&mut rng, &mk, VERIFIER_PLAINTEXT.as_bytes(), None),
        }),
        passphrase_case["stored"]
    );

    let passkey_case = case(&v, "passkey_wrapped_mk_tk");
    assert_eq!(hex::encode(&prf_output), s(&passkey_case["inputs"]["prf_output_hex"]));
    assert_eq!(
        json!({
            "prf_salt": encoding::to_b64(&prf_salt),
            "mk_wrapped_by_passkey": aead::wrap(&mut rng, &kek_mk, mk.expose(), None),
            "tk_wrapped_by_passkey": aead::wrap(&mut rng, &kek_tk, tk.expose(), None),
        }),
        passkey_case["stored"]
    );

    for c in cases_of(&v, "soft_secret") {
        let uid = encoding::to_b64(&draw(&mut rng, 16));
        let record = &c["expected"]["plaintext"]["json"];
        let json_text = js_stringify(record);
        assert_eq!(
            json_text,
            s(&c["expected"]["plaintext"]["utf8"]),
            "JSON.stringify parity"
        );
        let payload = private::seal_soft_json(&mut rng, &mk, &uid, json_text.as_bytes());
        assert_eq!(
            json!({ "uid": uid, "tier": "soft", "payload": payload }),
            c["stored"],
            "{}",
            s(&c["id"])
        );
    }

    let top = case(&v, "top_login");
    let uid = encoding::to_b64(&draw(&mut rng, 16));
    let meta = private::seal_top_json(
        &mut rng,
        &mk,
        &uid,
        js_stringify(&top["expected"]["meta"]["plaintext"]["json"]).as_bytes(),
    );
    let value = private::seal_top_json(
        &mut rng,
        &tk,
        &uid,
        js_stringify(&top["expected"]["value"]["plaintext"]["json"]).as_bytes(),
    );
    assert_eq!(
        json!({ "uid": uid, "tier": "top", "payload": { "meta": meta, "value": value } }),
        top["stored"]
    );
}

#[test]
fn rejects_out_of_range_kdf_params_before_hashing() {
    let salt = [0u8; 16];
    let base = KdfParams::moderate();
    for params in [
        KdfParams { alg: 1, ..base.clone() },
        KdfParams { ops: 0, ..base.clone() },
        KdfParams {
            ops: 17,
            ..base.clone()
        },
        KdfParams {
            mem: 8191,
            ..base.clone()
        },
        KdfParams {
            mem: (1 << 30) + 1,
            ..base.clone()
        },
    ] {
        assert_eq!(derive_kek(b"x", &salt, &params).unwrap_err(), CryptoError::KdfParams);
    }
    assert_eq!(derive_kek(b"x", &[0u8; 15], &base).unwrap_err(), CryptoError::KdfParams);
}

#[test]
fn base64url_decoding_is_as_strict_as_libsodium() {
    // Padding, the standard alphabet, whitespace, impossible lengths and
    // non-canonical trailing bits ("AB": low 4 bits set) are all rejected.
    for bad in ["AA==", "AAA=", "ab+/", "ab/c", "AA AA", "AAAA\n", "A", "AB", "AAB"] {
        assert_eq!(encoding::from_b64(bad).unwrap_err(), CryptoError::Encoding, "{bad:?}");
    }
    assert_eq!(encoding::from_b64("AA").unwrap(), [0u8]);
    assert_eq!(encoding::from_b64("-_8").unwrap(), [0xfb, 0xff]);
    assert_eq!(encoding::from_b64("").unwrap(), Vec::<u8>::new());
}

#[test]
fn absent_and_empty_aad_are_the_same_to_libsodium() {
    let mut rng = rand_core::OsRng;
    let k = murmurvault_core::Key32::from_bytes([9u8; 32]);
    let c = aead::encrypt(&mut rng, &k, b"x", None);
    assert_eq!(aead::decrypt(&k, &c, Some(b"")).unwrap().expose(), b"x");
    let w = aead::wrap(&mut rng, &k, b"y", Some(b""));
    assert_eq!(aead::unwrap(&k, &w, None).unwrap().expose(), b"y");
}

#[test]
fn rejects_short_blobs_and_bad_nonces() {
    let k = murmurvault_core::Key32::from_bytes([7u8; 32]);
    // Decodes fine, but shorter than nonce + tag.
    assert_eq!(
        aead::unwrap(&k, &encoding::to_b64(&[0u8; 39]), None).unwrap_err(),
        CryptoError::Decrypt
    );
    let short = Cipher {
        ct: encoding::to_b64(&[0u8; 15]),
        nonce: encoding::to_b64(&[0u8; 24]),
    };
    assert_eq!(aead::decrypt(&k, &short, None).unwrap_err(), CryptoError::Decrypt);
    let bad_nonce = Cipher {
        ct: encoding::to_b64(&[0u8; 32]),
        nonce: encoding::to_b64(&[0u8; 12]),
    };
    assert_eq!(aead::decrypt(&k, &bad_nonce, None).unwrap_err(), CryptoError::Decrypt);
}
