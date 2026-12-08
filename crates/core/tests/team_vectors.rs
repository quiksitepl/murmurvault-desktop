//! Golden vectors for the team vault format "t1", vendored from the web repo
//! (`tests/fixtures/team-crypto-vectors.json`, pinned by sha256).

mod common;

use common::{draw, draw_key, hex_of, js_stringify, key, load_fixture, s, WebGeneratorRng};
use murmurvault_core::aead::{self, Cipher};
use murmurvault_core::kdf::{derive_kek, derive_kek_from_prf, KdfParams, PrfPurpose};
use murmurvault_core::private::{check_verifier, VERIFIER_PLAINTEXT};
use murmurvault_core::record::{Fields, SoftRecord, TopMeta};
use murmurvault_core::team::{
    self, aad, context, derive_identity, key_fingerprint, open_identity, open_sealed_key, open_team_keys,
    secret_key_for, top_key_pair_from_seed, verify_top_public_key, EntryKeys, MemberScope, TeamKeyContext, TopRelease,
};
use murmurvault_core::{encoding, CryptoError};
use serde_json::{json, Value};

const VECTORS: &str = "team-crypto-vectors.json";
const KEY_VERSION: u64 = 1;

fn vectors() -> Value {
    load_fixture(VECTORS).1
}

fn id(v: &Value, field: &str) -> u64 {
    v[field].as_u64().unwrap()
}

fn secret<'a>(v: &'a Value, secret_id: &str) -> &'a Value {
    v["secrets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|x| x["id"] == secret_id)
        .unwrap()
}

fn cipher(value: &Value) -> Cipher {
    serde_json::from_value(value.clone()).unwrap()
}

fn opt(value: &Value) -> Option<&str> {
    value.as_str()
}

#[test]
fn fixture_matches_pin_and_is_version_1() {
    let v = vectors();
    assert_eq!(v["version"], 1);
    let ids: Vec<&str> = v["secrets"].as_array().unwrap().iter().map(|x| s(&x["id"])).collect();
    assert_eq!(ids, ["soft_api_key", "top_login"]);
}

#[test]
fn passphrase_unlocks_member_key_and_derives_identity() {
    let v = vectors();
    let m = &v["membership"];
    let params: KdfParams = serde_json::from_value(m["kdf_params"].clone()).unwrap();
    let kek = derive_kek(
        s(&m["passphrase"]).as_bytes(),
        &encoding::from_b64(s(&m["kdf_salt"])).unwrap(),
        &params,
    )
    .unwrap();
    let member_key = aead::unwrap_key(&kek, s(&m["mk_wrapped_by_passphrase"]), None).unwrap();
    assert_eq!(hex_of(&member_key), s(&v["keys"]["member_key_hex"]));
    check_verifier(&member_key, s(&m["verifier"])).unwrap();
    assert_eq!(
        aead::unwrap(&member_key, s(&m["verifier"]), None).unwrap().expose(),
        VERIFIER_PLAINTEXT.as_bytes()
    );

    let identity = open_identity(&member_key, s(&m["identity_seed_wrapped"])).unwrap();
    assert_eq!(
        encoding::to_b64(identity.box_keys.public_key()),
        s(&m["box_public_key"])
    );
    assert_eq!(encoding::to_b64(&identity.sign_public_key()), s(&m["sign_public_key"]));
    assert_eq!(
        key_fingerprint(s(&m["sign_public_key"]), s(&m["box_public_key"])).unwrap(),
        s(&m["fingerprint"])
    );

    // The identity seed is bound to its AAD: no AAD fails.
    assert!(aead::unwrap(&member_key, s(&m["identity_seed_wrapped"]), None).is_err());
}

#[test]
fn prf_unlocks_member_key_and_top_seed_and_verifies_top_key_signature() {
    let v = vectors();
    let m = &v["membership"];
    let prf = hex::decode(s(&m["prf_output_hex"])).unwrap();
    let member_key = aead::unwrap_key(
        &derive_kek_from_prf(&prf, PrfPurpose::MasterKey).unwrap(),
        s(&m["mk_wrapped_by_passkey"]),
        None,
    )
    .unwrap();
    let top_seed = aead::unwrap_key(
        &derive_kek_from_prf(&prf, PrfPurpose::TopKey).unwrap(),
        s(&m["tk_wrapped_by_passkey"]),
        None,
    )
    .unwrap();
    assert_eq!(hex_of(&member_key), s(&v["keys"]["member_key_hex"]));
    assert_eq!(hex_of(&top_seed), s(&v["keys"]["top_seed_hex"]));

    let top_pair = top_key_pair_from_seed(&top_seed);
    assert_eq!(encoding::to_b64(top_pair.public_key()), s(&m["top_public_key"]));

    let (vault_id, member_id) = (id(&v, "vault_id"), id(&v, "member_id"));
    let verify = |vault: u64, member: u64, pk: &str, sig: &str| {
        verify_top_public_key(s(&m["sign_public_key"]), vault, member, pk, sig)
    };
    assert!(verify(
        vault_id,
        member_id,
        s(&m["top_public_key"]),
        s(&m["top_public_key_signature"])
    ));
    assert!(!verify(
        vault_id + 1,
        member_id,
        s(&m["top_public_key"]),
        s(&m["top_public_key_signature"])
    ));
    assert!(!verify(
        vault_id,
        member_id + 1,
        s(&m["top_public_key"]),
        s(&m["top_public_key_signature"])
    ));
    assert!(!verify(
        vault_id,
        member_id,
        s(&m["box_public_key"]),
        s(&m["top_public_key_signature"])
    ));
    assert!(!verify(vault_id, member_id, s(&m["top_public_key"]), "not-base64!"));
}

#[test]
fn opens_sealed_vault_key_and_vault_top_key_and_checks_context() {
    let v = vectors();
    let m = &v["membership"];
    let vault_id = id(&v, "vault_id");
    let identity = open_identity(&key(&v["keys"]["member_key_hex"]), s(&m["identity_seed_wrapped"])).unwrap();
    let top_pair = top_key_pair_from_seed(&key(&v["keys"]["top_seed_hex"]));

    let vk = open_sealed_key(
        s(&m["vault_key_sealed"]),
        &context::vault(vault_id, KEY_VERSION),
        &identity.box_keys,
    )
    .unwrap();
    assert_eq!(hex_of(&vk), s(&v["keys"]["vault_key_hex"]));
    let vtk = open_sealed_key(
        s(&m["vault_top_key_sealed"]),
        &context::vault_top(vault_id, KEY_VERSION),
        &top_pair,
    )
    .unwrap();
    assert_eq!(hex_of(&vtk), s(&v["keys"]["vault_top_key_hex"]));

    // Right box, wrong context: rejected after opening.
    assert_eq!(
        open_sealed_key(
            s(&m["vault_key_sealed"]),
            &context::vault(vault_id, 2),
            &identity.box_keys
        )
        .unwrap_err(),
        CryptoError::SealContext
    );
    assert_eq!(
        open_sealed_key(
            s(&m["vault_key_sealed"]),
            &context::vault_top(vault_id, KEY_VERSION),
            &identity.box_keys
        )
        .unwrap_err(),
        CryptoError::SealContext
    );
    // Wrong recipient keypair: the box does not open at all.
    assert_eq!(
        open_sealed_key(
            s(&m["vault_key_sealed"]),
            &context::vault(vault_id, KEY_VERSION),
            &top_pair
        )
        .unwrap_err(),
        CryptoError::Decrypt
    );
}

fn context_for(v: &Value, entire: bool) -> TeamKeyContext {
    let m = &v["membership"];
    open_team_keys(
        &key(&v["keys"]["member_key_hex"]),
        id(v, "vault_id"),
        KEY_VERSION,
        if entire {
            MemberScope::Vault
        } else {
            MemberScope::Selected
        },
        s(&m["identity_seed_wrapped"]),
        Some(s(&m["vault_key_sealed"])),
    )
    .unwrap()
}

#[test]
fn decrypts_every_entry_through_both_access_paths() {
    let v = vectors();
    let vault_id = id(&v, "vault_id");
    let entire = context_for(&v, true);
    let selected = context_for(&v, false);
    assert!(entire.vault_key.is_some());
    assert!(selected.vault_key.is_none());

    for x in v["secrets"].as_array().unwrap() {
        let uid = s(&x["uid"]);
        let via_vault_key = secret_key_for(
            &entire,
            EntryKeys {
                uid,
                key_version: x["key_version"].as_u64(),
                key_wrapped: opt(&x["key_wrapped"]),
                key_sealed: None,
            },
        )
        .unwrap();
        let via_grant = secret_key_for(
            &selected,
            EntryKeys {
                uid,
                key_version: x["key_version"].as_u64(),
                key_wrapped: None,
                key_sealed: opt(&x["key_sealed"]),
            },
        )
        .unwrap();
        assert_eq!(via_vault_key, via_grant);

        // A selected member with only a wrapped key has no way in.
        assert_eq!(
            secret_key_for(
                &selected,
                EntryKeys {
                    uid,
                    key_version: None,
                    key_wrapped: opt(&x["key_wrapped"]),
                    key_sealed: None
                }
            )
            .unwrap_err(),
            CryptoError::NoKey
        );

        if x["tier"] == "soft" {
            assert_eq!(hex_of(&via_vault_key), s(&v["keys"]["soft_data_key_hex"]));
            let record = team::open_soft(&via_vault_key, vault_id, uid, &cipher(&x["payload"])).unwrap();
            let expected: SoftRecord = serde_json::from_value(x["expected"].clone()).unwrap();
            assert_eq!(record, expected);
            // An edit's read: the same record, every key kept.
            let doc = team::open_soft_doc(&via_vault_key, vault_id, uid, &cipher(&x["payload"])).unwrap();
            assert_eq!(serde_json::to_value(&doc).unwrap(), x["expected"]);
            // Neither the private-vault AAD nor another team tier opens it.
            let private_aad = murmurvault_core::private::aad_for(uid, murmurvault_core::private::Tier::Soft);
            assert_eq!(
                aead::decrypt(&via_vault_key, &cipher(&x["payload"]), Some(&private_aad)).unwrap_err(),
                CryptoError::Decrypt
            );
            assert_eq!(
                aead::decrypt(
                    &via_vault_key,
                    &cipher(&x["payload"]),
                    Some(&aad::top_meta(vault_id, uid))
                )
                .unwrap_err(),
                CryptoError::Decrypt
            );
        } else {
            assert_eq!(hex_of(&via_vault_key), s(&v["keys"]["top_data_key_hex"]));
            let meta = team::open_top_meta(&via_vault_key, vault_id, uid, &cipher(&x["payload"]["meta"])).unwrap();
            let expected: TopMeta = serde_json::from_value(x["expected"].clone()).unwrap();
            assert_eq!(meta, expected);
            let doc = team::open_top_meta_doc(&via_vault_key, vault_id, uid, &cipher(&x["payload"]["meta"])).unwrap();
            assert_eq!(serde_json::to_value(&doc).unwrap(), x["expected"]);
        }
    }
}

#[test]
fn decrypts_top_value_via_vault_top_key_and_via_grant() {
    let v = vectors();
    let m = &v["membership"];
    let vault_id = id(&v, "vault_id");
    let top = secret(&v, "top_login");
    let uid = s(&top["uid"]);
    let value = cipher(&top["payload"]["value"]);
    let top_seed = key(&v["keys"]["top_seed_hex"]);
    let expected: Fields = serde_json::from_value(top["expected_value"].clone()).unwrap();

    let via_vault = team::open_top_value(
        &top_seed,
        vault_id,
        KEY_VERSION,
        opt(&m["vault_top_key_sealed"]),
        uid,
        TopRelease {
            value: &value,
            top_key_wrapped: opt(&top["top_key_wrapped"]),
            top_key_sealed: None,
            key_version: top["key_version"].as_u64(),
        },
    )
    .unwrap();
    assert_eq!(via_vault, expected);

    let via_grant = team::open_top_value(
        &top_seed,
        vault_id,
        KEY_VERSION,
        None,
        uid,
        TopRelease {
            value: &value,
            top_key_wrapped: None,
            top_key_sealed: opt(&top["top_key_sealed"]),
            key_version: top["key_version"].as_u64(),
        },
    )
    .unwrap();
    assert_eq!(via_grant, expected);

    // Wrapped value key but the owner never sealed the vault top key to us.
    assert_eq!(
        team::open_top_value(
            &top_seed,
            vault_id,
            KEY_VERSION,
            None,
            uid,
            TopRelease {
                value: &value,
                top_key_wrapped: opt(&top["top_key_wrapped"]),
                top_key_sealed: None,
                key_version: None
            },
        )
        .unwrap_err(),
        CryptoError::NoKey
    );
}

#[test]
fn rekeyed_entry_opens_only_with_rotated_key_version() {
    let v = vectors();
    let vault_id = id(&v, "vault_id");
    let identity = open_identity(
        &key(&v["keys"]["member_key_hex"]),
        s(&v["membership"]["identity_seed_wrapped"]),
    )
    .unwrap();
    let rekey = &v["rekey"];
    let version = rekey["key_version"].as_u64().unwrap();

    let rotated = open_sealed_key(
        s(&rekey["vault_key_sealed"]),
        &context::vault(vault_id, version),
        &identity.box_keys,
    )
    .unwrap();
    assert_eq!(hex_of(&rotated), s(&v["keys"]["rotated_vault_key_hex"]));
    let dek = aead::unwrap_key(
        &rotated,
        s(&rekey["key_wrapped"]),
        Some(&aad::key(vault_id, s(&rekey["uid"]), version)),
    )
    .unwrap();
    assert_eq!(hex_of(&dek), s(&v["keys"]["soft_data_key_hex"]));
    assert!(aead::unwrap_key(
        &rotated,
        s(&rekey["key_wrapped"]),
        Some(&aad::key(vault_id, s(&rekey["uid"]), KEY_VERSION))
    )
    .is_err());
    assert!(open_sealed_key(
        s(&rekey["vault_key_sealed"]),
        &context::vault(vault_id, KEY_VERSION),
        &identity.box_keys
    )
    .is_err());
}

#[test]
fn small_order_public_keys_are_rejected_like_libsodium() {
    let v = vectors();
    let identity = derive_identity(&key(&v["keys"]["identity_seed_hex"]));
    let dek = key(&v["keys"]["soft_data_key_hex"]);
    let mut rng = rand_core::OsRng;
    // u = 0 and u = 1 are small-order points; crypto_box_seal refuses them.
    for weak in [[0u8; 32], {
        let mut p = [0u8; 32];
        p[0] = 1;
        p
    }] {
        assert_eq!(
            team::seal_key(&mut rng, &dek, "ctx", &encoding::to_b64(&weak)).unwrap_err(),
            CryptoError::WeakKey
        );
        // A box whose ephemeral key is small-order does not open.
        let mut forged = weak.to_vec();
        forged.extend_from_slice(&[0u8; 64]);
        assert_eq!(
            open_sealed_key(&encoding::to_b64(&forged), "ctx", &identity.box_keys).unwrap_err(),
            CryptoError::WeakKey
        );
    }
    // Round trip with an honest key still works.
    let sealed = team::seal_key(&mut rng, &dek, "ctx", &encoding::to_b64(identity.box_keys.public_key())).unwrap();
    assert_eq!(open_sealed_key(&sealed, "ctx", &identity.box_keys).unwrap(), dek);
}

/// Re-runs the web generator (teamCryptoVectors.test.ts `buildVectors`) with
/// the same seeded RNG, including sealed boxes, and checks every byte.
#[test]
fn reproduces_the_web_generator_byte_for_byte() {
    let v = vectors();
    let vault_id = id(&v, "vault_id");
    let member_id = id(&v, "member_id");
    let mut rng = WebGeneratorRng::new("murmurvault.team-crypto-vectors");

    let member_key = draw_key(&mut rng);
    let identity_seed = draw_key(&mut rng);
    let top_seed = draw_key(&mut rng);
    let vault_key = draw_key(&mut rng);
    let vault_top_key = draw_key(&mut rng);
    let rotated_vault_key = draw_key(&mut rng);
    let salt = draw(&mut rng, 16);
    let prf_salt = draw(&mut rng, 32);
    let prf_output = draw(&mut rng, 32);

    let kek = derive_kek(
        s(&v["membership"]["passphrase"]).as_bytes(),
        &salt,
        &KdfParams::moderate(),
    )
    .unwrap();
    let identity = derive_identity(&identity_seed);
    let top_pair = top_key_pair_from_seed(&top_seed);
    let box_pk = encoding::to_b64(identity.box_keys.public_key());
    let sign_pk = encoding::to_b64(&identity.sign_public_key());
    let top_pk = encoding::to_b64(top_pair.public_key());

    let soft_uid = encoding::to_b64(&draw(&mut rng, 16));
    let soft_dek = draw_key(&mut rng);
    let top_uid = encoding::to_b64(&draw(&mut rng, 16));
    let top_dek = draw_key(&mut rng);
    let top_value_key = draw_key(&mut rng);

    let soft = secret(&v, "soft_api_key");
    let top = secret(&v, "top_login");
    let seal_record = |rng: &mut WebGeneratorRng, k: &murmurvault_core::Key32, record: &Value, aad: Vec<u8>| {
        aead::encrypt(rng, k, js_stringify(record).as_bytes(), Some(&aad))
    };

    let secrets = json!([
        {
            "id": "soft_api_key",
            "uid": soft_uid,
            "tier": "soft",
            "key_version": KEY_VERSION,
            // The desktop's own write helpers, so they are held to the web's bytes too.
            "payload": team::seal_soft(&mut rng, &soft_dek, vault_id, &soft_uid, js_stringify(&soft["expected"]).as_bytes()),
            "key_wrapped": team::wrap_data_key(&mut rng, &vault_key, &soft_dek, vault_id, &soft_uid, KEY_VERSION),
            "top_key_wrapped": null,
            "key_sealed": team::seal_key(&mut rng, &soft_dek, &context::secret(vault_id, &soft_uid), &box_pk).unwrap(),
            "top_key_sealed": null,
            "expected": soft["expected"],
        },
        {
            "id": "top_login",
            "uid": top_uid,
            "tier": "top",
            "key_version": KEY_VERSION,
            "payload": {
                "meta": team::seal_top_meta(&mut rng, &top_dek, vault_id, &top_uid, js_stringify(&top["expected"]).as_bytes()),
                "value": seal_record(&mut rng, &top_value_key, &top["expected_value"], aad::top_value(vault_id, &top_uid)),
            },
            "key_wrapped": aead::wrap(&mut rng, &vault_key, top_dek.expose(), Some(&aad::key(vault_id, &top_uid, KEY_VERSION))),
            "top_key_wrapped": aead::wrap(&mut rng, &vault_top_key, top_value_key.expose(), Some(&aad::top_key(vault_id, &top_uid, KEY_VERSION))),
            "key_sealed": team::seal_key(&mut rng, &top_dek, &context::secret(vault_id, &top_uid), &box_pk).unwrap(),
            "top_key_sealed": team::seal_key(&mut rng, &top_value_key, &context::secret_top(vault_id, &top_uid), &top_pk).unwrap(),
            "expected": top["expected"],
            "expected_value": top["expected_value"],
        }
    ]);
    assert_eq!(secrets, v["secrets"]);

    let keys = json!({
        "member_key_hex": hex_of(&member_key),
        "identity_seed_hex": hex_of(&identity_seed),
        "top_seed_hex": hex_of(&top_seed),
        "vault_key_hex": hex_of(&vault_key),
        "vault_top_key_hex": hex_of(&vault_top_key),
        "rotated_vault_key_hex": hex_of(&rotated_vault_key),
        "soft_data_key_hex": hex_of(&soft_dek),
        "top_data_key_hex": hex_of(&top_dek),
        "top_value_key_hex": hex_of(&top_value_key),
    });
    assert_eq!(keys, v["keys"]);

    let membership = json!({
        "passphrase": v["membership"]["passphrase"],
        "kdf_salt": encoding::to_b64(&salt),
        "kdf_params": KdfParams::moderate(),
        "mk_wrapped_by_passphrase": aead::wrap(&mut rng, &kek, member_key.expose(), None),
        "verifier": aead::wrap(&mut rng, &member_key, VERIFIER_PLAINTEXT.as_bytes(), None),
        "identity_seed_wrapped": aead::wrap(&mut rng, &member_key, identity_seed.expose(), Some(&aad::identity())),
        "box_public_key": box_pk,
        "sign_public_key": sign_pk,
        "fingerprint": key_fingerprint(&sign_pk, &box_pk).unwrap(),
        "prf_output_hex": hex::encode(&prf_output),
        "prf_salt": encoding::to_b64(&prf_salt),
        "mk_wrapped_by_passkey": aead::wrap(&mut rng, &derive_kek_from_prf(&prf_output, PrfPurpose::MasterKey).unwrap(), member_key.expose(), None),
        "tk_wrapped_by_passkey": aead::wrap(&mut rng, &derive_kek_from_prf(&prf_output, PrfPurpose::TopKey).unwrap(), top_seed.expose(), None),
        "top_public_key": top_pk,
        "top_public_key_signature": identity.sign_top_public_key(vault_id, member_id, top_pair.public_key()),
        "vault_key_sealed": team::seal_key(&mut rng, &vault_key, &context::vault(vault_id, KEY_VERSION), &box_pk).unwrap(),
        "vault_top_key_sealed": team::seal_key(&mut rng, &vault_top_key, &context::vault_top(vault_id, KEY_VERSION), &top_pk).unwrap(),
    });
    assert_eq!(membership, v["membership"]);

    let rekey = json!({
        "key_version": 2,
        "vault_key_sealed": team::seal_key(&mut rng, &rotated_vault_key, &context::vault(vault_id, 2), &box_pk).unwrap(),
        "uid": soft_uid,
        "key_wrapped": aead::wrap(&mut rng, &rotated_vault_key, soft_dek.expose(), Some(&aad::key(vault_id, &soft_uid, 2))),
    });
    assert_eq!(rekey, v["rekey"]);
}

#[test]
fn access_path_precedence_and_version_fallback_match_the_web() {
    let v = vectors();
    let entire = context_for(&v, true);
    let soft = secret(&v, "soft_api_key");
    let top = secret(&v, "top_login");
    let uid = s(&soft["uid"]);
    let expected = s(&v["keys"]["soft_data_key_hex"]);

    // Both present: the member's own sealed copy wins, even over a broken wrap.
    let k = secret_key_for(
        &entire,
        EntryKeys {
            uid,
            key_version: Some(1),
            key_wrapped: Some("AAAA"),
            key_sealed: opt(&soft["key_sealed"]),
        },
    )
    .unwrap();
    assert_eq!(hex_of(&k), expected);

    // A non-empty but wrong sealed copy is a hard failure, not a fallback.
    let err = secret_key_for(
        &entire,
        EntryKeys {
            uid,
            key_version: Some(1),
            key_wrapped: opt(&soft["key_wrapped"]),
            key_sealed: opt(&top["key_sealed"]),
        },
    )
    .unwrap_err();
    assert_eq!(err, CryptoError::SealContext);

    // An empty sealed copy is "absent" (JS truthiness): fall back to the wrap.
    let k = secret_key_for(
        &entire,
        EntryKeys {
            uid,
            key_version: Some(1),
            key_wrapped: opt(&soft["key_wrapped"]),
            key_sealed: Some(""),
        },
    )
    .unwrap();
    assert_eq!(hex_of(&k), expected);

    // key_version absent: falls back to the vault's current version (1).
    let k = secret_key_for(
        &entire,
        EntryKeys {
            uid,
            key_version: None,
            key_wrapped: opt(&soft["key_wrapped"]),
            key_sealed: None,
        },
    )
    .unwrap();
    assert_eq!(hex_of(&k), expected);
    // A wrong explicit version is not silently corrected.
    assert!(secret_key_for(
        &entire,
        EntryKeys {
            uid,
            key_version: Some(2),
            key_wrapped: opt(&soft["key_wrapped"]),
            key_sealed: None
        }
    )
    .is_err());

    // Top value: empty wrapper string falls through to the grant.
    let value = cipher(&top["payload"]["value"]);
    let fields = team::open_top_value(
        &key(&v["keys"]["top_seed_hex"]),
        id(&v, "vault_id"),
        KEY_VERSION,
        Some(""),
        s(&top["uid"]),
        TopRelease {
            value: &value,
            top_key_wrapped: Some(""),
            top_key_sealed: opt(&top["top_key_sealed"]),
            key_version: None,
        },
    )
    .unwrap();
    assert_eq!(fields.get("password").unwrap().expose(), "top-ŚEKRET-team");

    // Empty vault_key_sealed for an entire member: no vault key, like the web.
    let m = &v["membership"];
    let ctx = open_team_keys(
        &key(&v["keys"]["member_key_hex"]),
        id(&v, "vault_id"),
        KEY_VERSION,
        MemberScope::Vault,
        s(&m["identity_seed_wrapped"]),
        Some(""),
    )
    .unwrap();
    assert!(ctx.vault_key.is_none());
}
