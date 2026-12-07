//! macOS native-key probes (M0, plan Q6 + Q14), on top of the production
//! ceremonies in `crate::native_auth::macos`. Results carry SHA-256
//! prefixes only, never key material.
//!
//! * Passkey PRF: compared with the browser snippet in
//!   docs/m0-windows-checklist.md §6a (same fingerprint function).
//! * Secure Enclave: ECDH with a fixed peer public key gives a
//!   deterministic secret, which `murmurvault_core::quick_unlock` turns
//!   into a wrap key; the fingerprints must match across restarts.

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use murmurvault_core::kdf::{derive_kek_from_prf, PrfPurpose};
use murmurvault_core::quick_unlock::{self, Source};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Runtime, WebviewWindow};

use crate::native_auth::macos as native;

const TEAM_ID: &str = "M7HMFQSD57";

fn fingerprint(bytes: &[u8]) -> String {
    Sha256::digest(bytes)[..8].iter().map(|b| format!("{b:02x}")).collect()
}

/// Runs one platform-passkey assertion with PRF `eval.first = prf_salt`.
pub fn passkey_prf_probe<R: Runtime>(
    window: &WebviewWindow<R>,
    rp_id: &str,
    prf_salt_b64: &str,
    credential_ids: &[String],
) -> Value {
    let Ok(salt) = URL_SAFE_NO_PAD.decode(prf_salt_b64.trim()) else {
        return json!({ "ok": false, "error": "E_SALT_ENCODING" });
    };
    let Ok(ids) = credential_ids
        .iter()
        .map(|c| URL_SAFE_NO_PAD.decode(c.trim()))
        .collect::<Result<Vec<_>, _>>()
    else {
        return json!({ "ok": false, "error": "E_CREDENTIAL_ID_ENCODING" });
    };
    let result = match native::passkey_assert(window, rp_id, &salt, &ids) {
        Ok(a) => json!({
            "ok": true,
            "credential_id": URL_SAFE_NO_PAD.encode(&a.credential_id),
            "prf_returned": true,
            "prf_len": a.prf.len(),
            // Same function as the browser snippet: SHA-256 prefix of the PRF output.
            "prf_fingerprint": fingerprint(&a.prf),
            "mk_kek_fingerprint": derive_kek_from_prf(&a.prf, PrfPurpose::MasterKey)
                .ok()
                .map(|k| fingerprint(k.expose())),
        }),
        Err(e) => json!({ "ok": false, "error": format!("{e:?}") }),
    };
    json!({
        "ok": result["ok"].as_bool().unwrap_or(false),
        "rp_id": rp_id,
        "allowed_credentials": ids.len(),
        "prf_salt_fingerprint": fingerprint(&salt),
        "result": result,
        "expect": "result.prf_fingerprint == browser snippet prf_fingerprint for the same credential + salt",
    })
}

/// Fixed peer public key (uncompressed X9.63 P-256) for the probe's ECDH. Its
/// private half was discarded. Real quick unlock makes a fresh peer key per
/// vault and stores it with the wrapped key.
const PROBE_PEER_PUBLIC_KEY: &str = "042eaf1c89b61c734f2ee676cda032666f44f00548a9441b1b3488cc5cda01ac3cf47adab4b03e9e964eb52aa0d9e667528e09ebb012554f7173151370865d6049";

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok())
        .collect()
}

fn access_group<R: Runtime>(app: &AppHandle<R>) -> String {
    format!("{TEAM_ID}.{}", app.config().identifier)
}

/// The M0 probe's tag (kept, so its key from earlier runs is found).
fn probe_tag(name: &str) -> String {
    format!("com.murmurvault.quick-unlock.{name}")
}

/// Creates the probe key if missing, runs ECDH (Touch ID) and derives the
/// quick-unlock key. Same key + same peer must give the same fingerprints
/// after an app restart.
pub fn secure_enclave_probe<R: Runtime>(app: &AppHandle<R>, key_name: &str) -> Value {
    let group = access_group(app);
    let tag = probe_tag(key_name);
    let run = || -> Result<Value, String> {
        let err = |e| format!("{e:?}");
        let (key, created) = match native::find_key(&group, &tag, None).map_err(err)? {
            Some(k) => (k, false),
            None => (native::create_key(&group, &tag, None).map_err(err)?, true),
        };
        let public = native::public_key_bytes(&key).map_err(err)?;
        let peer = native::peer_key(&unhex(PROBE_PEER_PUBLIC_KEY)).map_err(err)?;
        let started = std::time::Instant::now();
        let secret = native::ecdh(&key, &peer).map_err(err)?;
        let ecdh_ms = started.elapsed().as_millis();
        let wrap = quick_unlock::derive_key(&secret, Source::MacSecureEnclaveEcdh, "m0", key_name)
            .map_err(|e| e.code().to_string())?;
        let (token_id, access_control) = native::key_attributes(&key);
        Ok(json!({
            "access_group": group,
            "key_name": key_name,
            "created_now": created,
            "se_public_key_fingerprint": fingerprint(&public),
            "key_attributes": { "token_id": token_id, "access_control": access_control },
            "ecdh_secret_len": secret.len(),
            // Includes the Touch ID prompt: a human touch takes >= ~500 ms.
            "ecdh_ms": ecdh_ms,
            "ecdh_secret_fingerprint": fingerprint(&secret),
            "quick_unlock_key_fingerprint": fingerprint(wrap.expose()),
        }))
    };
    match run() {
        Ok(v) => json!({ "ok": true, "result": v }),
        Err(e) => json!({ "ok": false, "error": e, "access_group": group }),
    }
}

pub fn secure_enclave_delete<R: Runtime>(app: &AppHandle<R>, key_name: &str) -> Value {
    json!({ "ok": native::delete_key(&access_group(app), &probe_tag(key_name)) })
}
