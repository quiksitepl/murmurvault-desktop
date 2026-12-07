//! Windows probes for M0 (run by the person on a real PC; see
//! docs/m0-windows-checklist.md):
//!
//! * webauthn.dll assertion with PRF (hmac-secret) salts, both the PRF form
//!   (Windows hashes the input) and the raw hmac-secret form;
//! * Windows Hello `KeyCredentialManager` signature determinism (the
//!   KeePassWinHello quick-unlock technique, plan Q14);
//! * `WDA_EXCLUDEFROMCAPTURE` (plan Q18).
//!
//! Results carry fingerprints (SHA-256 prefixes), never raw secrets. The
//! assertion goes through the production path (`crate::native_auth`).

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::{Runtime, WebviewWindow};
use windows::core::HSTRING;
use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::Foundation::HWND;
use windows::Win32::Networking::WindowsWebServices::{
    WebAuthNGetApiVersionNumber, WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable,
};
use windows::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE};

fn fingerprint(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn hwnd_of<R: Runtime>(window: &WebviewWindow<R>) -> Result<HWND, String> {
    let raw = window.hwnd().map_err(|_| "E_WINDOW")?;
    Ok(HWND(raw.0))
}

// --- capture exclusion -------------------------------------------------------

pub fn set_capture_exclusion<R: Runtime>(window: &WebviewWindow<R>, enabled: bool) -> Result<Value, String> {
    let hwnd = hwnd_of(window)?;
    let affinity = if enabled { WDA_EXCLUDEFROMCAPTURE } else { WDA_NONE };
    // SAFETY: hwnd is our live top-level window.
    unsafe { SetWindowDisplayAffinity(hwnd, affinity) }.map_err(|e| format!("E_AFFINITY {e}"))?;
    Ok(json!({ "affinity": if enabled { "WDA_EXCLUDEFROMCAPTURE" } else { "WDA_NONE" } }))
}

// --- webauthn.dll PRF ---------------------------------------------------------

pub fn webauthn_info() -> Value {
    // SAFETY: plain queries into webauthn.dll.
    let api = unsafe { WebAuthNGetApiVersionNumber() };
    let uvpa = unsafe { WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable() }.map(|b| b.as_bool());
    json!({
        "ok": true,
        "api_version": api,
        "platform_authenticator_available": uvpa.as_ref().ok(),
        "platform_authenticator_error": uvpa.err().map(|e| e.to_string()),
        "os_build": os_build(),
    })
}

fn os_build() -> Option<String> {
    std::process::Command::new("cmd")
        .args(["/C", "ver"])
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
}

use crate::native_auth::windows::{get_assertion, SaltMode};

/// One assertion through the production path (hardened reading), with the
/// salt passed as `mode` says.
fn assert_once(hwnd: HWND, rp_id: &str, salt: &[u8], cred_ids: &[Vec<u8>], mode: SaltMode) -> Value {
    let attempts = |refused: &[crate::native_auth::windows::Refused]| {
        refused
            .iter()
            .map(|r| json!({ "options_version": r.options_version, "hresult": format!("{:#010x}", r.hresult.0), "name": r.name }))
            .collect::<Vec<_>>()
    };
    match get_assertion(hwnd, rp_id, salt, cred_ids, mode) {
        Ok((assertion, version)) => match assertion.read() {
            Ok(read) => {
                let prf = read.prf.as_ref();
                json!({ "ok": true, "result": {
                    "options_version": version,
                    "assertion_version": read.version,
                    "credential_id": URL_SAFE_NO_PAD.encode(&read.credential_id),
                    "prf_returned": prf.is_some(),
                    "prf_len": prf.map(|p| p.len()),
                    // SHA-256 prefix of the 32-byte PRF output: compare with the browser snippet.
                    "prf_fingerprint": prf.map(|p| fingerprint(p)),
                    // What the vault would use: libsodium crypto_kdf subkey 1 of the PRF output.
                    "mk_kek_fingerprint": prf.and_then(|p| {
                        murmurvault_core::kdf::derive_kek_from_prf(p, murmurvault_core::kdf::PrfPurpose::MasterKey)
                            .ok()
                            .map(|k| fingerprint(k.expose()))
                    }),
                }})
            }
            Err(e) => json!({ "ok": false, "error": format!("{e:?}") }),
        },
        Err(refused) => json!({ "ok": false, "error": "E_ASSERTION", "attempts": attempts(&refused) }),
    }
}

pub fn webauthn_prf_probe<R: Runtime>(
    window: &WebviewWindow<R>,
    rp_id: &str,
    prf_salt_b64: &str,
    credential_ids: &[String],
) -> Value {
    let hwnd = match hwnd_of(window) {
        Ok(h) => h,
        Err(e) => return json!({ "ok": false, "error": e }),
    };
    let Ok(salt) = URL_SAFE_NO_PAD.decode(prf_salt_b64.trim()) else {
        return json!({ "ok": false, "error": "E_SALT_ENCODING" });
    };
    let ids: Result<Vec<Vec<u8>>, _> = credential_ids
        .iter()
        .filter(|s| !s.trim().is_empty())
        .map(|s| URL_SAFE_NO_PAD.decode(s.trim()))
        .collect();
    let Ok(ids) = ids else {
        return json!({ "ok": false, "error": "E_CREDENTIAL_ID_ENCODING" });
    };
    let prf_mode = assert_once(hwnd, rp_id, &salt, &ids, SaltMode::Prf);
    let raw_mode = assert_once(hwnd, rp_id, &salt, &ids, SaltMode::RawHmacSecret);
    json!({
        "ok": true,
        "info": webauthn_info(),
        "rp_id": rp_id,
        "prf_salt_fingerprint": fingerprint(&salt),
        "prf_mode": prf_mode,
        "raw_hmac_secret_mode": raw_mode,
        "expect": "prf_mode.prf_fingerprint == browser snippet fingerprint; raw mode should match too if Windows applies the PRF hash only in PRF mode",
    })
}

// --- Windows Hello signature determinism ---------------------------------------

pub fn hello_sign_probe(key_name: &str, challenge: &str) -> Value {
    match hello_sign(key_name, challenge) {
        Ok(v) => json!({ "ok": true, "result": v }),
        Err(e) => json!({ "ok": false, "error": e }),
    }
}

fn hello_sign(key_name: &str, challenge: &str) -> Result<Value, String> {
    let w = |e: windows::core::Error| format!("{:#010x} {}", e.code().0, e.message());
    let supported = KeyCredentialManager::IsSupportedAsync().map_err(w)?.join().map_err(w)?;
    if !supported {
        return Err("E_HELLO_UNSUPPORTED".into());
    }
    let name = HSTRING::from(key_name);
    let mut created = false;
    let mut retrieval = KeyCredentialManager::OpenAsync(&name).map_err(w)?.join().map_err(w)?;
    if retrieval.Status().map_err(w)? == KeyCredentialStatus::NotFound {
        retrieval = KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::FailIfExists)
            .map_err(w)?
            .join()
            .map_err(w)?;
        created = true;
    }
    let status = retrieval.Status().map_err(w)?;
    if status != KeyCredentialStatus::Success {
        return Err(format!("E_HELLO_STATUS {}", status.0));
    }
    let credential = retrieval.Credential().map_err(w)?;
    let public_key = credential.RetrievePublicKeyWithDefaultBlobType().map_err(w)?;
    let mut pk_bytes = windows::core::Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&public_key, &mut pk_bytes).map_err(w)?;

    let data = CryptographicBuffer::CreateFromByteArray(challenge.as_bytes()).map_err(w)?;
    let signed = credential.RequestSignAsync(&data).map_err(w)?.join().map_err(w)?;
    let sign_status = signed.Status().map_err(w)?;
    if sign_status != KeyCredentialStatus::Success {
        return Err(format!("E_HELLO_SIGN_STATUS {}", sign_status.0));
    }
    let signature = signed.Result().map_err(w)?;
    let mut sig = windows::core::Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&signature, &mut sig).map_err(w)?;
    Ok(json!({
        "key_name": key_name,
        "created_now": created,
        "public_key_fingerprint": fingerprint(&pk_bytes),
        "signature_len": sig.len(),
        // Same key + same challenge must give the same value across app
        // restarts and reboots for signature → HKDF quick unlock to work.
        "signature_fingerprint": fingerprint(&sig),
    }))
}
