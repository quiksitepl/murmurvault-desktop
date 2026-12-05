//! Windows probes for M0 (run by the person on a real PC; see
//! docs/m0-windows-checklist.md):
//!
//! * webauthn.dll assertion with PRF (hmac-secret) salts, both the PRF form
//!   (Windows hashes the input) and the raw hmac-secret form;
//! * Windows Hello `KeyCredentialManager` signature determinism (the
//!   KeePassWinHello quick-unlock technique, plan Q14);
//! * clipboard exclusion formats (history, cloud, monitors; plan Q16);
//! * `WDA_EXCLUDEFROMCAPTURE` (plan Q18).
//!
//! Results carry fingerprints (SHA-256 prefixes), never raw secrets.

use std::time::Duration;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use murmurvault_core::record::SecretString;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tauri::{Runtime, WebviewWindow};
use windows::core::HSTRING;
use windows::Security::Credentials::{KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::Foundation::{GlobalFree, HANDLE, HGLOBAL, HWND};
use windows::Win32::Networking::WindowsWebServices::{
    WebAuthNAuthenticatorGetAssertion, WebAuthNFreeAssertion, WebAuthNGetApiVersionNumber, WebAuthNGetErrorName,
    WebAuthNIsUserVerifyingPlatformAuthenticatorAvailable, WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
    WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS, WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG, WEBAUTHN_CLIENT_DATA,
    WEBAUTHN_CLIENT_DATA_CURRENT_VERSION, WEBAUTHN_CREDENTIAL, WEBAUTHN_CREDENTIALS,
    WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_HASH_ALGORITHM_SHA_256, WEBAUTHN_HMAC_SECRET_SALT,
    WEBAUTHN_HMAC_SECRET_SALT_VALUES, WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
};
use windows::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, GetClipboardOwner, GetClipboardSequenceNumber, OpenClipboard,
    RegisterClipboardFormatW, SetClipboardData,
};
use windows::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
use windows::Win32::UI::WindowsAndMessaging::{SetWindowDisplayAffinity, WDA_EXCLUDEFROMCAPTURE, WDA_NONE};
use zeroize::Zeroize;

const CF_UNICODETEXT: u32 = 13;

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

// --- sensitive clipboard -----------------------------------------------------

fn global_bytes(bytes: &[u8]) -> Result<HGLOBAL, String> {
    // SAFETY: allocate, copy, unlock; ownership passes to the clipboard on success.
    unsafe {
        let handle = GlobalAlloc(GMEM_MOVEABLE, bytes.len().max(1)).map_err(|_| "E_ALLOC")?;
        let ptr = GlobalLock(handle) as *mut u8;
        if ptr.is_null() {
            let _ = GlobalFree(Some(handle));
            return Err("E_ALLOC".into());
        }
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), ptr, bytes.len());
        let _ = GlobalUnlock(handle);
        Ok(handle)
    }
}

fn set_format(format: u32, bytes: &[u8]) -> Result<(), String> {
    let handle = global_bytes(bytes)?;
    // SAFETY: clipboard is open; on success the system owns the memory.
    match unsafe { SetClipboardData(format, Some(HANDLE(handle.0))) } {
        Ok(_) => Ok(()),
        Err(e) => {
            // SAFETY: we still own it after a failed SetClipboardData.
            let _ = unsafe { GlobalFree(Some(handle)) };
            Err(format!("E_SET_CLIPBOARD {e}"))
        }
    }
}

fn register(name: &str) -> u32 {
    // SAFETY: valid wide string.
    unsafe { RegisterClipboardFormatW(&HSTRING::from(name)) }
}

/// Empties the clipboard if it still holds our write (same sequence number).
/// Opening first makes the compare and the empty atomic against other
/// writers, who cannot write while we hold it open.
///
/// `owner`: our window, when the copy had one. Checked together with the
/// sequence number, so a copy by another app is never wiped.
fn clear_if_unchanged(sequence: u32, owner: Option<isize>) -> bool {
    // SAFETY: plain clipboard calls; closed on every path that opened it.
    unsafe {
        if OpenClipboard(None).is_err() {
            return false;
        }
        let still_ours = GetClipboardSequenceNumber() == sequence
            && owner.is_none_or(|o| GetClipboardOwner().is_ok_and(|h| h.0 as isize == o));
        let cleared = still_ours && EmptyClipboard().is_ok();
        let _ = CloseClipboard();
        cleared
    }
}

pub fn copy_sensitive<R: Runtime>(
    window: Option<&WebviewWindow<R>>,
    text: SecretString,
    clear_after_secs: u64,
) -> Result<Value, String> {
    let hwnd = window.map(hwnd_of).transpose()?;
    let mut wide: Vec<u16> = text.expose().encode_utf16().chain(std::iter::once(0)).collect();
    // SAFETY: plain Win32 clipboard sequence, closed on every path below.
    unsafe { OpenClipboard(hwnd) }.map_err(|e| format!("E_OPEN_CLIPBOARD {e}"))?;
    let outcome = (|| {
        // SAFETY: clipboard is open.
        unsafe { EmptyClipboard() }.map_err(|e| format!("E_EMPTY {e}"))?;
        // Markers first: a monitor that reacts to the first format must
        // already see the exclusions. Any data marks the content as excluded
        // from clipboard monitors; DWORD 0 = not in Win+V history / not
        // synced to the cloud clipboard.
        set_format(register("ExcludeClipboardContentFromMonitorProcessing"), &[0])?;
        set_format(register("CanIncludeInClipboardHistory"), &0u32.to_le_bytes())?;
        set_format(register("CanUploadToCloudClipboard"), &0u32.to_le_bytes())?;
        // SAFETY: wide is a valid u16 buffer; viewed as bytes for the copy.
        let bytes = unsafe { std::slice::from_raw_parts(wide.as_ptr() as *const u8, wide.len() * 2) };
        set_format(CF_UNICODETEXT, bytes)
    })();
    if outcome.is_err() {
        // Never leave text without its markers (or markers half-written).
        // SAFETY: clipboard is still open.
        let _ = unsafe { EmptyClipboard() };
    }
    // SAFETY: we opened it.
    let _ = unsafe { CloseClipboard() };
    wide.zeroize();
    drop(text);
    outcome?;
    // Read after the close, not inside the session: CloseClipboard adds the
    // synthesized formats (CF_TEXT, CF_OEMTEXT, CF_LOCALE) and each one bumps
    // the number (+3 on Win11 26300), so a number read while open never
    // matches later and the clear never ran. The owner check in
    // clear_if_unchanged covers a copy by another app between close and read.
    // SAFETY: plain query.
    let sequence = unsafe { GetClipboardSequenceNumber() };
    let owner = hwnd.map(|h| h.0 as isize);
    if clear_after_secs > 0 {
        let spawned = std::thread::Builder::new()
            .name("clipboard-clear".into())
            .spawn(move || {
                std::thread::sleep(Duration::from_secs(clear_after_secs));
                // Only clear if nobody copied anything since (plan Q16).
                clear_if_unchanged(sequence, owner);
            });
        if spawned.is_err() {
            clear_if_unchanged(sequence, owner);
            return Err("E_SPAWN".into());
        }
    }
    Ok(json!({
        "formats": ["ExcludeClipboardContentFromMonitorProcessing", "CanIncludeInClipboardHistory=0", "CanUploadToCloudClipboard=0", "CF_UNICODETEXT"],
        "sequence": sequence,
        "clear_after_secs": clear_after_secs,
    }))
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

/// The WebAuthn PRF extension hashes each input before it reaches the
/// authenticator: SHA-256("WebAuthn PRF" ∥ 0x00 ∥ input).
fn prf_input_to_hmac_salt(input: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"WebAuthn PRF");
    h.update([0u8]);
    h.update(input);
    h.finalize().into()
}

#[derive(Clone, Copy)]
enum SaltMode {
    /// Give Windows the PRF input; it applies the PRF hashing itself.
    Prf,
    /// Hash ourselves and pass the raw hmac-secret salt with
    /// WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG.
    RawHmacSecret,
}

fn assert_once(hwnd: HWND, rp_id: &str, salt: &[u8], cred_ids: &[Vec<u8>], mode: SaltMode) -> Value {
    let mut challenge = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut challenge);
    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{}","crossOrigin":false}}"#,
        URL_SAFE_NO_PAD.encode(challenge),
        rp_id
    );
    let mut client_data_bytes = client_data.into_bytes();
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: client_data_bytes.len() as u32,
        pbClientDataJSON: client_data_bytes.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };

    let mut ids: Vec<Vec<u8>> = cred_ids.to_vec();
    let mut creds: Vec<WEBAUTHN_CREDENTIAL> = ids
        .iter_mut()
        .map(|id| WEBAUTHN_CREDENTIAL {
            dwVersion: 1,
            cbId: id.len() as u32,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        })
        .collect();

    let mut first: Vec<u8> = match mode {
        SaltMode::Prf => salt.to_vec(),
        SaltMode::RawHmacSecret => prf_input_to_hmac_salt(salt).to_vec(),
    };
    let mut global = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: first.len() as u32,
        pbFirst: first.as_mut_ptr(),
        cbSecond: 0,
        pbSecond: std::ptr::null_mut(),
    };
    let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: &mut global,
        cCredWithHmacSecretSaltList: 0,
        pCredWithHmacSecretSaltList: std::ptr::null_mut(),
    };

    let mut attempts = Vec::new();
    // Newer struct versions first; older webauthn.dll rejects unknown versions.
    for version in [7u32, 6] {
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: version,
            dwTimeoutMilliseconds: 60_000,
            CredentialList: WEBAUTHN_CREDENTIALS {
                cCredentials: creds.len() as u32,
                pCredentials: if creds.is_empty() {
                    std::ptr::null_mut()
                } else {
                    creds.as_mut_ptr()
                },
            },
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwFlags: match mode {
                SaltMode::Prf => 0,
                SaltMode::RawHmacSecret => WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG,
            },
            pHmacSecretSaltValues: &mut salts,
            ..Default::default()
        };
        // SAFETY: every pointer above outlives the call; the result is freed below.
        let result = unsafe { WebAuthNAuthenticatorGetAssertion(hwnd, &HSTRING::from(rp_id), &client, Some(&options)) };
        match result {
            Ok(assertion) if !assertion.is_null() => {
                // SAFETY: non-null assertion from webauthn.dll, freed right after reading.
                let out = unsafe {
                    let a = &*assertion;
                    let cred_id = std::slice::from_raw_parts(a.Credential.pbId, a.Credential.cbId as usize);
                    let prf = if a.dwVersion >= 3 && !a.pHmacSecret.is_null() && (*a.pHmacSecret).cbFirst > 0 {
                        let s = &*a.pHmacSecret;
                        Some(std::slice::from_raw_parts(s.pbFirst, s.cbFirst as usize).to_vec())
                    } else {
                        None
                    };
                    let v = json!({
                        "options_version": version,
                        "assertion_version": a.dwVersion,
                        "credential_id": URL_SAFE_NO_PAD.encode(cred_id),
                        "used_transport": if a.dwVersion >= 4 { Some(a.dwUsedTransport) } else { None },
                        "prf_returned": prf.is_some(),
                        "prf_len": prf.as_ref().map(Vec::len),
                        // SHA-256 prefix of the 32-byte PRF output: compare with the browser snippet.
                        "prf_fingerprint": prf.as_ref().map(|p| fingerprint(p)),
                        // What the vault would use: libsodium crypto_kdf subkey 1 of the PRF output.
                        "mk_kek_fingerprint": prf.as_ref().and_then(|p| {
                            murmurvault_core::kdf::derive_kek_from_prf(p, murmurvault_core::kdf::PrfPurpose::MasterKey)
                                .ok()
                                .map(|k| fingerprint(k.expose()))
                        }),
                    });
                    WebAuthNFreeAssertion(assertion);
                    if let Some(mut p) = prf {
                        p.zeroize();
                    }
                    v
                };
                return json!({ "ok": true, "result": out, "rejected_versions": attempts });
            }
            Ok(_) => return json!({ "ok": false, "error": "E_NULL_ASSERTION" }),
            Err(e) => {
                // SAFETY: returns a static string for any HRESULT.
                let name = unsafe { WebAuthNGetErrorName(e.code()) };
                let name = if name.is_null() {
                    String::new()
                } else {
                    unsafe { name.to_string() }.unwrap_or_default()
                };
                attempts.push(
                    json!({ "options_version": version, "hresult": format!("{:#010x}", e.code().0), "name": name }),
                );
                // Only retry the older struct when the DLL rejected the arguments.
                if name != "InvalidParameter" && e.code().0 != 0x8007_0057_u32 as i32 {
                    break;
                }
            }
        }
    }
    first.zeroize();
    json!({ "ok": false, "error": "E_ASSERTION", "attempts": attempts })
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
