//! Windows: passkey PRF through webauthn.dll and the Windows Hello
//! quick-unlock secret.
//!
//! The assertion is read defensively (M0 review, "Deferred to M1"): only
//! the fields its `dwVersion` covers, through raw field pointers (never a
//! reference to the whole struct, which may be shorter than this build's
//! definition), with every buffer pointer and length checked, and freed by
//! an RAII guard on every path. The PRF output is copied into a zeroizing
//! buffer and the DLL's copy zeroed before it is freed.
//!
//! Quick unlock signs a random per-vault challenge with a Hello
//! `KeyCredentialManager` key (RSA PKCS#1 v1.5: deterministic, so the same
//! key and challenge give the same signature: the KeePassWinHello
//! technique, plan Q14). Not yet confirmed on a real PC (M0 §7).

use std::ptr::addr_of;

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use rand_core::RngCore;
use tauri::{Runtime, WebviewWindow};
use windows::core::{HRESULT, HSTRING};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::Foundation::HWND;
use windows::Win32::Networking::WindowsWebServices::{
    WebAuthNAuthenticatorGetAssertion, WebAuthNFreeAssertion, WebAuthNGetErrorName, WEBAUTHN_ASSERTION,
    WEBAUTHN_ASSERTION_VERSION_3, WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY, WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS,
    WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG, WEBAUTHN_CLIENT_DATA, WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
    WEBAUTHN_CREDENTIAL, WEBAUTHN_CREDENTIALS, WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY, WEBAUTHN_HASH_ALGORITHM_SHA_256,
    WEBAUTHN_HMAC_SECRET_SALT, WEBAUTHN_HMAC_SECRET_SALT_VALUES, WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
};
use zeroize::{Zeroize, Zeroizing};

use super::{AuthError, Enrolled, PrfAssertion, PRF_LEN};

/// Longest credential id WebAuthn allows.
const MAX_CREDENTIAL_ID: u32 = 1023;
/// Largest hmac-secret output a buffer may claim (two 32-byte outputs at
/// most; anything larger is malformed and not read).
const MAX_HMAC_OUTPUT: u32 = 64;
/// How long a passkey prompt may stay open.
const PASSKEY_TIMEOUT_MS: u32 = 5 * 60 * 1000;

/// An assertion webauthn.dll allocated, freed on drop.
pub struct Assertion(*mut WEBAUTHN_ASSERTION);

impl Drop for Assertion {
    fn drop(&mut self) {
        let a = self.0;
        // SAFETY: a non-null assertion from WebAuthNAuthenticatorGetAssertion,
        // freed exactly once. Its hmac-secret buffers (the PRF output) are
        // zeroed first, whether or not it was read: read by `dwVersion` the
        // same way as `read`, each buffer bounded.
        unsafe {
            if addr_of!((*a).dwVersion).read() >= WEBAUTHN_ASSERTION_VERSION_3 {
                let secret = addr_of!((*a).pHmacSecret).read();
                if !secret.is_null() {
                    let salt = secret.read();
                    for (p, len) in [(salt.pbFirst, salt.cbFirst), (salt.pbSecond, salt.cbSecond)] {
                        if buffer(p, len, MAX_HMAC_OUTPUT).is_some() {
                            std::slice::from_raw_parts_mut(p, len as usize).zeroize();
                        }
                    }
                }
            }
            WebAuthNFreeAssertion(a);
        }
    }
}

/// What was read from an assertion, within its version.
pub struct Read {
    /// Reported by the probe only.
    #[cfg_attr(not(feature = "probe"), allow(dead_code))]
    pub version: u32,
    pub credential_id: Vec<u8>,
    /// `hmac-secret` / PRF `first`, when the assertion has one of the
    /// right length.
    pub prf: Option<Zeroizing<Vec<u8>>>,
}

/// A buffer the DLL returned, checked: non-null and `1..=max` bytes.
///
/// # Safety
/// `ptr` must be valid for `len` bytes when non-null.
unsafe fn buffer<'a>(ptr: *const u8, len: u32, max: u32) -> Option<&'a [u8]> {
    if ptr.is_null() || len == 0 || len > max {
        return None;
    }
    // SAFETY: per the caller; non-null and bounded.
    Some(unsafe { std::slice::from_raw_parts(ptr, len as usize) })
}

impl Assertion {
    /// Read the credential id and the PRF output. Fields the assertion's
    /// `dwVersion` doesn't cover are never touched. Takes the assertion:
    /// it is zeroed and freed (on drop) when this returns, on every path.
    pub fn read(self) -> Result<Read, AuthError> {
        let a = self.0;
        // SAFETY: `a` is non-null (checked on construction) and every
        // version starts with `dwVersion` and the version-1 fields; later
        // fields are read only when the version includes them. Field
        // pointers are taken with `addr_of!`, never through a reference to
        // the whole struct.
        unsafe {
            let version = addr_of!((*a).dwVersion).read();
            if version == 0 {
                return Err(AuthError::Failed);
            }
            let cred = addr_of!((*a).Credential).read();
            let credential_id = buffer(cred.pbId, cred.cbId, MAX_CREDENTIAL_ID)
                .ok_or(AuthError::Failed)?
                .to_vec();
            let mut prf = None;
            if version >= WEBAUTHN_ASSERTION_VERSION_3 {
                let secret = addr_of!((*a).pHmacSecret).read();
                if !secret.is_null() {
                    let salt = secret.read();
                    if let Some(first) = buffer(salt.pbFirst, salt.cbFirst, MAX_HMAC_OUTPUT) {
                        if first.len() == PRF_LEN {
                            prf = Some(Zeroizing::new(first.to_vec()));
                        }
                    }
                }
            }
            Ok(Read {
                version,
                credential_id,
                prf,
            })
        }
    }
}

/// How the PRF salt reaches webauthn.dll.
#[derive(Clone, Copy)]
pub enum SaltMode {
    /// The PRF input; Windows applies the PRF hashing (what browsers do).
    Prf,
    /// Pre-hashed by us, as a raw hmac-secret salt
    /// (`WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG`). Probe only.
    #[cfg_attr(not(feature = "probe"), allow(dead_code))]
    RawHmacSecret,
}

/// The PRF extension's hashing: SHA-256("WebAuthn PRF" ∥ 0x00 ∥ input).
pub fn prf_input_to_hmac_salt(input: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(b"WebAuthn PRF");
    h.update([0u8]);
    h.update(input);
    h.finalize().into()
}

/// One options version tried and refused.
pub struct Refused {
    /// Reported by the probe only.
    #[cfg_attr(not(feature = "probe"), allow(dead_code))]
    pub options_version: u32,
    pub hresult: HRESULT,
    pub name: String,
}

fn error_name(code: HRESULT) -> String {
    // SAFETY: returns a static string for any HRESULT.
    let name = unsafe { WebAuthNGetErrorName(code) };
    if name.is_null() {
        String::new()
    } else {
        // SAFETY: a valid NUL-terminated wide string.
        unsafe { name.to_string() }.unwrap_or_default()
    }
}

/// Run `WebAuthNAuthenticatorGetAssertion`, newer options struct first
/// (older DLLs refuse versions they don't know). Returns the assertion and
/// the options version it took, or every refusal.
pub fn get_assertion(
    hwnd: HWND,
    rp_id: &str,
    salt: &[u8],
    ids: &[Vec<u8>],
    mode: SaltMode,
) -> Result<(Assertion, u32), Vec<Refused>> {
    let mut challenge = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut challenge);
    let client_data = format!(
        r#"{{"type":"webauthn.get","challenge":"{}","origin":"https://{}","crossOrigin":false}}"#,
        URL_SAFE_NO_PAD.encode(challenge),
        rp_id
    );
    let mut client_data = client_data.into_bytes();
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: client_data.len() as u32,
        pbClientDataJSON: client_data.as_mut_ptr(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    let mut ids: Vec<Vec<u8>> = ids.to_vec();
    let mut creds: Vec<WEBAUTHN_CREDENTIAL> = ids
        .iter_mut()
        .map(|id| WEBAUTHN_CREDENTIAL {
            dwVersion: 1,
            cbId: id.len() as u32,
            pbId: id.as_mut_ptr(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        })
        .collect();
    let mut first: Zeroizing<Vec<u8>> = Zeroizing::new(match mode {
        SaltMode::Prf => salt.to_vec(),
        SaltMode::RawHmacSecret => prf_input_to_hmac_salt(salt).to_vec(),
    });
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
    let rp = HSTRING::from(rp_id);
    let mut refused = Vec::new();
    for version in [7u32, 6] {
        let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
            dwVersion: version,
            dwTimeoutMilliseconds: PASSKEY_TIMEOUT_MS,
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
        // SAFETY: every pointer above outlives the call; a returned
        // assertion is owned by the guard.
        match unsafe { WebAuthNAuthenticatorGetAssertion(hwnd, &rp, &client, Some(&options)) } {
            Ok(p) if !p.is_null() => return Ok((Assertion(p), version)),
            Ok(_) => {
                refused.push(Refused {
                    options_version: version,
                    hresult: HRESULT(0),
                    name: "NullAssertion".into(),
                });
                break;
            }
            Err(e) => {
                let name = error_name(e.code());
                let invalid = name == "InvalidParameter" || e.code().0 == 0x8007_0057_u32 as i32;
                refused.push(Refused {
                    options_version: version,
                    hresult: e.code(),
                    name,
                });
                // Only an argument the DLL doesn't know is retried with the
                // older struct.
                if !invalid {
                    break;
                }
            }
        }
    }
    Err(refused)
}

/// NTE_USER_CANCELLED, HRESULT_FROM_WIN32(ERROR_CANCELLED).
const CANCELLED: [u32; 2] = [0x8009_0036, 0x8007_04C7];
/// NTE_NOT_FOUND.
const NOT_FOUND: u32 = 0x8009_0011;
/// NTE_NOT_SUPPORTED, E_NOTIMPL.
const NOT_SUPPORTED: [u32; 2] = [0x8009_0029, 0x8000_4001];

fn assertion_error(refused: &[Refused]) -> AuthError {
    let Some(last) = refused.last() else {
        return AuthError::Failed;
    };
    let code = last.hresult.0 as u32;
    if CANCELLED.contains(&code) || last.name == "NotAllowedError" {
        AuthError::Cancelled
    } else if code == NOT_FOUND {
        AuthError::NoCredential
    } else if NOT_SUPPORTED.contains(&code) || last.name == "NotSupportedError" {
        AuthError::Unsupported
    } else {
        AuthError::Failed
    }
}

/// One passkey assertion with PRF over `window`. Blocks until answered.
pub fn passkey_assert<R: Runtime>(
    window: &WebviewWindow<R>,
    rp_id: &str,
    salt: &[u8],
    ids: &[Vec<u8>],
) -> Result<PrfAssertion, AuthError> {
    let hwnd = HWND(window.hwnd().map_err(|_| AuthError::Failed)?.0);
    let (assertion, _) = get_assertion(hwnd, rp_id, salt, ids, SaltMode::Prf).map_err(|r| assertion_error(&r))?;
    let read = assertion.read()?;
    let prf = read.prf.ok_or(AuthError::PrfUnsupported)?;
    Ok(PrfAssertion {
        credential_id: read.credential_id,
        prf,
    })
}

// --- Windows Hello quick unlock ---------------------------------------------

fn hello_name(name: &str) -> HSTRING {
    HSTRING::from(format!("murmurvault.quick-unlock.v1.{name}"))
}

fn status_error(status: KeyCredentialStatus) -> AuthError {
    match status {
        KeyCredentialStatus::NotFound => AuthError::Invalidated,
        KeyCredentialStatus::UserCanceled | KeyCredentialStatus::UserPrefersPassword => AuthError::Cancelled,
        KeyCredentialStatus::SecurityDeviceLocked => AuthError::Lockout,
        _ => AuthError::Failed,
    }
}

pub fn quick_available() -> bool {
    KeyCredentialManager::IsSupportedAsync()
        .and_then(|op| op.join())
        .unwrap_or(false)
}

/// Sign `data` with `credential` (Hello prompts) into a zeroizing buffer.
fn sign(credential: &KeyCredential, data: &[u8]) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let fail = |_| AuthError::Failed;
    let buffer = CryptographicBuffer::CreateFromByteArray(data).map_err(fail)?;
    let signed = credential
        .RequestSignAsync(&buffer)
        .map_err(fail)?
        .join()
        .map_err(fail)?;
    let status = signed.Status().map_err(fail)?;
    if status != KeyCredentialStatus::Success {
        return Err(status_error(status));
    }
    let signature = signed.Result().map_err(fail)?;
    let mut bytes = windows::core::Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&signature, &mut bytes).map_err(fail)?;
    let out = Zeroizing::new(bytes.to_vec());
    bytes.zeroize();
    if out.len() < murmurvault_core::quick_unlock::MIN_SECRET_LEN {
        return Err(AuthError::Failed);
    }
    Ok(out)
}

/// Create the Hello key for `name` (names are new per enrolment;
/// `ReplaceExisting` only as a defence) and sign
/// a fresh random challenge with it. Hello may prompt twice (create, sign).
pub fn quick_enrol(name: &str) -> Result<Enrolled, AuthError> {
    let fail = |_| AuthError::Failed;
    let created =
        KeyCredentialManager::RequestCreateAsync(&hello_name(name), KeyCredentialCreationOption::ReplaceExisting)
            .map_err(fail)?
            .join()
            .map_err(fail)?;
    let status = created.Status().map_err(fail)?;
    if status != KeyCredentialStatus::Success {
        return Err(match status_error(status) {
            AuthError::Invalidated => AuthError::Failed,
            e => e,
        });
    }
    let credential = created.Credential().map_err(fail)?;
    let mut material = vec![0u8; 32];
    rand_core::OsRng.fill_bytes(&mut material);
    match sign(&credential, &material) {
        Ok(secret) => Ok(Enrolled { secret, material }),
        Err(e) => {
            quick_delete(&[name.to_string()]);
            Err(e)
        }
    }
}

/// Sign the stored challenge with `name`'s Hello key.
pub fn quick_secret(name: &str, challenge: &[u8]) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    let fail = |_| AuthError::Failed;
    let opened = KeyCredentialManager::OpenAsync(&hello_name(name))
        .map_err(fail)?
        .join()
        .map_err(fail)?;
    let status = opened.Status().map_err(fail)?;
    if status != KeyCredentialStatus::Success {
        return Err(status_error(status));
    }
    sign(&opened.Credential().map_err(fail)?, challenge)
}

/// Delete `names`' Hello keys. True when every delete went through (a key
/// already gone counts as deleted).
pub fn quick_delete(names: &[String]) -> bool {
    // Every one is tried, whatever the others did.
    names
        .iter()
        .filter(|name| !deleted(KeyCredentialManager::DeleteAsync(&hello_name(name)).and_then(|op| op.join())))
        .count()
        == 0
}

/// A delete went through, or there was nothing to delete.
fn deleted(result: windows::core::Result<()>) -> bool {
    match result {
        Ok(()) => true,
        // NTE_NOT_FOUND, HRESULT_FROM_WIN32(ERROR_NOT_FOUND).
        Err(e) => matches!(e.code().0 as u32, NOT_FOUND | 0x8007_0490),
    }
}
