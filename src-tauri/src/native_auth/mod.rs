//! Native credential ceremonies behind vault unlock (plan Q6, Q14):
//!
//! * passkey PRF assertions: AuthenticationServices on macOS, webauthn.dll
//!   on Windows;
//! * the device secret of quick unlock: Secure Enclave ECDH behind Touch ID
//!   on macOS, a Windows Hello signature on Windows.
//!
//! Every function here blocks until the person answers the OS prompt: call
//! it from a blocking worker (`spawn_blocking`), never from the main thread
//! or an async task. Secrets come back in zeroizing buffers; buffers the OS
//! owns (an `NSData`, a `CFData`) are released, not wiped.

use zeroize::Zeroizing;

#[cfg(target_os = "macos")]
pub mod macos;
#[cfg(windows)]
pub mod windows;

/// Why a ceremony gave no secret. Mapped to error codes by the caller
/// (passkey and quick unlock word them differently).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthError {
    /// The person cancelled, or the prompt timed out.
    Cancelled,
    /// No matching passkey on this device.
    NoCredential,
    /// The passkey answered without a PRF result.
    PrfUnsupported,
    /// This OS, build or device can't do it (no biometry, no entitlement,
    /// no webauthn.dll).
    Unsupported,
    /// The OS key is gone (new fingerprints enrolled, Hello PIN reset).
    Invalidated,
    /// Too many failed attempts: biometry is locked out for now.
    Lockout,
    /// Anything else (including a malformed answer).
    Failed,
}

/// A passkey assertion's PRF result.
pub struct PrfAssertion {
    /// The credential that answered (raw id bytes).
    pub credential_id: Vec<u8>,
    /// PRF `results.first`: 32 bytes.
    pub prf: Zeroizing<Vec<u8>>,
}

impl std::fmt::Debug for PrfAssertion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("PrfAssertion(..)")
    }
}

/// PRF output length (HMAC-SHA-256).
pub const PRF_LEN: usize = 32;

/// The quick-unlock method this OS offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub enum QuickMethod {
    TouchId,
    WindowsHello,
}

/// The quick-unlock source label for this OS ([`murmurvault_core::quick_unlock`]).
#[cfg(target_os = "macos")]
pub const QUICK_SOURCE: Option<murmurvault_core::quick_unlock::Source> =
    Some(murmurvault_core::quick_unlock::Source::MacSecureEnclaveEcdh);
#[cfg(windows)]
pub const QUICK_SOURCE: Option<murmurvault_core::quick_unlock::Source> =
    Some(murmurvault_core::quick_unlock::Source::WindowsHelloSignature);
#[cfg(not(any(target_os = "macos", windows)))]
pub const QUICK_SOURCE: Option<murmurvault_core::quick_unlock::Source> = None;

/// The method this OS has for quick unlock, if any.
pub const QUICK_METHOD: Option<QuickMethod> = if cfg!(target_os = "macos") {
    Some(QuickMethod::TouchId)
} else if cfg!(windows) {
    Some(QuickMethod::WindowsHello)
} else {
    None
};

/// A device secret fresh from the OS and what it was made with (the peer
/// public key on macOS, the challenge on Windows), to store with the wrap.
pub struct Enrolled {
    pub secret: Zeroizing<Vec<u8>>,
    pub material: Vec<u8>,
}

/// One passkey assertion with PRF `eval.first = salt`, limited to `ids`,
/// user verification required. Blocks until answered.
pub fn passkey_assert<R: tauri::Runtime>(
    window: &tauri::WebviewWindow<R>,
    rp_id: &str,
    salt: &[u8],
    ids: &[Vec<u8>],
) -> Result<PrfAssertion, AuthError> {
    if ids.is_empty() || salt.is_empty() {
        return Err(AuthError::NoCredential);
    }
    #[cfg(target_os = "macos")]
    {
        macos::passkey_assert(window, rp_id, salt, ids)
    }
    #[cfg(windows)]
    {
        windows::passkey_assert(window, rp_id, salt, ids)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (window, rp_id);
        Err(AuthError::Unsupported)
    }
}

/// Whether quick unlock can be used now (biometry set up, the OS key store
/// reachable). May take a moment on Windows: off the main thread.
pub fn quick_available<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> bool {
    #[cfg(target_os = "macos")]
    {
        macos::quick_available(app)
    }
    #[cfg(windows)]
    {
        let _ = app;
        windows::quick_available()
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = app;
        false
    }
}

/// Create the OS key `name` (replacing one of that name) and get its first
/// secret. Prompts (Touch ID; Windows Hello, possibly twice). `reason` is
/// the prompt's text where the OS shows one (macOS).
pub fn quick_enrol<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    name: &str,
    reason: &str,
) -> Result<Enrolled, AuthError> {
    #[cfg(target_os = "macos")]
    {
        macos::quick_enrol(app, name, reason)
    }
    #[cfg(windows)]
    {
        let _ = (app, reason);
        windows::quick_enrol(name)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (app, name, reason);
        Err(AuthError::Unsupported)
    }
}

/// The secret of OS key `name` with `material`. Prompts.
pub fn quick_secret<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    name: &str,
    material: &[u8],
    reason: &str,
) -> Result<Zeroizing<Vec<u8>>, AuthError> {
    #[cfg(target_os = "macos")]
    {
        macos::quick_secret(app, name, material, reason)
    }
    #[cfg(windows)]
    {
        let _ = (app, reason);
        windows::quick_secret(name, material)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (app, name, material, reason);
        Err(AuthError::Unsupported)
    }
}

/// Delete the OS keys `names`; on macOS also every other quick-unlock key
/// of this app when `all` (sign-out: keys whose enrolment file is gone).
/// True when none of them is left.
pub fn quick_delete<R: tauri::Runtime>(app: &tauri::AppHandle<R>, names: &[String], all: bool) -> bool {
    #[cfg(target_os = "macos")]
    {
        macos::quick_delete(app, names, all)
    }
    #[cfg(windows)]
    {
        let _ = (app, all);
        windows::quick_delete(names)
    }
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (app, names, all);
        true
    }
}
