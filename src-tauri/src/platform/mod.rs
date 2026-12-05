//! Native probes per OS. Unsupported combinations answer `E_UNSUPPORTED`.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;
#[cfg(target_os = "macos")]
mod macos_auth;

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::*;

#[cfg(target_os = "macos")]
mod mac_credentials {
    use serde_json::{json, Value};
    use tauri::{AppHandle, Runtime, WebviewWindow};

    pub fn webauthn_info() -> Value {
        json!({
            "ok": true,
            "api": "AuthenticationServices ASAuthorizationPlatformPublicKeyCredentialProvider",
            "prf": "platform passkeys only (iCloud Keychain, phone via QR, credential-manager apps); no PRF API for security keys",
        })
    }

    pub fn webauthn_prf_probe<R: Runtime>(window: &WebviewWindow<R>, rp_id: &str, salt: &str, ids: &[String]) -> Value {
        super::macos_auth::passkey_prf_probe(window, rp_id, salt, ids)
    }

    pub fn hello_sign_probe(_: &str, _: &str) -> Value {
        json!({ "ok": false, "error": "E_UNSUPPORTED", "note": "Windows Hello only; macOS uses the Secure Enclave probe" })
    }

    pub fn secure_enclave_probe<R: Runtime>(app: &AppHandle<R>, key_name: &str) -> Value {
        super::macos_auth::secure_enclave_probe(app, key_name)
    }

    pub fn secure_enclave_delete<R: Runtime>(app: &AppHandle<R>, key_name: &str) -> Value {
        super::macos_auth::secure_enclave_delete(app, key_name)
    }
}
#[cfg(target_os = "macos")]
pub use mac_credentials::*;

#[cfg(not(target_os = "macos"))]
mod no_secure_enclave {
    use serde_json::{json, Value};
    use tauri::{AppHandle, Runtime};

    pub fn secure_enclave_probe<R: Runtime>(_: &AppHandle<R>, _: &str) -> Value {
        json!({ "ok": false, "error": "E_UNSUPPORTED", "note": "macOS only; Windows uses the Hello probe" })
    }

    pub fn secure_enclave_delete<R: Runtime>(_: &AppHandle<R>, _: &str) -> Value {
        json!({ "ok": false, "error": "E_UNSUPPORTED" })
    }
}
#[cfg(not(target_os = "macos"))]
pub use no_secure_enclave::*;

#[cfg(not(any(windows, target_os = "macos")))]
mod other {
    use murmurvault_core::record::SecretString;
    use serde_json::{json, Value};
    use tauri::{Runtime, WebviewWindow};

    pub fn set_capture_exclusion<R: Runtime>(_: &WebviewWindow<R>, _: bool) -> Result<Value, String> {
        Err("E_UNSUPPORTED".into())
    }

    pub fn copy_sensitive<R: Runtime>(_: Option<&WebviewWindow<R>>, _: SecretString, _: u64) -> Result<Value, String> {
        Err("E_UNSUPPORTED".into())
    }

    pub fn webauthn_info() -> Value {
        json!({ "ok": false, "error": "E_UNSUPPORTED" })
    }

    pub fn webauthn_prf_probe<R: Runtime>(_: &WebviewWindow<R>, _: &str, _: &str, _: &[String]) -> Value {
        webauthn_info()
    }

    pub fn hello_sign_probe(_: &str, _: &str) -> Value {
        webauthn_info()
    }
}
#[cfg(not(any(windows, target_os = "macos")))]
pub use other::*;
