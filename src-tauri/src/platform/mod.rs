//! Native probes per OS. Unsupported combinations answer `E_UNSUPPORTED`.

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
pub use macos::*;

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::*;

#[cfg(not(windows))]
mod not_windows {
    use serde_json::{json, Value};
    use tauri::{Runtime, WebviewWindow};

    pub fn webauthn_info() -> Value {
        json!({ "ok": false, "error": "E_UNSUPPORTED", "note": "macOS PRF uses ASAuthorization; pending Apple Developer approval" })
    }

    pub fn webauthn_prf_probe<R: Runtime>(_: &WebviewWindow<R>, _: &str, _: &str, _: &[String]) -> Value {
        webauthn_info()
    }

    pub fn hello_sign_probe(_: &str, _: &str) -> Value {
        json!({ "ok": false, "error": "E_UNSUPPORTED", "note": "Windows Hello only; macOS uses the Secure Enclave (pending Apple)" })
    }
}
#[cfg(not(windows))]
pub use not_windows::*;

#[cfg(not(any(windows, target_os = "macos")))]
mod other {
    use murmurvault_core::record::SecretString;
    use serde_json::Value;
    use tauri::{Runtime, WebviewWindow};

    pub fn set_capture_exclusion<R: Runtime>(_: &WebviewWindow<R>, _: bool) -> Result<Value, String> {
        Err("E_UNSUPPORTED".into())
    }

    pub fn copy_sensitive<R: Runtime>(_: Option<&WebviewWindow<R>>, _: SecretString, _: u64) -> Result<Value, String> {
        Err("E_UNSUPPORTED".into())
    }
}
#[cfg(not(any(windows, target_os = "macos")))]
pub use other::*;
