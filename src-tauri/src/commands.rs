//! Debug-screen commands. Every result is JSON with error codes, never secret
//! data (the auto-type test string is the one exception: the person typed it).

use murmurvault_core::record::SecretString;
use murmurvault_input::autotype;
use murmurvault_input::chord::{self, Chord, Os};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Manager, Runtime, State, WebviewWindow};

use crate::{hotkeys, platform, selftest, AppState};

#[derive(Serialize)]
pub struct ProbeStatus {
    app_version: String,
    identifier: String,
    os: &'static str,
    arch: &'static str,
    debug_build: bool,
    autotype: autotype::Status,
    hotkeys: Vec<hotkeys::HotkeyStatus>,
    updater: bool,
}

#[tauri::command]
pub fn probe_status<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>) -> ProbeStatus {
    // Proves the webview loaded and reached IPC under the production CSP.
    crate::probe_log::append("ui_invoke", &json!("probe_status"));
    status(&app, &state)
}

pub fn status<R: Runtime>(app: &AppHandle<R>, state: &AppState) -> ProbeStatus {
    ProbeStatus {
        app_version: app.package_info().version.to_string(),
        identifier: app.config().identifier.clone(),
        os: std::env::consts::OS,
        arch: std::env::consts::ARCH,
        debug_build: cfg!(debug_assertions),
        autotype: autotype::status(),
        hotkeys: state.hotkeys.lock().map(|h| h.clone()).unwrap_or_default(),
        updater: cfg!(target_os = "macos"),
    }
}

#[tauri::command]
pub fn request_accessibility() -> bool {
    autotype::request_permission()
}

#[tauri::command]
pub fn set_autotype_text(text: String, state: State<'_, AppState>) -> Result<(), String> {
    let mut slot = state.autotype_text.lock().map_err(|_| "E_STATE")?;
    *slot = SecretString::new(text);
    Ok(())
}

/// Hides nothing: the person switches to the target app within `delay_ms`,
/// then the test string is typed as if the hotkey had fired.
#[tauri::command(async)]
pub fn autotype_after_delay<R: Runtime>(app: AppHandle<R>, delay_ms: u64) {
    std::thread::sleep(std::time::Duration::from_millis(delay_ms.min(15_000)));
    hotkeys::start_autotype(app);
}

#[tauri::command]
pub fn validate_chord(chord: String) -> Value {
    let os = Os::current().unwrap_or(Os::Windows);
    match Chord::parse(&chord) {
        Err(e) => json!({ "ok": false, "error": e }),
        Ok(c) => match chord::validate(os, &c) {
            Ok(()) => json!({ "ok": true, "label": c.label(os), "accelerator": c.accelerator() }),
            Err(e) => json!({ "ok": false, "label": c.label(os), "error": e, "message": e.to_string() }),
        },
    }
}

#[tauri::command]
pub fn crypto_selftest() -> Value {
    match selftest::run() {
        Ok(summary) => json!({ "ok": true, "summary": summary }),
        Err(code) => json!({ "ok": false, "error": code }),
    }
}

#[tauri::command]
pub fn set_capture_exclusion<R: Runtime>(window: WebviewWindow<R>, enabled: bool) -> Value {
    result(platform::set_capture_exclusion(&window, enabled))
}

#[tauri::command]
pub fn copy_sensitive<R: Runtime>(app: AppHandle<R>, text: String, clear_after_secs: u64) -> Value {
    let hwnd_window = app.get_webview_window("main");
    result(platform::copy_sensitive(
        hwnd_window.as_ref(),
        SecretString::new(text),
        clear_after_secs,
    ))
}

#[tauri::command]
pub fn webauthn_info() -> Value {
    platform::webauthn_info()
}

#[tauri::command(async)]
pub fn webauthn_prf_probe<R: Runtime>(
    window: WebviewWindow<R>,
    rp_id: String,
    prf_salt: String,
    credential_ids: Vec<String>,
) -> Value {
    platform::webauthn_prf_probe(&window, &rp_id, &prf_salt, &credential_ids)
}

#[tauri::command(async)]
pub fn hello_sign_probe(key_name: String, challenge: String) -> Value {
    platform::hello_sign_probe(&key_name, &challenge)
}

fn result(r: Result<Value, String>) -> Value {
    match r {
        Ok(v) => json!({ "ok": true, "result": v }),
        Err(e) => json!({ "ok": false, "error": e }),
    }
}
