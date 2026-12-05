//! MurmurVault desktop shell (M0 spike: debug screen + native probes).
//!
//! Crypto lives in `murmurvault-core`, auto-type in `murmurvault-input`. The
//! webview never holds keys; in this spike it only shows probe results.

mod commands;
mod hotkeys;
#[cfg(feature = "probe")]
mod platform;
mod probe_log;
mod selftest;
mod updates;

use std::sync::Mutex;

use murmurvault_core::record::SecretString;
use murmurvault_input::autotype::SingleFlight;
use tauri::Manager;

/// Shared app state. The auto-type test string is plaintext the person typed
/// on the debug screen; real secrets never take this path.
pub struct AppState {
    pub autotype_text: Mutex<SecretString>,
    pub autotype_flight: SingleFlight,
    pub hotkeys: Mutex<Vec<hotkeys::HotkeyStatus>>,
}

impl Default for AppState {
    fn default() -> Self {
        Self {
            autotype_text: Mutex::new(SecretString::new("ząb€Łódź!".into())),
            autotype_flight: SingleFlight::default(),
            hotkeys: Mutex::new(Vec::new()),
        }
    }
}

pub fn run() {
    let builder = tauri::Builder::default()
        .plugin(hotkeys::plugin())
        .manage(AppState::default());

    #[cfg(target_os = "macos")]
    let builder = builder.plugin(tauri_plugin_updater::Builder::new().build());

    #[cfg(feature = "probe")]
    let builder = builder.invoke_handler(tauri::generate_handler![
        commands::probe_status,
        commands::request_accessibility,
        commands::validate_chord,
        commands::crypto_selftest,
        updates::check_update,
        updates::install_update,
        commands::set_autotype_text,
        commands::autotype_after_delay,
        commands::set_capture_exclusion,
        commands::copy_sensitive,
        commands::webauthn_info,
        commands::webauthn_prf_probe,
        commands::hello_sign_probe,
        commands::secure_enclave_probe,
        commands::secure_enclave_delete,
    ]);
    #[cfg(not(feature = "probe"))]
    let builder = builder.invoke_handler(tauri::generate_handler![
        commands::probe_status,
        commands::request_accessibility,
        commands::validate_chord,
        commands::crypto_selftest,
        updates::check_update,
        updates::install_update,
    ]);

    builder
        .setup(|app| {
            hotkeys::register_defaults(app.handle());
            let status = commands::status(app.handle(), &app.state::<AppState>());
            probe_log::append("startup", &serde_json::to_value(status).unwrap_or_default());
            probe_log::append("crypto_selftest", &commands::crypto_selftest());
            // Probe builds: MURMURVAULT_PROBE_AUTOTYPE_MS=<ms> types the test
            // string into whatever is focused after the delay (scripted runs).
            #[cfg(feature = "probe")]
            if let Some(ms) = std::env::var("MURMURVAULT_PROBE_AUTOTYPE_MS")
                .ok()
                .and_then(|v| v.parse().ok())
            {
                let _ = hotkeys::schedule_autotype(app.handle().clone(), Some(std::time::Duration::from_millis(ms)));
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running MurmurVault");
}
