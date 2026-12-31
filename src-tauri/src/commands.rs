//! Debug-screen commands. Results are JSON with error codes, never secret
//! data and never window titles.
//!
//! Always built: read-only status, chord validation, crypto self-test and the
//! Accessibility prompt. Everything that types, touches the clipboard, the
//! window's capture state or credentials exists only with the `probe` cargo
//! feature (dev config), and only the `probe` capability grants it.

use murmurvault_input::autotype;
use murmurvault_input::chord::{self, Chord, Os};
use serde::Serialize;
use serde_json::{json, Value};
use tauri::{AppHandle, Runtime, State};

use crate::{hotkeys, selftest, AppState};

/// Build-time marker for packaging checks: exactly one of these two strings
/// is compiled into the binary. `scripts/check-probe-free.mjs` greps for it,
/// and the Store package may only ship an exe carrying the `none` marker
/// (msix/README.md). Command names cannot be used for this: Tauri embeds the
/// ACL manifest of every command, probe or not, in all builds.
pub const PROBE_IPC_MARKER: &str = if cfg!(feature = "probe") {
    "MURMURVAULT_PROBE_IPC=enabled"
} else {
    "MURMURVAULT_PROBE_IPC=none"
};

#[derive(Serialize)]
pub struct ProbeStatus {
    app_version: String,
    identifier: String,
    os: &'static str,
    arch: &'static str,
    debug_build: bool,
    probe_build: bool,
    /// The build marker (see [`PROBE_IPC_MARKER`]); reading it here keeps
    /// the string in the binary.
    probe_ipc: &'static str,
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
        probe_build: cfg!(feature = "probe"),
        probe_ipc: std::hint::black_box(PROBE_IPC_MARKER),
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

#[cfg(feature = "probe")]
pub use probe::*;

#[cfg(feature = "probe")]
mod probe {
    use std::time::Duration;

    use murmurvault_core::record::SecretString;
    use serde_json::{json, Value};
    use tauri::{AppHandle, Manager, Runtime, State, WebviewWindow};

    use crate::{hotkeys, platform, AppState};

    /// Longest delay the debug screen may ask for.
    const MAX_DELAY_MS: u64 = 15_000;

    #[tauri::command]
    pub fn set_autotype_text(text: String, state: State<'_, AppState>) -> Result<(), String> {
        let mut slot = state.autotype_text.lock().map_err(|_| "E_STATE")?;
        *slot = SecretString::new(text);
        Ok(())
    }

    /// The person switches to the target app within `delay_ms`; then the test
    /// string is typed as if the hotkey had fired. Rejected with `BUSY` while
    /// another run is scheduled or running.
    #[tauri::command]
    pub fn autotype_after_delay<R: Runtime>(app: AppHandle<R>, delay_ms: u64) -> Result<(), String> {
        hotkeys::schedule_autotype(app, Some(Duration::from_millis(delay_ms.min(MAX_DELAY_MS))))
    }

    // Async: it waits for the main thread, and sync commands run there.
    #[tauri::command(async)]
    pub fn set_capture_exclusion<R: Runtime>(window: WebviewWindow<R>, enabled: bool) -> Value {
        result(platform::set_capture_exclusion(&window, enabled))
    }

    // Async: taking the clipboard may wait for its previous owner and for
    // a clear in progress, which may wait for the main thread.
    #[tauri::command(async)]
    pub fn copy_sensitive<R: Runtime>(app: AppHandle<R>, text: String, clear_after_secs: u64) -> Value {
        let window = app.get_webview_window("main");
        result(crate::clipboard::copy_from(
            window.as_ref(),
            SecretString::new(text),
            clear_after_secs,
            None,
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
        let result = platform::webauthn_prf_probe(&window, &rp_id, &prf_salt, &credential_ids);
        crate::probe_log::append("webauthn_prf", &result);
        result
    }

    #[tauri::command(async)]
    pub fn hello_sign_probe(key_name: String, challenge: String) -> Value {
        platform::hello_sign_probe(&key_name, &challenge)
    }

    /// macOS: Secure Enclave ECDH (Touch ID) → quick-unlock key fingerprint.
    #[tauri::command(async)]
    pub fn secure_enclave_probe<R: Runtime>(app: AppHandle<R>, key_name: String) -> Value {
        let result = platform::secure_enclave_probe(&app, &key_name);
        crate::probe_log::append("secure_enclave", &result);
        result
    }

    #[tauri::command(async)]
    pub fn secure_enclave_delete<R: Runtime>(app: AppHandle<R>, key_name: String) -> Value {
        platform::secure_enclave_delete(&app, &key_name)
    }

    fn result(r: Result<Value, String>) -> Value {
        match r {
            Ok(v) => json!({ "ok": true, "result": v }),
            Err(e) => json!({ "ok": false, "error": e }),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    const PROBE_PERMISSIONS: [&str; 9] = [
        "allow-set-autotype-text",
        "allow-autotype-after-delay",
        "allow-set-capture-exclusion",
        "allow-copy-sensitive",
        "allow-webauthn-info",
        "allow-webauthn-prf-probe",
        "allow-hello-sign-probe",
        "allow-secure-enclave-probe",
        "allow-secure-enclave-delete",
    ];

    fn json(s: &str) -> Value {
        serde_json::from_str(s).expect("valid JSON")
    }

    #[test]
    fn release_capability_set_has_no_probe_permissions() {
        let base = json(include_str!("../tauri.conf.json"));
        assert_eq!(
            base["app"]["security"]["capabilities"],
            serde_json::json!(["main", "palette"])
        );
        let release = json(include_str!("../tauri.release.conf.json"));
        assert!(
            release.get("app").is_none(),
            "release config must not change capabilities"
        );
        assert!(
            release["build"].get("features").is_none(),
            "release config must not enable features"
        );

        let main = json(include_str!("../capabilities/main.json"));
        let perms: Vec<&str> = main["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        for p in PROBE_PERMISSIONS {
            assert!(!perms.contains(&p), "{p} must not be in the main capability");
        }
    }

    #[test]
    fn probe_capability_is_dev_only() {
        let probe = json(include_str!("../capabilities/probe.json"));
        let perms: Vec<&str> = probe["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(perms, PROBE_PERMISSIONS);
        let dev = json(include_str!("../tauri.dev.conf.json"));
        assert_eq!(dev["build"]["features"], serde_json::json!(["probe"]));
        assert_eq!(
            dev["app"]["security"]["capabilities"],
            serde_json::json!(["main", "palette", "probe"])
        );
    }

    /// The palette window gets its own commands, the session status (for its
    /// language), the vault list, the unlock commands (to unlock in place),
    /// input as activity and an error code for an opted-in crash report, nothing else:
    /// no reveal, no entry reads, no quick-unlock setup, no probes.
    #[test]
    fn palette_capability_is_minimal() {
        let palette = json(include_str!("../capabilities/palette.json"));
        assert_eq!(palette["windows"], serde_json::json!(["palette"]));
        let perms: Vec<&str> = palette["permissions"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(Value::as_str)
            .collect();
        assert_eq!(
            perms,
            [
                "core:event:allow-listen",
                "core:event:allow-unlisten",
                "allow-session-status",
                "allow-palette-state",
                "allow-palette-search",
                "allow-palette-autotype",
                "allow-request-accessibility",
                "allow-palette-copy",
                "allow-palette-hide",
                "allow-palette-open-main",
                "allow-palette-resume",
                "allow-vaults-list",
                "allow-vaults-touch",
                "allow-vault-unlock-passphrase",
                "allow-vault-unlock-passkey",
                "allow-vault-unlock-quick",
                "allow-quick-unlock-status",
                "allow-crash-report",
                "allow-crash-consent",
            ]
        );
        for capability in [
            include_str!("../capabilities/main.json"),
            include_str!("../capabilities/probe.json"),
        ] {
            assert_eq!(json(capability)["windows"], serde_json::json!(["main"]));
        }
    }
}
