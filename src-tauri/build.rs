fn main() {
    let mut attributes = tauri_build::Attributes::new();
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        // Tauri embeds its Common Controls v6 manifest only in the app binary.
        // Test binaries link the same comctl32 imports and fail to start
        // without it, so embed one manifest in every target instead.
        let manifest = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"))
            .join("windows-app-manifest.xml");
        println!("cargo:rerun-if-changed={}", manifest.display());
        println!("cargo:rustc-link-arg=/MANIFEST:EMBED");
        println!("cargo:rustc-link-arg=/MANIFESTINPUT:{}", manifest.display());
        attributes = attributes.windows_attributes(tauri_build::WindowsAttributes::new_without_app_manifest());
    }
    // Only commands listed here exist as permissions; capabilities/main.json
    // and capabilities/palette.json grant them to their window explicitly.
    tauri_build::try_build(attributes.app_manifest(tauri_build::AppManifest::new().commands(&[
        "probe_status",
        "request_accessibility",
        "set_autotype_text",
        "autotype_after_delay",
        "validate_chord",
        "crypto_selftest",
        "check_update",
        "install_update",
        "set_capture_exclusion",
        "copy_sensitive",
        "webauthn_info",
        "webauthn_prf_probe",
        "hello_sign_probe",
        "secure_enclave_probe",
        "secure_enclave_delete",
        "session_status",
        "sign_in",
        "sign_in_cancel",
        "sign_out",
        "session_refresh",
        "set_locale",
        "open_web",
        "vaults_list",
        "vaults_refresh",
        "vault_sync",
        "vault_unlock_passphrase",
        "vault_unlock_passkey",
        "vault_unlock_quick",
        "quick_unlock_status",
        "vault_quick_unlock_enable",
        "vault_quick_unlock_disable",
        "vault_lock",
        "vault_lock_all",
        "vault_touch",
        "vaults_unlocked",
        "vault_items",
        "vault_search",
        "tray_labels",
        "vault_entry",
        "vault_entry_reveal",
        "vault_entry_copy",
        "vault_entry_autotype",
        "vault_entry_open_url",
        "vault_entry_edit_form",
        "vault_entry_new_uid",
        "vault_entry_create",
        "vault_entry_update",
        "vault_entry_delete",
        "vault_top_status",
        "vault_reveal_code",
        "vault_reveal_verify",
        "vault_entry_reveal_top",
        "vault_entry_hide_top",
        "settings_get",
        "settings_set_clipboard",
        "settings_set_launch_at_login",
        "settings_set_capture_exclusion",
        "settings_set_crash_reports",
        "crash_report",
        "settings_open_login_items",
        "account_set_locale",
        "security_activity_confirm",
        "security_activity",
        "security_activity_close",
        "shortcuts_get",
        "shortcuts_set",
        "shortcuts_reset",
        "palette_state",
        "palette_search",
        "palette_autotype",
        "palette_copy",
        "palette_hide",
        "palette_resume",
        "palette_open_main",
    ])))
    .expect("Tauri build configuration failed");
}
