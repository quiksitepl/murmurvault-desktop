//! MurmurVault desktop shell (M0 spike: debug screen + native probes).
//!
//! Crypto lives in `murmurvault-core`, auto-type in `murmurvault-input`. The
//! webview never holds keys; in this spike it only shows probe results.

mod account;
mod activity;
mod auto_type;
mod clipboard;
mod commands;
mod crash;
mod entries;
mod hotkeys;
mod lock_triggers;
mod native;
mod native_auth;
mod palette;
#[cfg(feature = "probe")]
mod platform;
mod probe_log;
mod quick_unlock;
mod quit;
mod recall;
mod second_launch;
mod selftest;
mod settings;
mod shell;
mod shortcuts;
mod top;
mod unlock;
mod updates;
mod vaults;
mod writes;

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

/// Held for the life of the process (see `instance_lock`).
struct InstanceLock(#[allow(dead_code)] std::fs::File);

/// An exclusive lock on `<local app data>/instance.lock`; `None` when
/// another process of this app (same bundle id, same user, same machine)
/// holds it. Local, not roaming: the device files it guards are per
/// machine. The OS drops the lock when the process exits, crashes included.
fn instance_lock<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> Option<std::fs::File> {
    let dir = app.path().app_local_data_dir().ok()?;
    std::fs::create_dir_all(&dir).ok()?;
    let file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(dir.join("instance.lock"))
        .ok()?;
    file.try_lock().ok()?;
    Some(file)
}

/// macOS: no core dumps (plan Q18). A crash must not write unlocked keys
/// or decrypted metadata to `/cores`. Hard and soft limit, so nothing in
/// the process can raise it again.
fn disable_core_dumps() {
    #[cfg(target_os = "macos")]
    {
        let none = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: a valid rlimit struct; no other preconditions.
        let _ = unsafe { libc::setrlimit(libc::RLIMIT_CORE, &none) };
    }
}

/// Build the windows of tauri.conf.json. They are declared there with
/// `create: false`, because Tauri would otherwise build them before the
/// `setup` hook runs. On Windows, building a webview pumps messages, so the
/// page could call commands before their state was registered, which panics
/// (and aborts a release build).
fn create_windows<R: tauri::Runtime>(app: &tauri::AppHandle<R>) -> tauri::Result<()> {
    for config in &app.config().app.windows {
        tauri::WebviewWindowBuilder::from_config(app, config)?.build()?;
    }
    Ok(())
}

pub fn run() {
    disable_core_dumps();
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
        updates::update_status,
        updates::update_open_store,
        commands::set_autotype_text,
        commands::autotype_after_delay,
        commands::set_capture_exclusion,
        commands::copy_sensitive,
        commands::webauthn_info,
        commands::webauthn_prf_probe,
        commands::hello_sign_probe,
        commands::secure_enclave_probe,
        commands::secure_enclave_delete,
        account::session_status,
        account::sign_in,
        account::sign_in_cancel,
        account::sign_out,
        account::session_refresh,
        account::set_locale,
        account::open_web,
        vaults::vaults_list,
        vaults::vaults_refresh,
        vaults::vault_sync,
        unlock::vault_unlock_passphrase,
        unlock::vault_unlock_passkey,
        quick_unlock::vault_unlock_quick,
        quick_unlock::quick_unlock_status,
        quick_unlock::vault_quick_unlock_enable,
        quick_unlock::vault_quick_unlock_disable,
        recall::vault_recall_status,
        recall::vault_recall_check,
        recall::vault_recall_snooze,
        recall::vault_recall_set_enabled,
        unlock::vault_lock,
        unlock::vault_lock_all,
        unlock::vaults_touch,
        unlock::vault_idle_left,
        unlock::vaults_unlocked,
        unlock::vault_items,
        unlock::vault_search,
        shell::tray_labels,
        entries::vault_entry,
        entries::vault_entry_reveal,
        entries::vault_entry_copy,
        entries::vault_entry_autotype,
        entries::vault_entry_open_url,
        writes::vault_entry_edit_form,
        writes::vault_entry_new_uid,
        writes::vault_entry_create,
        writes::vault_entry_update,
        writes::vault_entry_delete,
        top::vault_top_status,
        top::vault_reveal_code,
        top::vault_reveal_verify,
        top::vault_entry_reveal_top,
        top::vault_entry_hide_top,
        settings::settings_get,
        settings::settings_set_clipboard,
        settings::settings_set_launch_at_login,
        settings::settings_set_capture_exclusion,
        settings::settings_set_crash_reports,
        crash::crash_report,
        crash::crash_consent,
        settings::settings_open_login_items,
        settings::account_set_locale,
        activity::security_activity_confirm,
        activity::security_activity,
        activity::security_activity_close,
        palette::palette_state,
        palette::palette_search,
        palette::palette_autotype,
        palette::palette_copy,
        palette::palette_hide,
        palette::palette_resume,
        shortcuts::shortcuts_get,
        shortcuts::shortcuts_set,
        shortcuts::shortcuts_reset,
        palette::palette_open_main,
    ]);
    #[cfg(not(feature = "probe"))]
    let builder = builder.invoke_handler(tauri::generate_handler![
        commands::probe_status,
        commands::request_accessibility,
        commands::validate_chord,
        commands::crypto_selftest,
        updates::check_update,
        updates::install_update,
        updates::update_status,
        updates::update_open_store,
        account::session_status,
        account::sign_in,
        account::sign_in_cancel,
        account::sign_out,
        account::session_refresh,
        account::set_locale,
        account::open_web,
        vaults::vaults_list,
        vaults::vaults_refresh,
        vaults::vault_sync,
        unlock::vault_unlock_passphrase,
        unlock::vault_unlock_passkey,
        quick_unlock::vault_unlock_quick,
        quick_unlock::quick_unlock_status,
        quick_unlock::vault_quick_unlock_enable,
        quick_unlock::vault_quick_unlock_disable,
        recall::vault_recall_status,
        recall::vault_recall_check,
        recall::vault_recall_snooze,
        recall::vault_recall_set_enabled,
        unlock::vault_lock,
        unlock::vault_lock_all,
        unlock::vaults_touch,
        unlock::vault_idle_left,
        unlock::vaults_unlocked,
        unlock::vault_items,
        unlock::vault_search,
        shell::tray_labels,
        entries::vault_entry,
        entries::vault_entry_reveal,
        entries::vault_entry_copy,
        entries::vault_entry_autotype,
        entries::vault_entry_open_url,
        writes::vault_entry_edit_form,
        writes::vault_entry_new_uid,
        writes::vault_entry_create,
        writes::vault_entry_update,
        writes::vault_entry_delete,
        top::vault_top_status,
        top::vault_reveal_code,
        top::vault_reveal_verify,
        top::vault_entry_reveal_top,
        top::vault_entry_hide_top,
        settings::settings_get,
        settings::settings_set_clipboard,
        settings::settings_set_launch_at_login,
        settings::settings_set_capture_exclusion,
        settings::settings_set_crash_reports,
        crash::crash_report,
        crash::crash_consent,
        settings::settings_open_login_items,
        settings::account_set_locale,
        activity::security_activity_confirm,
        activity::security_activity,
        activity::security_activity_close,
        palette::palette_state,
        palette::palette_search,
        palette::palette_autotype,
        palette::palette_copy,
        palette::palette_hide,
        palette::palette_resume,
        shortcuts::shortcuts_get,
        shortcuts::shortcuts_set,
        shortcuts::shortcuts_reset,
        palette::palette_open_main,
    ]);

    builder
        .on_window_event(|window, event| match event {
            // The palette tracks its focus and closes when it loses it (a
            // click elsewhere), leaving focus where the person put it; its
            // close button and ⌘W only hide it.
            tauri::WindowEvent::Focused(focused) if window.label() == palette::LABEL => {
                palette::focus_changed(window.app_handle(), *focused);
                if *focused {
                    vaults::on_focus(window.app_handle());
                }
            }
            tauri::WindowEvent::CloseRequested { api, .. } if window.label() == palette::LABEL => {
                api.prevent_close();
                palette::close(window.app_handle(), false);
            }
            tauri::WindowEvent::Focused(true) => vaults::on_focus(window.app_handle()),
            tauri::WindowEvent::CloseRequested { api, .. } => shell::on_close_requested(window, api),
            _ => {}
        })
        .setup(|app| {
            // One process per user: the device token, cache and wipe marker
            // are shared slots, so a second process would race the first.
            match instance_lock(app.handle()) {
                Some(lock) => {
                    app.manage(InstanceLock(lock));
                }
                None => {
                    probe_log::append("startup", &serde_json::json!({ "error": "E_ALREADY_RUNNING" }));
                    second_launch::signal(&app.config().identifier);
                    std::process::exit(0);
                }
            }
            // Settings and the activity gate before the session: its first
            // status (boot's profile refresh) already finds them.
            settings::init(app.handle());
            let settings = app.state::<settings::Settings>();
            crash::init(settings.crash_reports(), &app.package_info().version.to_string());
            app.manage(activity::ActivityGate::default());
            // Session first, then every store that registers a wiper, and
            // only then boot: a wipe left pending by the last run must reach
            // the cache too.
            account::init(app.handle()).map_err(|e| format!("session init failed: {}", e.code))?;
            vaults::init(app.handle()).map_err(|e| format!("vault cache init failed: {}", e.code))?;
            quick_unlock::init(app.handle()).map_err(|e| format!("quick unlock init failed: {}", e.code))?;
            account::boot(app.handle());
            vaults::after_boot(app.handle());
            lock_triggers::start(app.handle());
            shell::init(app.handle()).map_err(|e| format!("tray init failed: {e}"))?;
            palette::init(app.handle());
            shortcuts::init(app.handle());
            activity::start_sweeper(app.handle());
            updates::init(app.handle());
            shortcuts::register_all(app.handle());
            // Last: the pages call commands as soon as they load, and every
            // state those commands use is registered above.
            create_windows(app.handle())?;
            // The windows start hidden from capture; shown only if the
            // person turned it off. If a window didn't take it, Settings
            // says so.
            settings.capture_applied(settings::apply_capture_exclusion(
                app.handle(),
                settings.capture_exclusion(),
            ));
            second_launch::listen(app.handle());
            let status = commands::status(app.handle(), &app.state::<AppState>());
            probe_log::append("startup", &serde_json::to_value(status).unwrap_or_default());
            probe_log::append("crypto_selftest", &commands::crypto_selftest());
            // Probe builds: MURMURVAULT_PROBE_SE=<key name> runs the Secure
            // Enclave probe at startup (Touch ID prompt) and logs the result.
            #[cfg(feature = "probe")]
            if let Ok(key_name) = std::env::var("MURMURVAULT_PROBE_SE") {
                let handle = app.handle().clone();
                let _ = std::thread::Builder::new().name("se-probe".into()).spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    let result = platform::secure_enclave_probe(&handle, &key_name);
                    probe_log::append("secure_enclave", &result);
                });
            }
            // Probe builds: MURMURVAULT_PROBE_PRF="<rpId> <salt b64url> [cred ids,…]"
            // runs one passkey PRF assertion at startup and logs it.
            #[cfg(feature = "probe")]
            if let Ok(spec) = std::env::var("MURMURVAULT_PROBE_PRF") {
                let handle = app.handle().clone();
                let _ = std::thread::Builder::new().name("prf-probe".into()).spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(1500));
                    let mut parts = spec.split_whitespace();
                    let (rp, salt) = (parts.next().unwrap_or_default(), parts.next().unwrap_or_default());
                    let ids: Vec<String> = parts
                        .next()
                        .map(|c| c.split(',').map(str::to_string).collect())
                        .unwrap_or_default();
                    if let Some(window) = handle.get_webview_window("main") {
                        let result = platform::webauthn_prf_probe(&window, rp, salt, &ids);
                        probe_log::append("webauthn_prf", &result);
                    }
                });
            }
            // Probe builds (macOS): MURMURVAULT_PROBE_AXDIAG_MS=<ms>[,<ms>…] logs
            // the AX error code of each capture read at each time after start.
            #[cfg(all(feature = "probe", target_os = "macos"))]
            if let Ok(spec) = std::env::var("MURMURVAULT_PROBE_AXDIAG_MS") {
                let times: Vec<u64> = spec.split(',').filter_map(|v| v.trim().parse().ok()).collect();
                let _ = std::thread::Builder::new().name("ax-diag".into()).spawn(move || {
                    let start = std::time::Instant::now();
                    for ms in times {
                        let at = std::time::Duration::from_millis(ms);
                        std::thread::sleep(at.saturating_sub(start.elapsed()));
                        let mut steps: serde_json::Map<String, serde_json::Value> =
                            murmurvault_input::autotype::diagnose()
                                .into_iter()
                                .map(|(k, v)| (k.to_string(), v.into()))
                                .collect();
                        steps.insert("at_ms".into(), ms.into());
                        probe_log::append("ax_diag", &serde_json::Value::Object(steps));
                    }
                });
            }
            // Probe builds: MURMURVAULT_PROBE_AUTOTYPE_MS=<ms> types the test
            // string into whatever is focused after the delay (scripted runs).
            // MURMURVAULT_PROBE_AUTOTYPE_REPEAT=<n> repeats the test string n
            // times (1..=100), for runs long enough to interrupt.
            #[cfg(feature = "probe")]
            if let Some(ms) = std::env::var("MURMURVAULT_PROBE_AUTOTYPE_MS")
                .ok()
                .and_then(|v| v.parse().ok())
            {
                if let Some(n) = std::env::var("MURMURVAULT_PROBE_AUTOTYPE_REPEAT")
                    .ok()
                    .and_then(|v| v.parse::<usize>().ok())
                    .filter(|n| (1..=100).contains(n))
                {
                    let state = app.state::<AppState>();
                    let lock = state.autotype_text.lock();
                    if let Ok(mut text) = lock {
                        let repeated = text.expose().repeat(n);
                        *text = SecretString::new(repeated);
                    }
                }
                let _ = hotkeys::schedule_autotype(app.handle().clone(), Some(std::time::Duration::from_millis(ms)));
                // MURMURVAULT_PROBE_AUTOTYPE_AGAIN_MS=<ms>: a second "press" that
                // long after the first (e.g. after ACCESSIBILITY_NOT_READY).
                if let Some(again) = std::env::var("MURMURVAULT_PROBE_AUTOTYPE_AGAIN_MS")
                    .ok()
                    .and_then(|v| v.parse::<u64>().ok())
                {
                    let handle = app.handle().clone();
                    let _ = std::thread::Builder::new()
                        .name("autotype-again".into())
                        .spawn(move || {
                            std::thread::sleep(std::time::Duration::from_millis(again));
                            if let Err(code) = hotkeys::schedule_autotype(handle, Some(std::time::Duration::ZERO)) {
                                probe_log::append(
                                    "autotype-result",
                                    &serde_json::json!({ "ok": false, "error": { "code": code } }),
                                );
                            }
                        });
                }
            }
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building MurmurVault")
        .run(|app, event| {
            match event {
                tauri::RunEvent::ExitRequested { api, code, .. } => quit::requested(app, &api, code),
                // Quit locks every vault before the process goes (plan Q17).
                // Exits that skip the request (restart) still lock, and get
                // one last try at the clipboard.
                tauri::RunEvent::Exit => {
                    unlock::lock_all(app, murmurvault_vault::LockReason::Quit);
                    clipboard::clear_pending_now();
                }
                // Dock icon clicked while the window is hidden to the tray.
                #[cfg(target_os = "macos")]
                tauri::RunEvent::Reopen { .. } => shell::show_main(app),
                _ => {}
            }
        });
}

#[cfg(test)]
mod tests {
    /// Tauri builds a `create: true` window before `setup` registers the
    /// state its page asks for (see `create_windows`).
    #[test]
    fn no_window_is_created_before_setup() {
        let config: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let windows = config["app"]["windows"].as_array().unwrap();
        assert_eq!(windows.len(), 2);
        for window in windows {
            assert_eq!(window["create"], false, "{}", window["label"]);
        }
        // An overlay config with its own window list would replace this one.
        for overlay in [
            include_str!("../tauri.dev.conf.json"),
            include_str!("../tauri.dev-signed.conf.json"),
            include_str!("../tauri.windows.conf.json"),
            include_str!("../tauri.release.conf.json"),
        ] {
            let overlay: serde_json::Value = serde_json::from_str(overlay).unwrap();
            assert!(overlay["app"]["windows"].is_null());
        }
    }
}
