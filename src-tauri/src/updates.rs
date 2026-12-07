//! In-app updates (macOS only; Windows updates come from the Microsoft
//! Store). The feed is `plugins.updater.endpoints` in the Tauri config; every
//! update is checked against the minisign public key there before install.

#[cfg(target_os = "macos")]
use serde_json::json;
use serde_json::Value;
use tauri::{AppHandle, Runtime};

#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn check_update<R: Runtime>(app: AppHandle<R>) -> Result<Value, String> {
    use tauri_plugin_updater::UpdaterExt;
    let update = app
        .updater()
        .map_err(|e| format!("E_UPDATER {e}"))?
        .check()
        .await
        .map_err(|e| format!("E_UPDATE_CHECK {e}"))?;
    Ok(match update {
        Some(u) => json!({ "available": true, "current": u.current_version, "version": u.version }),
        None => json!({ "available": false, "current": app.package_info().version.to_string() }),
    })
}

/// Downloads, verifies (minisign), installs and relaunches.
#[cfg(target_os = "macos")]
#[tauri::command]
pub async fn install_update<R: Runtime>(app: AppHandle<R>) -> Result<Value, String> {
    use tauri_plugin_updater::UpdaterExt;
    let update = app
        .updater()
        .map_err(|e| format!("E_UPDATER {e}"))?
        .check()
        .await
        .map_err(|e| format!("E_UPDATE_CHECK {e}"))?
        .ok_or("E_NO_UPDATE")?;
    crate::probe_log::append("update", &json!({ "installing": update.version }));
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|e| format!("E_UPDATE_INSTALL {e}"))?;
    // A restart skips the exit request (and its clipboard clear): lock and
    // clear here.
    // Admission closes for good first: a tray quit that gives up meanwhile
    // reopens only its own.
    crate::unlock::lock_all(&app, murmurvault_vault::LockReason::Quit);
    crate::clipboard::close_for_restart();
    let _ = crate::clipboard::clear_for_quit();
    app.restart()
}

#[cfg(not(target_os = "macos"))]
#[tauri::command]
pub async fn check_update<R: Runtime>(app: AppHandle<R>) -> Result<Value, String> {
    let _ = app;
    Err("E_UNSUPPORTED: updates come from the Microsoft Store".into())
}

#[cfg(not(target_os = "macos"))]
#[tauri::command]
pub async fn install_update<R: Runtime>(app: AppHandle<R>) -> Result<Value, String> {
    let _ = app;
    Err("E_UNSUPPORTED: updates come from the Microsoft Store".into())
}
