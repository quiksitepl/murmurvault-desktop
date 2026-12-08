//! App settings kept on this computer (plan Q16, Q23): how long a copied
//! value stays on the clipboard, the language picked here, and launch at
//! login (the OS keeps that one: it is read back from it, never stored).
//!
//! The language is also the account's (`PUT me/locale`), so the server's
//! emails follow it; the choice made here wins on this computer even when
//! that write fails (offline), like the mobile app.

use std::path::PathBuf;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Manager, Runtime, State};

use crate::account::{Account, CommandError, LOCALES};
use crate::unlock::code;

/// Auto-clear choices for a copied value, seconds; 0 is off (plan Q16).
pub const CLIPBOARD_CHOICES: [u64; 5] = [0, 10, 30, 60, 120];
/// The default auto-clear (plan Q16).
pub const CLIPBOARD_DEFAULT: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, rename_all = "camelCase")]
struct Stored {
    clipboard_clear_secs: u64,
    /// The language picked in Settings here; `None` follows the account's,
    /// else the OS's.
    locale: Option<String>,
}

impl Default for Stored {
    fn default() -> Self {
        Self {
            clipboard_clear_secs: CLIPBOARD_DEFAULT,
            locale: None,
        }
    }
}

impl Stored {
    /// A file from an older or newer build: anything not allowed here goes
    /// back to its default.
    fn checked(mut self) -> Self {
        if !CLIPBOARD_CHOICES.contains(&self.clipboard_clear_secs) {
            self.clipboard_clear_secs = CLIPBOARD_DEFAULT;
        }
        if self.locale.as_deref().is_some_and(|l| !LOCALES.contains(&l)) {
            self.locale = None;
        }
        self
    }
}

struct Inner {
    stored: Stored,
    file: Option<PathBuf>,
}

pub struct Settings {
    inner: Mutex<Inner>,
    /// One `PUT me/locale` at a time, so quick changes land in order.
    sending_locale: tokio::sync::Mutex<()>,
}

impl Settings {
    fn slot(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Seconds a copied value stays on the clipboard; 0: until replaced
    /// (or its vault locks).
    pub fn clipboard_clear_secs(&self) -> u64 {
        self.slot().stored.clipboard_clear_secs
    }

    fn update(&self, f: impl FnOnce(&mut Stored)) -> Result<(), CommandError> {
        let mut inner = self.slot();
        let mut next = inner.stored.clone();
        f(&mut next);
        if next == inner.stored {
            return Ok(());
        }
        if let Some(file) = &inner.file {
            save(file, &next)?;
        }
        inner.stored = next;
        Ok(())
    }
}

fn load(saved: Option<&str>) -> Stored {
    saved
        .and_then(|s| serde_json::from_str::<Stored>(s).ok())
        .unwrap_or_default()
        .checked()
}

/// Written to a temporary file first, then renamed over the old one, so a
/// crash never leaves half a file.
fn save(file: &std::path::Path, stored: &Stored) -> Result<(), CommandError> {
    let failed = |_| code("E_SETTINGS_SAVE");
    let json = serde_json::to_string_pretty(stored).map_err(|_| code("E_SETTINGS_SAVE"))?;
    if let Some(dir) = file.parent() {
        std::fs::create_dir_all(dir).map_err(failed)?;
    }
    let partial = file.with_extension("json.partial");
    let mut out = std::fs::File::create(&partial).map_err(failed)?;
    std::io::Write::write_all(&mut out, json.as_bytes()).map_err(failed)?;
    out.sync_all().map_err(failed)?;
    drop(out);
    std::fs::rename(&partial, file).map_err(failed)
}

pub fn init<R: Runtime>(app: &AppHandle<R>) {
    let file = app.path().app_local_data_dir().ok().map(|d| d.join("settings.json"));
    let saved = file.as_ref().and_then(|f| std::fs::read_to_string(f).ok());
    app.manage(Settings {
        inner: Mutex::new(Inner {
            stored: load(saved.as_deref()),
            file,
        }),
        sending_locale: tokio::sync::Mutex::new(()),
    });
}

/// Launch at login as the OS has it now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum LaunchAtLogin {
    Off,
    On,
    /// macOS: registered, waiting for the person in System Settings → Login
    /// Items.
    NeedsApproval,
    /// Windows: turned off in Task Manager (or by policy); only there can it
    /// be turned on again.
    #[cfg_attr(not(windows), allow(dead_code))]
    Blocked,
    /// Not on this build (Windows without the MSIX package).
    Unsupported,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SettingsView {
    pub clipboard_clear_secs: u64,
    pub clipboard_choices: [u64; 5],
    pub locale: Option<String>,
    pub launch_at_login: LaunchAtLogin,
}

#[tauri::command]
pub async fn settings_get(settings: State<'_, Settings>) -> Result<SettingsView, CommandError> {
    let (clipboard_clear_secs, locale) = {
        let inner = settings.slot();
        (inner.stored.clipboard_clear_secs, inner.stored.locale.clone())
    };
    let launch_at_login = tauri::async_runtime::spawn_blocking(login::state)
        .await
        .unwrap_or(LaunchAtLogin::Unsupported);
    Ok(SettingsView {
        clipboard_clear_secs,
        clipboard_choices: CLIPBOARD_CHOICES,
        locale,
        launch_at_login,
    })
}

/// How long a copied value stays on the clipboard (one of
/// [`CLIPBOARD_CHOICES`]); applies to the next copy.
#[tauri::command]
pub fn settings_set_clipboard(settings: State<'_, Settings>, secs: u64) -> Result<(), CommandError> {
    if !CLIPBOARD_CHOICES.contains(&secs) {
        return Err(code("E_VALIDATION"));
    }
    settings.update(|s| s.clipboard_clear_secs = secs)
}

/// Turn launch at login on or off; answers the OS's state after.
#[tauri::command]
pub async fn settings_set_launch_at_login(on: bool) -> Result<LaunchAtLogin, CommandError> {
    tauri::async_runtime::spawn_blocking(move || login::set(on))
        .await
        .map_err(|_| code("E_LAUNCH_AT_LOGIN"))?
}

/// macOS: open System Settings → Login Items, where a launch at login
/// waiting for approval is allowed.
#[tauri::command]
pub fn settings_open_login_items() {
    login::open_settings();
}

#[derive(Debug, Serialize)]
pub struct LocaleSaved {
    /// The account has it too (its emails follow); false: kept on this
    /// computer only for now (offline, or the server refused it).
    pub synced: bool,
}

/// The language picked in Settings: kept here (it wins on this computer)
/// and stored as the account's. Quick changes are sent one at a time; a
/// change superseded while it waited is not sent.
#[tauri::command]
pub async fn account_set_locale(
    account: State<'_, Account>,
    settings: State<'_, Settings>,
    locale: String,
) -> Result<LocaleSaved, CommandError> {
    if !LOCALES.contains(&locale.as_str()) {
        return Err(code("E_VALIDATION"));
    }
    settings.update(|s| s.locale = Some(locale.clone()))?;
    account.session.api().set_locale(&locale);
    let _one = settings.sending_locale.lock().await;
    if settings.slot().stored.locale.as_deref() != Some(locale.as_str()) {
        // A newer choice is on its way: it reports for both.
        return Ok(LocaleSaved { synced: true });
    }
    let synced = account.session.update_locale(&locale).await.is_ok();
    Ok(LocaleSaved { synced })
}

#[cfg(target_os = "macos")]
mod login {
    use objc2_service_management::{SMAppService, SMAppServiceStatus};

    use super::{code, CommandError, LaunchAtLogin};

    fn of(status: SMAppServiceStatus) -> LaunchAtLogin {
        match status {
            SMAppServiceStatus::Enabled => LaunchAtLogin::On,
            SMAppServiceStatus::RequiresApproval => LaunchAtLogin::NeedsApproval,
            _ => LaunchAtLogin::Off,
        }
    }

    pub fn state() -> LaunchAtLogin {
        // SAFETY: SMAppService is thread-safe; the main app's service.
        of(unsafe { SMAppService::mainAppService().status() })
    }

    pub fn set(on: bool) -> Result<LaunchAtLogin, CommandError> {
        // SAFETY: as above; register / unregister report through NSError.
        let service = unsafe { SMAppService::mainAppService() };
        let done = if on {
            unsafe { service.registerAndReturnError() }
        } else {
            unsafe { service.unregisterAndReturnError() }
        };
        let now = of(unsafe { service.status() });
        match done {
            Ok(()) => Ok(now),
            // Registered, waiting for approval: an answer, not a failure.
            Err(_) if on && now == LaunchAtLogin::NeedsApproval => Ok(now),
            // Already off.
            Err(_) if !on && now == LaunchAtLogin::Off => Ok(now),
            Err(_) => Err(code("E_LAUNCH_AT_LOGIN")),
        }
    }

    pub fn open_settings() {
        // SAFETY: opens System Settings; no arguments.
        unsafe { SMAppService::openSystemSettingsLoginItems() };
    }
}

#[cfg(windows)]
mod login {
    use windows::core::HSTRING;
    use windows::ApplicationModel::{StartupTask, StartupTaskState};

    use super::{code, CommandError, LaunchAtLogin};

    /// The `uap5:StartupTask` TaskId in msix/Package.appxmanifest.
    const TASK_ID: &str = "MurmurVaultStartup";

    fn task() -> Option<StartupTask> {
        if crate::native::runs_unpackaged() {
            return None;
        }
        StartupTask::GetAsync(&HSTRING::from(TASK_ID))
            .and_then(|op| op.join())
            .ok()
    }

    fn of(state: StartupTaskState) -> LaunchAtLogin {
        match state {
            StartupTaskState::Enabled | StartupTaskState::EnabledByPolicy => LaunchAtLogin::On,
            StartupTaskState::DisabledByUser | StartupTaskState::DisabledByPolicy => LaunchAtLogin::Blocked,
            _ => LaunchAtLogin::Off,
        }
    }

    pub fn state() -> LaunchAtLogin {
        match task() {
            Some(task) => task.State().map(of).unwrap_or(LaunchAtLogin::Unsupported),
            None => LaunchAtLogin::Unsupported,
        }
    }

    pub fn set(on: bool) -> Result<LaunchAtLogin, CommandError> {
        let task = task().ok_or_else(|| code("E_LAUNCH_AT_LOGIN_UNSUPPORTED"))?;
        let failed = |_| code("E_LAUNCH_AT_LOGIN");
        if on {
            let state = task.RequestEnableAsync().and_then(|op| op.join()).map_err(failed)?;
            Ok(of(state))
        } else {
            task.Disable().map_err(failed)?;
            Ok(task.State().map(of).map_err(failed)?)
        }
    }

    pub fn open_settings() {}
}

#[cfg(not(any(target_os = "macos", windows)))]
mod login {
    use super::{code, CommandError, LaunchAtLogin};

    pub fn state() -> LaunchAtLogin {
        LaunchAtLogin::Unsupported
    }

    pub fn set(_on: bool) -> Result<LaunchAtLogin, CommandError> {
        Err(code("E_LAUNCH_AT_LOGIN_UNSUPPORTED"))
    }

    pub fn open_settings() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_and_bad_files_fall_back() {
        assert_eq!(load(None), Stored::default());
        assert_eq!(load(None).clipboard_clear_secs, 30);
        assert_eq!(load(Some("not json")), Stored::default());
        let odd = load(Some(r#"{"clipboardClearSecs": 45, "locale": "fr"}"#));
        assert_eq!(odd, Stored::default(), "only the offered choices");
        let kept = load(Some(r#"{"clipboardClearSecs": 0, "locale": "pl", "newer": true}"#));
        assert_eq!(kept.clipboard_clear_secs, 0);
        assert_eq!(kept.locale.as_deref(), Some("pl"));
    }

    #[test]
    fn saved_settings_survive_a_restart() {
        let dir = std::env::temp_dir().join(format!("mv-settings-{}", std::process::id()));
        let file = dir.join("settings.json");
        let settings = Settings {
            inner: Mutex::new(Inner {
                stored: Stored::default(),
                file: Some(file.clone()),
            }),
            sending_locale: tokio::sync::Mutex::new(()),
        };
        settings.update(|s| s.clipboard_clear_secs = 120).unwrap();
        settings.update(|s| s.locale = Some("de".into())).unwrap();
        let again = load(std::fs::read_to_string(&file).ok().as_deref());
        assert_eq!(again.clipboard_clear_secs, 120);
        assert_eq!(again.locale.as_deref(), Some("de"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
