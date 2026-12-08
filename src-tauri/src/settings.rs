//! App settings kept on this computer (plan Q16, Q18, Q23): how long a
//! copied value stays on the clipboard, the language picked here, hiding
//! the windows from screen capture (on by default), crash reports (off by
//! default), and launch at login (the OS keeps that one: it is read back
//! from it, never stored).
//!
//! The language is also the account's (`PUT me/locale`), so the server's
//! emails follow it; the choice made here wins on this computer even when
//! that write fails (offline), like the mobile app. A failed write is sent
//! again, to the same account only, once the session answers with another
//! language.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tauri::{AppHandle, Emitter, Manager, Runtime, State};

use murmurvault_client::session::{State as SessionState, Status};
use murmurvault_client::Session;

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
    /// The account `locale` could not be sent to yet (offline): sent again
    /// when it is signed in here next.
    locale_unsynced_for: Option<u64>,
    /// The windows are hidden from screenshots and screen sharing (plan
    /// Q18).
    capture_exclusion: bool,
    /// The person opted in to crash reports (plan Q18).
    crash_reports: bool,
}

impl Default for Stored {
    fn default() -> Self {
        Self {
            clipboard_clear_secs: CLIPBOARD_DEFAULT,
            locale: None,
            locale_unsynced_for: None,
            capture_exclusion: true,
            crash_reports: false,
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
        if self.locale.is_none() {
            self.locale_unsynced_for = None;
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
    /// One privacy toggle at a time: what is stored and what is applied
    /// change together.
    toggling: tokio::sync::Mutex<()>,
    /// The capture setting in force didn't take on every window (at
    /// startup, or going back after a failed change): Settings says so.
    capture_failed: AtomicBool,
}

impl Settings {
    /// Whether the capture setting in force took on every window.
    pub fn capture_applied(&self, ok: bool) {
        self.capture_failed.store(!ok, Ordering::SeqCst);
    }

    fn slot(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Seconds a copied value stays on the clipboard; 0: until replaced
    /// (or its vault locks).
    pub fn clipboard_clear_secs(&self) -> u64 {
        self.slot().stored.clipboard_clear_secs
    }

    pub fn capture_exclusion(&self) -> bool {
        self.slot().stored.capture_exclusion
    }

    pub fn crash_reports(&self) -> bool {
        self.slot().stored.crash_reports
    }

    /// Whether changes reach the disk (no app-data folder: kept for this
    /// run only).
    fn persists(&self) -> bool {
        self.slot().file.is_some()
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
        toggling: tokio::sync::Mutex::new(()),
        capture_failed: AtomicBool::new(false),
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
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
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
    /// The language picked here hasn't reached the account yet.
    pub locale_unsynced: bool,
    pub launch_at_login: LaunchAtLogin,
    pub capture_exclusion: bool,
    /// `capture_exclusion` didn't take on every window.
    pub capture_exclusion_failed: bool,
    /// Whether reports are on for this run.
    pub crash_reports: bool,
    /// What is stored differs (an opt-out that couldn't be saved): the next
    /// run starts with the stored one.
    pub crash_reports_unsaved: bool,
}

#[tauri::command]
pub async fn settings_get(
    account: State<'_, Account>,
    settings: State<'_, Settings>,
) -> Result<SettingsView, CommandError> {
    let launch_at_login = tauri::async_runtime::spawn_blocking(login::state)
        .await
        .unwrap_or(LaunchAtLogin::Unsupported);
    // After any privacy change still being applied (a view opened meanwhile
    // gets what it led to), and all of it read at once.
    let _one = settings.toggling.lock().await;
    let stored = settings.slot().stored.clone();
    Ok(SettingsView {
        clipboard_clear_secs: stored.clipboard_clear_secs,
        clipboard_choices: CLIPBOARD_CHOICES,
        // Pending for the account signed in now: another's isn't this one's.
        locale_unsynced: stored.locale_unsynced_for.is_some()
            && stored.locale_unsynced_for == account.session.signed_in_account().map(|(_, id)| id),
        locale: stored.locale,
        launch_at_login,
        capture_exclusion: stored.capture_exclusion,
        capture_exclusion_failed: settings.capture_failed.load(Ordering::SeqCst),
        crash_reports: crate::crash::enabled(),
        // Off for this run, but the next run may start with them on.
        crash_reports_unsaved: !crate::crash::enabled() && (stored.crash_reports || !settings.persists()),
    })
}

/// Hide every window from screenshots and screen sharing, or show them
/// again: `WDA_EXCLUDEFROMCAPTURE` on Windows, `NSWindowSharingNone` on
/// macOS (honoured by the older capture APIs; newer ones may still see
/// the window, so best effort there). The windows start hidden
/// (`contentProtected` in tauri.conf.json), so nothing shows before this.
/// Whether every window took it.
pub fn apply_capture_exclusion<R: Runtime>(app: &AppHandle<R>, on: bool) -> bool {
    // Every window, even after one failed.
    let failed = app
        .webview_windows()
        .values()
        .filter(|window| window.set_content_protected(on).is_err())
        .count();
    failed == 0
}

/// Hide the windows from capture, or show them. Applied first and stored
/// only if every window took it; on a failure the windows go back to what
/// is stored (`E_CAPTURE_EXCLUSION`).
#[tauri::command]
pub async fn settings_set_capture_exclusion<R: Runtime>(
    app: AppHandle<R>,
    settings: State<'_, Settings>,
    on: bool,
) -> Result<(), CommandError> {
    let _one = settings.toggling.lock().await;
    let before = settings.capture_exclusion();
    if !apply_capture_exclusion(&app, on) {
        settings.capture_applied(apply_capture_exclusion(&app, before));
        return Err(code("E_CAPTURE_EXCLUSION"));
    }
    if let Err(e) = settings.update(|s| s.capture_exclusion = on) {
        settings.capture_applied(apply_capture_exclusion(&app, before));
        return Err(e);
    }
    settings.capture_applied(true);
    Ok(())
}

/// Crash reports on or off, one change at a time: on is applied once
/// stored, off at once (and stays off for this run if it can't be stored).
/// Whether it was stored: `Ok(false)` only for an off that holds but
/// couldn't be stored. An error means nothing changed (Settings shows the
/// state as it was, so an opt-out can be tried again).
#[tauri::command]
pub async fn settings_set_crash_reports<R: Runtime>(
    app: AppHandle<R>,
    settings: State<'_, Settings>,
    on: bool,
) -> Result<bool, CommandError> {
    let _one = settings.toggling.lock().await;
    // Waits for a report being sent to be cancelled: off the async threads.
    // Then every window hears of the new consent, to report under it.
    let apply = || async {
        tauri::async_runtime::spawn_blocking(move || crate::crash::set_enabled(on))
            .await
            .map_err(|_| code("E_CRASH_REPORTS"))?;
        let _ = app.emit(crate::crash::CONSENT_EVENT, crate::crash::crash_consent());
        Ok::<(), CommandError>(())
    };
    // Off takes effect even if it can't be stored (it fails closed for this
    // run); on only once stored.
    if !on {
        apply().await?;
        return Ok(settings.update(|s| s.crash_reports = false).is_ok() && settings.persists());
    }
    settings.update(|s| s.crash_reports = true)?;
    apply().await?;
    Ok(true)
}

/// How long a copied value stays on the clipboard (one of
/// [`CLIPBOARD_CHOICES`]); applies to the next copy. Async: the file is
/// written off the main thread.
#[tauri::command]
pub async fn settings_set_clipboard(settings: State<'_, Settings>, secs: u64) -> Result<(), CommandError> {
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
    // The account choosing it, and its session: the write goes there only,
    // even if another account signs in while it waits.
    let to = account.session.signed_in_account();
    settings.update(|s| s.locale = Some(locale.clone()))?;
    account.session.api().set_locale(&locale);
    let Some(to) = to else {
        return Ok(LocaleSaved { synced: false });
    };
    // Superseded by a newer choice while it waited: that one reports for
    // both.
    let synced = send_locale(&account.session, &settings, &locale, to, false)
        .await
        .unwrap_or(true);
    Ok(LocaleSaved { synced })
}

/// Send `locale` to the account `to` names (its session generation and
/// id, read together), one write at a time, with that session's token only:
/// another sign-in meanwhile refuses it. Whether it got there; `None`: not
/// sent (a newer choice replaced it while it waited, or a `retry` already
/// done). A failed write is remembered for that account.
async fn send_locale(
    session: &Session,
    settings: &Settings,
    locale: &str,
    (generation, account): (u64, u64),
    retry: bool,
) -> Option<bool> {
    let _one = settings.sending_locale.lock().await;
    {
        let stored = &settings.slot().stored;
        if stored.locale.as_deref() != Some(locale) || (retry && stored.locale_unsynced_for != Some(account)) {
            return None;
        }
    }
    let synced = session.update_locale(generation, locale).await.is_ok();
    // Not saved: still sent next time, which is harmless.
    let _ = settings.update(|s| {
        if s.locale.as_deref() == Some(locale) {
            s.locale_unsynced_for = if synced { None } else { Some(account) };
        }
    });
    Some(synced)
}

/// What a new session status means for a language not yet sent.
#[derive(Debug, PartialEq, Eq)]
enum Unsynced {
    Nothing,
    /// The account has it now (set on the web, or sent meanwhile).
    Arrived,
    /// To this account id.
    Send(String, u64),
}

fn unsynced(stored: &Stored, status: &Status) -> Unsynced {
    let (Some(locale), Some(account)) = (&stored.locale, stored.locale_unsynced_for) else {
        return Unsynced::Nothing;
    };
    match &status.me {
        Some(me) if status.state == SessionState::SignedIn && me.id == account => {
            if me.locale.as_deref() == Some(locale.as_str()) {
                Unsynced::Arrived
            } else {
                Unsynced::Send(locale.clone(), account)
            }
        }
        // Another account, or signed out: never sent there.
        _ => Unsynced::Nothing,
    }
}

/// The session changed: a language this account didn't get yet is sent
/// again.
pub fn on_session_change<R: Runtime>(app: &AppHandle<R>, status: &Status) {
    let Some(settings) = app.try_state::<Settings>() else {
        return;
    };
    let stored = settings.slot().stored.clone();
    match unsynced(&stored, status) {
        Unsynced::Nothing => {}
        Unsynced::Arrived => {
            // Only the marker this status answered: a newer choice that
            // failed meanwhile keeps its own.
            let _ = settings.update(|s| {
                if (&s.locale, s.locale_unsynced_for) == (&stored.locale, stored.locale_unsynced_for) {
                    s.locale_unsynced_for = None;
                }
            });
        }
        Unsynced::Send(locale, id) => {
            let handle = app.clone();
            tauri::async_runtime::spawn(async move {
                if let (Some(settings), Some(account)) = (handle.try_state::<Settings>(), handle.try_state::<Account>())
                {
                    // Still that account's session (read together).
                    if let Some(to) = account.session.signed_in_account().filter(|&(_, a)| a == id) {
                        send_locale(&account.session, &settings, &locale, to, true).await;
                    }
                }
            });
        }
    }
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
            // Already on, or registered and waiting for approval: an
            // answer, not a failure.
            Err(_) if on && matches!(now, LaunchAtLogin::On | LaunchAtLogin::NeedsApproval) => Ok(now),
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
        // Hidden from capture unless turned off; no crash reports unless
        // turned on.
        assert!(kept.capture_exclusion);
        assert!(!kept.crash_reports);
        let changed = load(Some(r#"{"captureExclusion": false, "crashReports": true}"#));
        assert!(!changed.capture_exclusion);
        assert!(changed.crash_reports);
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
            toggling: tokio::sync::Mutex::new(()),
            capture_failed: AtomicBool::new(false),
        };
        settings.update(|s| s.clipboard_clear_secs = 120).unwrap();
        settings.update(|s| s.locale = Some("de".into())).unwrap();
        let again = load(std::fs::read_to_string(&file).ok().as_deref());
        assert_eq!(again.clipboard_clear_secs, 120);
        assert_eq!(again.locale.as_deref(), Some("de"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_language_not_sent_yet_goes_to_its_own_account_only() {
        let me = |id: u64, locale: &str| murmurvault_client::types::Me {
            id,
            name: "A".into(),
            email: "a@example.com".into(),
            locale: Some(locale.into()),
            has_passkeys: false,
            features: vec![],
        };
        let status = |state: SessionState, me: Option<murmurvault_client::types::Me>| Status {
            revision: 1,
            state,
            me,
            frozen_until: None,
            upgrade_required: false,
            signed_out_reason: None,
            server: "staging.murmurvault.com".into(),
            signing_in: false,
            wipe_pending: false,
        };
        let stored = Stored {
            locale: Some("pl".into()),
            locale_unsynced_for: Some(7),
            ..Stored::default()
        };
        let signed_in = |m| status(SessionState::SignedIn, Some(m));
        assert_eq!(
            unsynced(&stored, &signed_in(me(7, "en"))),
            Unsynced::Send("pl".into(), 7)
        );
        assert_eq!(unsynced(&stored, &signed_in(me(7, "pl"))), Unsynced::Arrived);
        assert_eq!(
            unsynced(&stored, &signed_in(me(8, "en"))),
            Unsynced::Nothing,
            "another account"
        );
        assert_eq!(
            unsynced(&stored, &status(SessionState::SignedOut, None)),
            Unsynced::Nothing
        );
        // Sent already: the account's own language (set on the web since)
        // is left alone.
        let sent = Stored {
            locale_unsynced_for: None,
            ..stored.clone()
        };
        assert_eq!(unsynced(&sent, &signed_in(me(7, "en"))), Unsynced::Nothing);
        // No language picked here: nothing to send.
        let none = load(Some(r#"{"localeUnsyncedFor": 7}"#));
        assert_eq!(none.locale_unsynced_for, None);
    }
}
