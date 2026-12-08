//! App updates (plan Q4, Q8).
//!
//! * macOS release builds update themselves from GitHub Releases through
//!   `tauri-plugin-updater`. The feed is `plugins.updater.endpoints` in the
//!   Tauri config (the release workflow points pre-releases at their own
//!   feed), and every download is checked against the minisign public key in
//!   `plugins.updater.pubkey` before it is installed. Rust checks once shortly
//!   after start and then every few hours; installing always waits for the
//!   person.
//! * Windows builds from the Microsoft Store are updated by the Store. The app
//!   only opens its Store page (for the 426 backstop and Settings).
//! * Every other build (the `.dev` variant, debug builds, Windows without the
//!   MSIX package) doesn't update itself.
//!
//! The server's 426 `upgrade_required` is the backstop (plan Q8): the UI
//! offers the same actions there.

use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime};

use crate::account::CommandError;

/// Event carrying the new [`UpdateStatus`] after every change.
pub const UPDATE_EVENT: &str = "update-changed";

/// The app's Microsoft Store page (plan §5, Store ID `9P5RKQ41XW0K`).
pub const STORE_URL: &str = "ms-windows-store://pdp/?productid=9P5RKQ41XW0K";

/// Only the release bundle id updates itself; the `.dev` variant would
/// otherwise replace itself with the release app.
const RELEASE_IDENTIFIER: &str = "com.murmurvault.desktop";

/// First background check after start, then the interval between checks.
const FIRST_CHECK: Duration = Duration::from_secs(30);
const CHECK_EVERY: Duration = Duration::from_secs(6 * 60 * 60);
/// How often the background task looks at the wall clock.
const WAKE_EVERY: Duration = Duration::from_secs(10 * 60);

/// Where this build's updates come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum Channel {
    /// In-app updates from GitHub Releases (macOS release builds).
    Github,
    /// The Microsoft Store (Windows, MSIX package).
    Store,
    /// This build doesn't update itself.
    None,
}

/// The channel for a build: `macos` / `windows` is the OS, `release` a
/// build without debug assertions, `packaged` a Windows process with package
/// identity (MSIX).
pub fn channel_for(macos: bool, windows: bool, identifier: &str, release: bool, packaged: bool) -> Channel {
    if identifier != RELEASE_IDENTIFIER || !release {
        Channel::None
    } else if macos {
        Channel::Github
    } else if windows && packaged {
        Channel::Store
    } else {
        Channel::None
    }
}

fn channel<R: Runtime>(app: &AppHandle<R>) -> Channel {
    channel_for(
        cfg!(target_os = "macos"),
        cfg!(windows),
        &app.config().identifier,
        !cfg!(debug_assertions),
        !crate::native::runs_unpackaged(),
    )
}

/// What the UI shows about updates.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateStatus {
    /// Grows with every change; the UI drops an older snapshot that arrives late.
    pub revision: u64,
    pub channel: Channel,
    /// This app's version.
    pub current: String,
    /// A newer version the feed offers (GitHub channel only).
    pub available: Option<String>,
    /// A check is running.
    pub checking: bool,
    /// An update is downloading or installing; the app restarts after it.
    pub installing: bool,
}

#[derive(Default)]
struct Inner {
    revision: u64,
    /// Grows when an install starts: a check that began before it may hold
    /// an answer the install has since overtaken, and is dropped.
    installs: u64,
    available: Option<String>,
    checking: bool,
    installing: bool,
}

/// Update state, managed by the app.
#[derive(Default)]
pub struct Updates {
    inner: Mutex<Inner>,
}

impl Updates {
    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
    }
}

fn snapshot<R: Runtime>(app: &AppHandle<R>, inner: &Inner) -> UpdateStatus {
    UpdateStatus {
        revision: inner.revision,
        channel: channel(app),
        current: app.package_info().version.to_string(),
        available: inner.available.clone(),
        checking: inner.checking,
        installing: inner.installing,
    }
}

fn status<R: Runtime>(app: &AppHandle<R>) -> UpdateStatus {
    let state = app.state::<Updates>();
    let inner = state.lock();
    snapshot(app, &inner)
}

/// Change the state and report it, when `f` says it changed something. The
/// change, its revision and the event happen under one lock, so events
/// leave in the order of the changes.
fn change<R: Runtime>(app: &AppHandle<R>, f: impl FnOnce(&mut Inner) -> bool) -> UpdateStatus {
    let state = app.state::<Updates>();
    let mut inner = state.lock();
    if f(&mut inner) {
        inner.revision += 1;
        let s = snapshot(app, &inner);
        let _ = app.emit(UPDATE_EVENT, &s);
        s
    } else {
        snapshot(app, &inner)
    }
}

const fn err(code: &'static str) -> CommandError {
    CommandError {
        code,
        status: 0,
        message: None,
    }
}

/// Register the state; on the GitHub channel, start the background checks.
pub fn init<R: Runtime>(app: &AppHandle<R>) {
    app.manage(Updates::default());
    if channel(app) != Channel::Github {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            // Failures are quiet here: offline is normal. A manual check
            // reports them.
            let _ = check(&app).await;
            // Wall-clock time: Tokio's clock stops while the Mac sleeps, so
            // a plain 6 h sleep would mean 6 h awake.
            let last = std::time::SystemTime::now();
            let mut prev = last;
            loop {
                tokio::time::sleep(WAKE_EVERY).await;
                let now = std::time::SystemTime::now();
                if due(last, prev, now) {
                    break;
                }
                prev = now;
            }
        }
    });
}

/// Whether the next background check is due at wall-clock `now`: 6 h after
/// the `last` check, or at once when the clock went back since the previous
/// wake (`prev`), since the elapsed time can't be known then.
fn due(last: std::time::SystemTime, prev: std::time::SystemTime, now: std::time::SystemTime) -> bool {
    now < prev || now.duration_since(last).is_ok_and(|e| e >= CHECK_EVERY)
}

/// Ask the feed. Only one check at a time: a second caller gets the state as
/// it is (the running check reports through the event).
async fn check<R: Runtime>(app: &AppHandle<R>) -> Result<UpdateStatus, CommandError> {
    if channel(app) != Channel::Github {
        return Err(err("E_UPDATE_UNSUPPORTED"));
    }
    let mut started = None;
    let s = change(app, |inner| {
        if inner.checking || inner.installing {
            return false;
        }
        inner.checking = true;
        started = Some(inner.installs);
        true
    });
    let Some(installs) = started else {
        return Ok(s);
    };
    let result = fetch_available(app).await;
    let s = change(app, |inner| {
        inner.checking = false;
        // An install started meanwhile asked the feed later: its answer wins.
        if inner.installs == installs {
            if let Ok(available) = &result {
                inner.available.clone_from(available);
            }
        }
        true
    });
    result.map(|_| s)
}

/// The version the feed offers, if newer than this one.
#[cfg(target_os = "macos")]
async fn fetch_available<R: Runtime>(app: &AppHandle<R>) -> Result<Option<String>, CommandError> {
    use tauri_plugin_updater::UpdaterExt;
    let update = app
        .updater()
        .map_err(|_| err("E_UPDATE_CHECK"))?
        .check()
        .await
        .map_err(|_| err("E_UPDATE_CHECK"))?;
    Ok(update.map(|u| u.version))
}

#[cfg(not(target_os = "macos"))]
async fn fetch_available<R: Runtime>(app: &AppHandle<R>) -> Result<Option<String>, CommandError> {
    let _ = app;
    Err(err("E_UPDATE_UNSUPPORTED"))
}

#[tauri::command]
pub fn update_status<R: Runtime>(app: AppHandle<R>) -> UpdateStatus {
    status(&app)
}

/// Check the feed now (Settings, the 426 notice).
#[tauri::command]
pub async fn check_update<R: Runtime>(app: AppHandle<R>) -> Result<UpdateStatus, CommandError> {
    check(&app).await
}

/// Download, verify (minisign), install, lock everything and restart. Only
/// returns on failure.
#[tauri::command]
pub async fn install_update<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    if channel(&app) != Channel::Github {
        return Err(err("E_UPDATE_UNSUPPORTED"));
    }
    let mut busy = false;
    change(&app, |inner| {
        busy = inner.installing;
        if !busy {
            inner.installing = true;
            inner.installs += 1;
        }
        !busy
    });
    if busy {
        return Err(err("E_UPDATE_BUSY"));
    }
    let result = download_and_install(&app).await;
    change(&app, |inner| {
        inner.installing = false;
        // The feed no longer offers it (a withdrawn release): stop offering it.
        if matches!(&result, Err(e) if e.code == "E_NO_UPDATE") {
            inner.available = None;
        }
        true
    });
    result
}

#[cfg(target_os = "macos")]
async fn download_and_install<R: Runtime>(app: &AppHandle<R>) -> Result<(), CommandError> {
    use tauri_plugin_updater::UpdaterExt;
    let update = app
        .updater()
        .map_err(|_| err("E_UPDATE_CHECK"))?
        .check()
        .await
        .map_err(|_| err("E_UPDATE_CHECK"))?
        .ok_or(err("E_NO_UPDATE"))?;
    crate::probe_log::append("update", &serde_json::json!({ "installing": update.version }));
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|_| err("E_UPDATE_INSTALL"))?;
    // A restart skips the exit request (and its clipboard clear): lock and
    // clear here.
    // Admission closes for good first: a tray quit that gives up meanwhile
    // reopens only its own.
    crate::unlock::lock_all(app, murmurvault_vault::LockReason::Quit);
    crate::clipboard::close_for_restart();
    let _ = crate::clipboard::clear_for_quit();
    app.restart()
}

#[cfg(not(target_os = "macos"))]
async fn download_and_install<R: Runtime>(app: &AppHandle<R>) -> Result<(), CommandError> {
    let _ = app;
    Err(err("E_UPDATE_UNSUPPORTED"))
}

/// Open the app's Microsoft Store page (Store channel only).
#[tauri::command]
pub fn update_open_store<R: Runtime>(app: AppHandle<R>) -> Result<(), CommandError> {
    if channel(&app) != Channel::Store {
        return Err(err("E_UPDATE_UNSUPPORTED"));
    }
    crate::native::open_store_page().map_err(|_| err("E_STORE_OPEN"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_release_builds_of_the_release_id_update() {
        let id = RELEASE_IDENTIFIER;
        assert_eq!(channel_for(true, false, id, true, true), Channel::Github);
        assert_eq!(channel_for(false, true, id, true, true), Channel::Store);
        // Windows without package identity (an unpackaged exe): no updates.
        assert_eq!(channel_for(false, true, id, true, false), Channel::None);
        // Debug builds and the .dev variant never update themselves.
        assert_eq!(channel_for(true, false, id, false, true), Channel::None);
        assert_eq!(
            channel_for(true, false, "com.murmurvault.desktop.dev", true, true),
            Channel::None
        );
        assert_eq!(
            channel_for(false, true, "com.murmurvault.desktop.dev", true, true),
            Channel::None
        );
        assert_eq!(channel_for(false, false, id, true, true), Channel::None);
    }

    #[test]
    fn background_check_follows_the_wall_clock() {
        use std::time::{Duration, UNIX_EPOCH};
        let at = |h: u64| UNIX_EPOCH + Duration::from_secs(1_000_000 + h * 3600);
        // Not yet, then due after 6 h (sleep included: wall clock).
        assert!(!due(at(0), at(0), at(5)));
        assert!(due(at(0), at(5), at(6)));
        // Clock set back, even to after the last check: check at once.
        assert!(due(at(0), at(5), at(3)));
        assert!(due(at(10), at(10), at(2)));
    }

    #[test]
    fn store_page_is_the_reserved_product() {
        assert_eq!(STORE_URL, "ms-windows-store://pdp/?productid=9P5RKQ41XW0K");
    }

    #[test]
    fn channel_serializes_for_the_ui() {
        assert_eq!(serde_json::to_string(&Channel::Github).unwrap(), "\"github\"");
        assert_eq!(serde_json::to_string(&Channel::Store).unwrap(), "\"store\"");
        assert_eq!(serde_json::to_string(&Channel::None).unwrap(), "\"none\"");
    }

    /// The config ships the updater key from plan §6 (key id AD0C860D7E446FA0)
    /// and the stable feed; the release workflow checks each `.sig` against it.
    #[test]
    fn config_carries_the_updater_key_and_feed() {
        let conf: serde_json::Value = serde_json::from_str(include_str!("../tauri.conf.json")).unwrap();
        let updater = &conf["plugins"]["updater"];
        assert_eq!(
            updater["pubkey"],
            "dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IEFEMEM4NjBEN0U0NDZGQTAKUldTZ2IwUitEWVlNcmZBY3NxbkdmOVhzaTd3dktmTGVFOW4yZmJza05SYi9kMGpEbmtDOHVRdWIK"
        );
        assert_eq!(
            updater["endpoints"],
            serde_json::json!([
                "https://github.com/quiksitepl/murmurvault-desktop/releases/latest/download/latest.json"
            ])
        );
        assert_eq!(conf["identifier"], RELEASE_IDENTIFIER);
    }

    /// The dev config (npm run dev, build:debug, build:dev:signed) keeps the
    /// .dev bundle id, which keeps those builds off every update channel.
    #[test]
    fn dev_config_is_not_the_release_id() {
        let dev: serde_json::Value = serde_json::from_str(include_str!("../tauri.dev.conf.json")).unwrap();
        let id = dev["identifier"].as_str().unwrap();
        assert_ne!(id, RELEASE_IDENTIFIER);
        assert_eq!(channel_for(true, false, id, true, true), Channel::None);
    }
}
