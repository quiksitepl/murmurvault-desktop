//! Tray-resident shell (plan Q17): closing the main window hides it to the
//! tray, the tray menu opens it, locks every vault or quits; Quit locks
//! every vault (`RunEvent::Exit` in lib.rs).

use std::sync::Mutex;

use murmurvault_vault::LockReason;
use tauri::menu::{Menu, MenuItem, PredefinedMenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime, Wry};

const OPEN: &str = "open";
const LOCK_ALL: &str = "lock-all";
const QUIT: &str = "quit";

/// The tray menu's items, kept to relabel them when the UI's language
/// changes.
pub struct Tray {
    items: Mutex<[MenuItem<Wry>; 3]>,
}

/// Build the tray icon and its menu (English until the UI sends its
/// labels).
pub fn init(app: &AppHandle<Wry>) -> tauri::Result<()> {
    let open = MenuItem::with_id(app, OPEN, "Open MurmurVault", true, None::<&str>)?;
    let lock_all = MenuItem::with_id(app, LOCK_ALL, "Lock all vaults", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, QUIT, "Quit MurmurVault", true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&open, &lock_all, &PredefinedMenuItem::separator(app)?, &quit])?;
    let mut tray = TrayIconBuilder::with_id("main")
        .tooltip("MurmurVault")
        .menu(&menu)
        // Left click opens the window (Windows convention); the menu is on
        // right click. On macOS any click shows the menu.
        .show_menu_on_left_click(cfg!(target_os = "macos"))
        .on_menu_event(|app, event| match event.id().as_ref() {
            OPEN => show_main(app),
            LOCK_ALL => crate::unlock::lock_all(app, LockReason::Manual),
            QUIT => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                if !cfg!(target_os = "macos") {
                    show_main(tray.app_handle());
                }
            }
        });
    // macOS: a template image of the brand mark, which the menu bar tints
    // for light, dark and highlighted states. Elsewhere the app icon.
    if cfg!(target_os = "macos") {
        tray = tray.icon_templated(tauri::include_image!("icons/tray-template.png"));
    } else if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    app.manage(Tray {
        items: Mutex::new([open, lock_all, quit]),
    });
    Ok(())
}

/// Show, restore and focus the main window.
pub fn show_main<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

/// Close hides the main window to the tray; the app keeps running.
pub fn on_close_requested<R: Runtime>(window: &tauri::Window<R>, api: &tauri::CloseRequestApi) {
    if window.label() == "main" {
        api.prevent_close();
        let _ = window.hide();
    }
}

/// The tray menu's labels in the UI's language.
#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct TrayLabels {
    open: String,
    lock_all: String,
    quit: String,
}

#[tauri::command]
pub fn tray_labels(tray: tauri::State<'_, Tray>, labels: TrayLabels) {
    let items = tray.items.lock().unwrap_or_else(|p| p.into_inner());
    let [open, lock_all, quit] = &*items;
    // Short single-line labels only: the menu is OS chrome.
    let clean = |s: &str| s.chars().filter(|c| !c.is_control()).take(64).collect::<String>();
    let _ = open.set_text(clean(&labels.open));
    let _ = lock_all.set_text(clean(&labels.lock_all));
    let _ = quit.set_text(clean(&labels.quit));
}
