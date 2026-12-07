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
    // macOS: a monochrome template image, which the menu bar tints for
    // light, dark and highlighted states. Elsewhere the app icon.
    if cfg!(target_os = "macos") {
        let (rgba, size) = template_icon();
        tray = tray.icon_templated(tauri::image::Image::new_owned(rgba, size, size));
    } else if let Some(icon) = app.default_window_icon() {
        tray = tray.icon(icon.clone());
    }
    tray.build(app)?;
    app.manage(Tray {
        items: Mutex::new([open, lock_all, quit]),
    });
    Ok(())
}

/// Side of the menu-bar template image in pixels (22 pt at 2x).
const TEMPLATE_SIZE: u32 = 44;

/// The menu-bar template image: a padlock, black on transparent (only the
/// alpha counts in a template), drawn with 4x4 supersampling so its edges
/// are smooth. Returns RGBA rows and the side length.
fn template_icon() -> (Vec<u8>, u32) {
    // Geometry on a 44 px canvas.
    let inside = |x: f32, y: f32| -> bool {
        let rounded_rect = |x0: f32, y0: f32, x1: f32, y1: f32, r: f32| {
            let cx = x.clamp(x0 + r, x1 - r);
            let cy = y.clamp(y0 + r, y1 - r);
            x >= x0 && x <= x1 && y >= y0 && y <= y1 && (x - cx).powi(2) + (y - cy).powi(2) <= r * r
        };
        let body = rounded_rect(9.0, 19.0, 35.0, 39.0, 4.0);
        // Shackle: the upper half of a ring, with legs down into the body.
        let (dx, dy) = (x - 22.0, y - 15.0);
        let d = (dx * dx + dy * dy).sqrt();
        let arch = y <= 15.0 && (5.5..=9.0).contains(&d);
        let legs = (15.0..=20.0).contains(&y) && ((13.0..=16.5).contains(&x) || (27.5..=31.0).contains(&x));
        // Keyhole, cut out of the body.
        let hole = (x - 22.0).powi(2) + (y - 27.0).powi(2) <= 3.0 * 3.0
            || ((21.0..=23.0).contains(&x) && (27.0..=33.0).contains(&y));
        (body && !hole) || arch || legs
    };
    const SS: u32 = 4;
    let mut rgba = Vec::with_capacity((TEMPLATE_SIZE * TEMPLATE_SIZE * 4) as usize);
    for py in 0..TEMPLATE_SIZE {
        for px in 0..TEMPLATE_SIZE {
            let mut hits = 0u32;
            for sy in 0..SS {
                for sx in 0..SS {
                    let x = px as f32 + (sx as f32 + 0.5) / SS as f32;
                    let y = py as f32 + (sy as f32 + 0.5) / SS as f32;
                    hits += u32::from(inside(x, y));
                }
            }
            let alpha = (hits * 255 / (SS * SS)) as u8;
            rgba.extend_from_slice(&[0, 0, 0, alpha]);
        }
    }
    (rgba, TEMPLATE_SIZE)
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_template_icon_is_black_with_shape_in_its_alpha() {
        let (rgba, size) = template_icon();
        assert_eq!(rgba.len(), (size * size * 4) as usize);
        let px = |x: u32, y: u32| &rgba[((y * size + x) * 4) as usize..][..4];
        assert!(rgba.chunks(4).all(|p| p[..3] == [0, 0, 0]), "template images are black");
        assert_eq!(px(0, 0)[3], 0, "transparent corner");
        assert_eq!(px(12, 35)[3], 255, "solid body");
        assert_eq!(px(22, 27)[3], 0, "keyhole cut out");
        assert_eq!(px(14, 12)[3], 255, "shackle");
        assert_eq!(px(22, 12)[3], 0, "inside the shackle");
    }
}
