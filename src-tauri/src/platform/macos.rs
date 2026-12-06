//! macOS probes: capture exclusion (best effort, `NSWindow.sharingType =
//! .none`). The sensitive pasteboard lives in `crate::clipboard`.

use std::time::Duration;

use objc2_app_kit::{NSWindow, NSWindowSharingType};
use serde_json::{json, Value};
use tauri::{Runtime, WebviewWindow};

pub fn set_capture_exclusion<R: Runtime>(window: &WebviewWindow<R>, enabled: bool) -> Result<Value, String> {
    let (tx, rx) = std::sync::mpsc::channel();
    let w = window.clone();
    window
        .run_on_main_thread(move || {
            // Resolve the NSWindow on the main thread, right where it is used.
            let outcome = w.ns_window().map(|ptr| {
                // SAFETY: Tauri hands out the live NSWindow of this webview
                // window, and we are on the main thread.
                let ns_window: &NSWindow = unsafe { &*(ptr as *const NSWindow) };
                ns_window.setSharingType(if enabled {
                    NSWindowSharingType::None
                } else {
                    NSWindowSharingType::ReadOnly
                });
            });
            let _ = tx.send(outcome.is_ok());
        })
        .map_err(|_| "E_MAIN_THREAD")?;
    if !rx.recv_timeout(Duration::from_secs(5)).unwrap_or(false) {
        return Err("E_WINDOW".into());
    }
    Ok(json!({
        "sharing_type": if enabled { "none" } else { "readOnly" },
        "best_effort": true,
        "note": "macOS 15+ ScreenCaptureKit capture may ignore sharingType; verify with a screenshot"
    }))
}
